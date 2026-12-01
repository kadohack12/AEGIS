//! `aegis ui` — the local web console.
//!
//! One binary, one loopback listener, one session token. The console drives the
//! same mission engine as `aegis mission`: it cannot reach the target itself,
//! cannot widen the scope, and cannot answer an approval on the operator's
//! behalf. Everything it shows comes from events the mission published.
//!
//! Security posture, in the order it is enforced:
//!
//! 1. the listener is loopback-only unless `--allow-remote` is passed;
//! 2. a 32-byte session token is generated at start-up and required on every
//!    route except `/auth`, which exchanges it for an `HttpOnly`, `SameSite=Strict`
//!    cookie and redirects to `/` so the token does not linger in the address bar;
//! 3. state-changing requests must be `application/json` and same-origin, which
//!    closes the CSRF gap a plain cookie would leave;
//! 4. comparisons are constant-time, so a wrong token leaks nothing but "no".

use std::collections::VecDeque;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aegis_agent::event::{MissionEvent, MissionState, OperatorCommand};
use aegis_guard::audit::Tap;
use axum::extract::{Path as UrlPath, Query, Request, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tokio_stream::wrappers::{BroadcastStream, UnboundedReceiverStream};
use tokio_stream::StreamExt;

use crate::cli::UiArgs;
use crate::session::{Session, SessionConfig};

const INDEX: &str = include_str!("../assets/index.html");
const STYLESHEET: &str = include_str!("../assets/app.css");
const SCRIPT: &str = include_str!("../assets/app.js");
/// The shield, at 64 px: the console tab is recognisable next to a dozen others.
const FAVICON: &[u8] = include_bytes!("../assets/favicon.png");

/// Name of the session cookie.
const COOKIE: &str = "aegis_ui";
/// How many guard decisions are kept for a freshly opened console.
const GUARD_HISTORY: usize = 200;

/// One decision, as the console shows it.
#[derive(Debug, Clone, Serialize)]
pub struct GuardLine {
    pub seq: u64,
    pub ts_ms: u64,
    pub protocol: String,
    pub method: Option<String>,
    pub host: String,
    pub port: u16,
    pub tier: u8,
    pub verdict: String,
    pub code: String,
    pub status: u16,
    pub bytes_down: u64,
    pub duration_ms: u64,
    pub hash: String,
    pub signed: bool,
}

impl GuardLine {
    fn from_record(record: &aegis_guard::audit::Record) -> Self {
        Self {
            seq: record.seq,
            ts_ms: record.ts_ms,
            protocol: record.entry.protocol.clone(),
            method: record.entry.method.clone(),
            host: record.entry.host.clone(),
            port: record.entry.port,
            tier: record.entry.tier,
            verdict: record.entry.verdict.clone(),
            code: record.entry.code.clone(),
            status: record.entry.status,
            bytes_down: record.entry.bytes_down,
            duration_ms: record.entry.duration_ms,
            hash: record.hash.clone(),
            signed: record.sig.is_some(),
        }
    }
}

/// Everything the handlers need.
pub struct App {
    token: String,
    session: Arc<Session>,
    guard: tokio::sync::broadcast::Sender<GuardLine>,
    recent: Arc<Mutex<VecDeque<GuardLine>>>,
    reports: Mutex<Option<(String, String)>>,
    finished: AtomicBool,
    listen: SocketAddr,
}

impl App {
    fn authorized(&self, headers: &HeaderMap) -> bool {
        if let Some(value) = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
        {
            if constant_time_eq(value.trim(), &self.token) {
                return true;
            }
        }
        if let Some(cookie) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
            for part in cookie.split(';') {
                if let Some(value) = part.trim().strip_prefix("aegis_ui=") {
                    if constant_time_eq(value, &self.token) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// A browser request from another origin must not be able to change state.
    fn same_origin(&self, headers: &HeaderMap) -> bool {
        if let Some(site) = headers
            .get("sec-fetch-site")
            .and_then(|value| value.to_str().ok())
        {
            if !matches!(site, "same-origin" | "none") {
                return false;
            }
        }
        match headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            None => true,
            Some(origin) => {
                let allowed = format!("http://{}", self.listen);
                origin == allowed
                    || (self.listen.ip().is_loopback()
                        && (origin == format!("http://localhost:{}", self.listen.port())
                            || origin == allowed))
            }
        }
    }

    fn is_json(headers: &HeaderMap) -> bool {
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("application/json"))
    }
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    let (left, right) = (left.as_bytes(), right.as_bytes());
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    difference == 0
}

/// Runs the console until Ctrl-C.
pub fn run(args: &UiArgs) -> anyhow::Result<std::process::ExitCode> {
    let listen: SocketAddr = args
        .listen
        .parse()
        .map_err(|error| anyhow::anyhow!("invalid --listen {}: {error}", args.listen))?;

    if !listen.ip().is_loopback() && !args.allow_remote {
        anyhow::bail!(
            "refusing to listen on {}: the console is loopback-only. \
             Pass --allow-remote only if you know what a token-only console \
             exposed on a network means.",
            listen
        );
    }

    let token = match &args.token {
        Some(token) => token.clone(),
        None => aegis_guard::audit::key::random_seed()
            .map(|seed| aegis_guard::audit::key::to_hex(&seed))
            .map_err(|error| anyhow::anyhow!("asking for a session token: {error}"))?,
    };

    let (guard, _) = tokio::sync::broadcast::channel::<GuardLine>(512);
    let recent = Arc::new(Mutex::new(VecDeque::<GuardLine>::new()));
    let tap = {
        let guard = guard.clone();
        let recent = Arc::clone(&recent);
        let tap: Tap = Arc::new(move |record| {
            let line = GuardLine::from_record(record);
            if let Ok(mut history) = recent.lock() {
                history.push_back(line.clone());
                while history.len() > GUARD_HISTORY {
                    history.pop_front();
                }
            }
            let _ = guard.send(line);
        });
        tap
    };

    let config = SessionConfig {
        roe: args.roe.clone(),
        scope: args.scope.clone(),
        mode: crate::mission::effective_mode(args.mode, args.lab),
        target: args.target.clone(),
        sandbox: args.sandbox.clone(),
        audit_log: args.audit_log.clone(),
        audit_key: args.audit_key.clone(),
        engagement: args.engagement.clone(),
        max_steps: args.max_steps,
        approval_timeout: args.approval_timeout,
        proxy_listen: args.proxy_listen.clone(),
        llm_extraction: args.llm_extraction,
        pubkey: args.pubkey.clone(),
        interactive: true,
    };

    let session = Arc::new(Session::start(&config, Some(tap))?);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    runtime.block_on(async move {
        let (listener, bound) = bind_console(listen).await?;

        let app = Arc::new(App {
            token,
            session: Arc::clone(&session),
            guard,
            recent,
            reports: Mutex::new(None),
            finished: AtomicBool::new(false),
            listen: bound,
        });

        banner(&app, bound);

        spawn_mission(Arc::clone(&app));

        let routes = routes(Arc::clone(&app));
        axum::serve(listener, routes)
            .with_graceful_shutdown(shutdown(Arc::clone(&app)))
            .await?;
        Ok(std::process::ExitCode::SUCCESS)
    })
}

/// Binds the console, moving to the next port when the default one is busy.
///
/// A refused start because "8788 is in use" is the kind of detail that makes an
/// operator give up; nine attempts cost nothing and the chosen URL is printed.
async fn bind_console(listen: SocketAddr) -> anyhow::Result<(tokio::net::TcpListener, SocketAddr)> {
    match tokio::net::TcpListener::bind(listen).await {
        Ok(listener) => {
            let bound = listener.local_addr()?;
            Ok((listener, bound))
        }
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse && listen.port() != 0 => {
            for offset in 1..=9u16 {
                let Some(port) = listen.port().checked_add(offset) else {
                    break;
                };
                let candidate = SocketAddr::new(listen.ip(), port);
                if let Ok(listener) = tokio::net::TcpListener::bind(candidate).await {
                    let bound = listener.local_addr()?;
                    eprintln!("port {} is busy, using {bound} instead", listen.port());
                    return Ok((listener, bound));
                }
            }
            Err(anyhow::anyhow!(
                "cannot bind the console on {listen} (and the next 9 ports are busy): {error}"
            ))
        }
        Err(error) => Err(anyhow::anyhow!(
            "cannot bind the console on {listen}: {error}"
        )),
    }
}

fn banner(app: &App, listen: SocketAddr) {
    eprintln!("aegis ui — engagement \"{}\"", app.session.engagement);
    eprintln!("  target  : {}", app.session.target);
    eprintln!("  console : http://{listen}/auth?token={}", app.token);
    eprintln!("  token   : {}  (required on every API call)", app.token);
    eprintln!("  proxy   : {}", app.session.proxy_description());
    eprintln!("  sandbox : {}", app.session.sandbox().describe());
    eprintln!(
        "  audit   : {}",
        if app.session.proxy.audit().is_signed() {
            "signed hash chain"
        } else {
            "hash chain, unsigned"
        }
    );
    eprintln!("  Ctrl-C to stop.");
}

fn spawn_mission(app: Arc<App>) {
    let session = Arc::clone(&app.session);
    std::thread::spawn(move || {
        let result = session.mission().and_then(|mut mission| {
            let outcome = mission.run();
            let reports = session.reports(&outcome)?;
            Ok((outcome, reports))
        });

        match result {
            Ok((outcome, reports)) => {
                eprintln!(
                    "mission stopped: {} — {} action(s), {} refusal(s), {} finding(s)",
                    outcome.stop.as_str(),
                    outcome.steps,
                    outcome.denials,
                    outcome.findings.len()
                );
                if let Ok(mut slot) = app.reports.lock() {
                    *slot = Some(reports);
                }
            }
            Err(error) => {
                app.session.control.publish(MissionEvent::Error {
                    message: format!("{error:#}"),
                });
            }
        }
        app.finished.store(true, Ordering::SeqCst);
    });
}

async fn shutdown(app: Arc<App>) {
    let _ = tokio::signal::ctrl_c().await;
    eprintln!("\nstopping: aborting the mission");
    app.session.control.abort();
}

fn routes(app: Arc<App>) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/app.css", get(stylesheet))
        .route("/app.js", get(script))
        .route("/favicon.ico", get(favicon))
        .route("/auth", get(auth_cookie))
        .route("/api/session", get(api_session))
        .route("/api/chat", post(api_chat))
        .route("/api/control", post(api_control))
        .route("/api/approvals/{id}", post(api_approval))
        .route("/api/events", get(api_events))
        .route("/api/guard", get(api_guard_events))
        .route("/api/guard/state", get(api_guard_state))
        .route("/api/report.md", get(api_report_markdown))
        .route("/api/report.json", get(api_report_json))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&app),
            require_token,
        ))
        .with_state(app)
}

/// The single gate in front of every route but `/auth`.
async fn require_token(State(app): State<Arc<App>>, request: Request, next: Next) -> Response {
    if request.uri().path() == "/auth" {
        return next.run(request).await;
    }
    if !app.authorized(request.headers()) {
        return (
            StatusCode::UNAUTHORIZED,
            [("www-authenticate", "Bearer realm=\"aegis\"")],
            "unauthorized: open the URL printed by `aegis ui`\n",
        )
            .into_response();
    }

    if !matches!(*request.method(), Method::GET | Method::HEAD) {
        if !App::same_origin(&app, request.headers()) {
            return (StatusCode::FORBIDDEN, "cross-origin request refused\n").into_response();
        }
        if !App::is_json(request.headers()) {
            return (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "state changes require content-type: application/json\n",
            )
                .into_response();
        }
    }

    next.run(request).await
}

#[derive(Debug, Deserialize)]
struct AuthQuery {
    token: String,
}

async fn auth_cookie(State(app): State<Arc<App>>, Query(query): Query<AuthQuery>) -> Response {
    if !constant_time_eq(&query.token, &app.token) {
        return (StatusCode::UNAUTHORIZED, "invalid session token\n").into_response();
    }
    let cookie = format!("{COOKIE}={}; HttpOnly; SameSite=Strict; Path=/", app.token);
    (
        StatusCode::SEE_OTHER,
        [
            (header::SET_COOKIE, cookie),
            (header::LOCATION, "/".to_owned()),
        ],
    )
        .into_response()
}

async fn index() -> Response {
    Html(INDEX).into_response()
}

async fn stylesheet() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        STYLESHEET,
    )
        .into_response()
}

async fn favicon() -> Response {
    ([(header::CONTENT_TYPE, "image/png")], FAVICON).into_response()
}

async fn script() -> Response {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        SCRIPT,
    )
        .into_response()
}

#[derive(Debug, Serialize)]
struct SessionView {
    engagement: String,
    target: String,
    scope: String,
    domains: Vec<String>,
    cidrs: Vec<String>,
    ports: Vec<String>,
    methods: Vec<String>,
    state: MissionState,
    guard: aegis_guard::ProxyStatus,
    report_ready: bool,
    finished: bool,
}

async fn api_session(State(app): State<Arc<App>>) -> Json<SessionView> {
    let summary = &app.session.summary;
    Json(SessionView {
        engagement: app.session.engagement.clone(),
        target: app.session.target.clone(),
        scope: app.session.scope_summary.clone(),
        domains: summary.domains.clone(),
        cidrs: summary.cidrs.clone(),
        ports: summary.ports.clone(),
        methods: summary.methods.clone(),
        state: app.session.control.state(),
        guard: app.session.proxy.status(),
        report_ready: app
            .reports
            .lock()
            .map(|slot| slot.is_some())
            .unwrap_or(false),
        finished: app.finished.load(Ordering::SeqCst),
    })
}

#[derive(Debug, Deserialize)]
struct ChatBody {
    text: String,
}

async fn api_chat(State(app): State<Arc<App>>, Json(body): Json<ChatBody>) -> Response {
    let text = body.text.trim().to_owned();
    if text.is_empty() {
        return (StatusCode::BAD_REQUEST, "empty message\n").into_response();
    }
    if app.finished.load(Ordering::SeqCst) {
        app.session.control.publish(MissionEvent::Chat {
            from: aegis_agent::event::AGENT.to_owned(),
            text: "the mission is over: nothing new will be proposed, the report is ready"
                .to_owned(),
        });
        return StatusCode::ACCEPTED.into_response();
    }
    app.session.operator.say(&text);
    StatusCode::ACCEPTED.into_response()
}

#[derive(Debug, Deserialize)]
struct ControlBody {
    action: String,
}

async fn api_control(State(app): State<Arc<App>>, Json(body): Json<ControlBody>) -> Response {
    let command = match body.action.as_str() {
        "pause" => OperatorCommand::Pause,
        "resume" => OperatorCommand::Resume,
        "abort" => OperatorCommand::Abort,
        other => {
            return (
                StatusCode::BAD_REQUEST,
                format!("unknown action `{other}`: pause, resume or abort\n"),
            )
                .into_response()
        }
    };
    app.session.operator.send(command);
    StatusCode::ACCEPTED.into_response()
}

#[derive(Debug, Deserialize)]
struct DecisionBody {
    decision: String,
}

async fn api_approval(
    State(app): State<Arc<App>>,
    UrlPath(id): UrlPath<u64>,
    Json(body): Json<DecisionBody>,
) -> Response {
    let command = match body.decision.as_str() {
        "approve" => OperatorCommand::Approve(id),
        "deny" => OperatorCommand::Deny(id),
        other => {
            return (
                StatusCode::BAD_REQUEST,
                format!("unknown decision `{other}`: approve or deny\n"),
            )
                .into_response()
        }
    };
    if !app.session.operator.send(command) {
        return (StatusCode::CONFLICT, "the mission is not running\n").into_response();
    }
    StatusCode::ACCEPTED.into_response()
}

async fn api_events(
    State(app): State<Arc<App>>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let (sender, receiver) = tokio::sync::mpsc::unbounded_channel::<String>();

    let snapshot = serde_json::to_string(&app.session.control.state()).unwrap_or_default();
    let _ = sender.send(snapshot);

    let events = app.session.operator.subscribe();
    std::thread::spawn(move || {
        for event in events {
            let Ok(json) = serde_json::to_string(&event) else {
                continue;
            };
            if sender.send(json).is_err() {
                break;
            }
        }
    });

    let stream = UnboundedReceiverStream::new(receiver)
        .map(|json| Ok(Event::default().event("mission").data(json)));

    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

async fn api_guard_events(
    State(app): State<Arc<App>>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let receiver = app.guard.subscribe();
    let stream = BroadcastStream::new(receiver).filter_map(|item| {
        item.ok()
            .and_then(|line| serde_json::to_string(&line).ok())
            .map(|json| Ok(Event::default().event("guard").data(json)))
    });
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

#[derive(Debug, Serialize)]
struct GuardView {
    status: aegis_guard::ProxyStatus,
    recent: Vec<GuardLine>,
}

async fn api_guard_state(State(app): State<Arc<App>>) -> Json<GuardView> {
    let recent = app
        .recent
        .lock()
        .map(|history| history.iter().cloned().collect())
        .unwrap_or_default();
    Json(GuardView {
        status: app.session.proxy.status(),
        recent,
    })
}

async fn api_report_markdown(State(app): State<Arc<App>>) -> Response {
    match app.reports.lock().ok().and_then(|slot| slot.clone()) {
        Some((markdown, _)) => (
            [(
                header::CONTENT_TYPE,
                "text/markdown; charset=utf-8".to_owned(),
            )],
            markdown,
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "no report yet\n").into_response(),
    }
}

async fn api_report_json(State(app): State<Arc<App>>) -> Response {
    match app.reports.lock().ok().and_then(|slot| slot.clone()) {
        Some((_, json)) => (
            [(header::CONTENT_TYPE, "application/json".to_owned())],
            json,
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "no report yet\n").into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_compared_without_early_exit() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "ab"));
        assert!(!constant_time_eq("", "ab"));
    }
}
