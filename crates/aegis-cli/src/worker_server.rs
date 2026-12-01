//! `aegis worker serve`: the process that actually runs commands.
//!
//! It is deliberately dull. It accepts an **argv vector**, runs it with
//! [`std::process::Command`] — never a shell — inside one directory, with a
//! timeout, a capped output and a bearer token, and returns the bytes. It knows
//! nothing about scopes: the orchestrator already asked `aegis-guard`, and this
//! process is the last line that refuses the obvious (absolute paths outside
//! the workspace, empty argv, a shell as argv[0]).
//!
//! Run it in its own container, with no Docker socket, no host mount other than
//! `/workspace`, and no route to the internet except the egress proxy.

use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Hard ceiling on the output kept per stream.
const MAX_OUTPUT_BYTES: usize = 256 * 1024;
/// Ceiling on a single command, whatever the caller asks.
const MAX_TIMEOUT_SECS: u64 = 600;
/// Environment variables passed through to the command.
const PASS_THROUGH: [&str; 6] = ["PATH", "HOME", "TMPDIR", "LANG", "TERM", "SSL_CERT_FILE"];

/// Refused by name, even though `aegis-guard` already refuses them: the worker
/// is the last process in the chain and does not trust its caller.
const LAUNCHERS: [&str; 12] = [
    "sh", "bash", "dash", "zsh", "ksh", "csh", "env", "xargs", "sudo", "su", "doas", "busybox",
];

/// Options of `aegis worker serve`.
#[derive(Debug, Clone)]
pub struct ServeOptions {
    pub listen: String,
    /// Bearer token. Generated when absent, and printed once at start-up.
    pub token: Option<String>,
    /// Directory commands run in and files are confined to.
    pub workspace: PathBuf,
    /// Proxy URL exported to the commands, so `curl` goes through the guard.
    pub proxy: Option<String>,
    pub max_output_bytes: usize,
}

#[derive(Clone)]
struct App {
    token: String,
    workspace: PathBuf,
    proxy: Option<String>,
    max_output_bytes: usize,
}

#[derive(Debug, Deserialize)]
struct ExecRequest {
    argv: Vec<String>,
    #[serde(default)]
    timeout_secs: Option<u64>,
    #[serde(default)]
    stdin: Option<String>,
}

#[derive(Debug, Serialize)]
struct ExecResponse {
    exit_code: i32,
    stdout: String,
    stderr: String,
    truncated: bool,
    duration_ms: u64,
}

#[derive(Debug, Deserialize)]
struct PathRequest {
    path: String,
}

#[derive(Debug, Deserialize)]
struct WriteRequest {
    path: String,
    content: String,
}

/// Runs the server until Ctrl-C.
pub fn run(options: ServeOptions) -> anyhow::Result<std::process::ExitCode> {
    let listen: std::net::SocketAddr = options
        .listen
        .parse()
        .map_err(|error| anyhow::anyhow!("invalid --listen {}: {error}", options.listen))?;
    if !listen.ip().is_loopback() && std::env::var_os("AEGIS_SANDBOX_ALLOW_REMOTE").is_none() {
        anyhow::bail!(
            "refusing to listen on {}: the worker is loopback-only. \
             Set AEGIS_SANDBOX_ALLOW_REMOTE=1 when it runs in its own container \
             and the network is already isolated.",
            listen
        );
    }

    let workspace = options
        .workspace
        .canonicalize()
        .map_err(|error| anyhow::anyhow!("workspace {}: {error}", options.workspace.display()))?;
    std::fs::create_dir_all(&workspace)?;

    let token = options.token.unwrap_or_else(|| {
        aegis_guard::audit::key::random_seed()
            .map(|seed| aegis_guard::audit::key::to_hex(&seed))
            .unwrap_or_else(|_| format!("{}", std::process::id()))
    });

    let app = App {
        token: token.clone(),
        workspace: workspace.clone(),
        proxy: options.proxy.clone(),
        max_output_bytes: options.max_output_bytes.clamp(1024, MAX_OUTPUT_BYTES),
    };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    eprintln!("aegis worker — executing argv only, no shell");
    eprintln!("  listen    : http://{listen}");
    eprintln!("  workspace : {}", workspace.display());
    eprintln!(
        "  proxy     : {}",
        options
            .proxy
            .as_deref()
            .unwrap_or("none (commands reach the network directly)")
    );
    eprintln!("  token     : {token}");
    eprintln!("  Ctrl-C to stop.");

    runtime.block_on(async move {
        let routes = Router::new()
            .route("/healthz", get(healthz))
            .route("/exec", post(exec))
            .route("/read", post(read))
            .route("/write", post(write))
            .with_state(Arc::new(app));
        let listener = tokio::net::TcpListener::bind(listen).await?;
        axum::serve(listener, routes)
            .with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await?;
        Ok(std::process::ExitCode::SUCCESS)
    })
}

async fn healthz(State(app): State<Arc<App>>) -> Response {
    Json(json!({
        "ok": true,
        "workspace": app.workspace.display().to_string(),
        "proxy": app.proxy,
    }))
    .into_response()
}

async fn exec(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(request): Json<ExecRequest>,
) -> Response {
    if !authorized(&app, &headers) {
        return fail(StatusCode::UNAUTHORIZED, "missing or wrong bearer token");
    }
    let app = Arc::clone(&app);
    let result = tokio::task::spawn_blocking(move || run_command(&app, request)).await;
    match result {
        Ok(Ok(response)) => Json(response).into_response(),
        Ok(Err(message)) => fail(StatusCode::BAD_REQUEST, &message),
        Err(error) => fail(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string()),
    }
}

async fn read(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(request): Json<PathRequest>,
) -> Response {
    if !authorized(&app, &headers) {
        return fail(StatusCode::UNAUTHORIZED, "missing or wrong bearer token");
    }
    let path = match resolve(&app.workspace, &request.path) {
        Ok(path) => path,
        Err(message) => return fail(StatusCode::BAD_REQUEST, &message),
    };
    match std::fs::read(&path) {
        Ok(bytes) => {
            let text = String::from_utf8_lossy(&bytes[..bytes.len().min(app.max_output_bytes)])
                .into_owned();
            Json(json!({ "content": text })).into_response()
        }
        Err(error) => fail(StatusCode::NOT_FOUND, &error.to_string()),
    }
}

async fn write(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(request): Json<WriteRequest>,
) -> Response {
    if !authorized(&app, &headers) {
        return fail(StatusCode::UNAUTHORIZED, "missing or wrong bearer token");
    }
    let path = match resolve(&app.workspace, &request.path) {
        Ok(path) => path,
        Err(message) => return fail(StatusCode::BAD_REQUEST, &message),
    };
    if let Some(parent) = path.parent() {
        if let Err(error) = std::fs::create_dir_all(parent) {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string());
        }
    }
    match std::fs::write(&path, request.content.as_bytes()) {
        Ok(()) => Json(json!({ "bytes": request.content.len() })).into_response(),
        Err(error) => fail(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string()),
    }
}

fn authorized(app: &App, headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|value| value.trim() == app.token)
}

fn fail(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

/// Maps `/workspace/x` (the path the agent sees) onto the real workspace, and
/// refuses anything that escapes it.
fn resolve(workspace: &Path, requested: &str) -> Result<PathBuf, String> {
    let requested = requested.trim();
    if requested.is_empty() {
        return Err("empty path".to_owned());
    }
    let relative = match requested.strip_prefix("/workspace/") {
        Some(rest) => rest,
        None if requested == "/workspace" => "",
        None if requested.starts_with('/') => {
            return Err(format!(
                "`{requested}` is an absolute path outside /workspace"
            ));
        }
        None => requested,
    };
    let relative = Path::new(relative.trim_start_matches('/'));
    if relative.components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return Err(format!("`{requested}` escapes the workspace"));
    }
    Ok(workspace.join(relative))
}

fn run_command(app: &App, request: ExecRequest) -> Result<ExecResponse, String> {
    if request.argv.is_empty() {
        return Err("empty argv".to_owned());
    }
    if request.argv.iter().any(|argument| argument.contains('\0')) {
        return Err("NUL byte in argv".to_owned());
    }
    let program = &request.argv[0];
    if program.contains('/') && !program.starts_with("/usr/") && !program.starts_with("/bin/") {
        return Err(format!(
            "program path `{program}` is not under /usr or /bin"
        ));
    }
    let basename = program.rsplit('/').next().unwrap_or(program.as_str());
    if LAUNCHERS.contains(&basename) {
        return Err(format!(
            "`{basename}` is a shell or launcher: the worker executes argv, it never interprets"
        ));
    }
    let timeout = Duration::from_secs(
        request
            .timeout_secs
            .unwrap_or(60)
            .clamp(1, MAX_TIMEOUT_SECS),
    );

    let mut command = Command::new(program);
    command
        .args(&request.argv[1..])
        .current_dir(&app.workspace)
        .env_clear()
        .stdin(if request.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for key in PASS_THROUGH {
        if let Ok(value) = std::env::var(key) {
            command.env(key, value);
        }
    }
    if let Some(proxy) = &app.proxy {
        command
            .env("http_proxy", proxy)
            .env("https_proxy", proxy)
            .env("HTTP_PROXY", proxy)
            .env("HTTPS_PROXY", proxy);
    }

    let started = Instant::now();
    let mut child = command
        .spawn()
        .map_err(|error| format!("cannot start `{program}`: {error}"))?;

    if let Some(input) = request.stdin.clone() {
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(input.as_bytes());
        }
    }

    let limit = app.max_output_bytes;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_reader = std::thread::spawn(move || read_capped(stdout, limit));
    let err_reader = std::thread::spawn(move || read_capped(stderr, limit));

    let deadline = started + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(error) => return Err(format!("waiting for `{program}`: {error}")),
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            timed_out = true;
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };

    let (out, out_truncated) = out_reader.join().unwrap_or_default();
    let (err, err_truncated) = err_reader.join().unwrap_or_default();
    let duration_ms = started.elapsed().as_millis() as u64;

    let exit_code = match status {
        Some(status) => status.code().unwrap_or(-1),
        None => 124,
    };
    let mut stderr_text = String::from_utf8_lossy(&err).into_owned();
    if timed_out {
        stderr_text.push_str(&format!(
            "\n[worker killed the command after {} s]",
            timeout.as_secs()
        ));
    }
    Ok(ExecResponse {
        exit_code,
        stdout: String::from_utf8_lossy(&out).into_owned(),
        stderr: stderr_text,
        truncated: out_truncated || err_truncated || timed_out,
        duration_ms,
    })
}

fn read_capped(stream: Option<impl Read>, limit: usize) -> (Vec<u8>, bool) {
    let Some(stream) = stream else {
        return (Vec::new(), false);
    };
    let mut buffer = Vec::new();
    let mut truncated = false;
    let mut reader = stream.take(limit as u64 + 1);
    if reader.read_to_end(&mut buffer).is_err() {
        return (buffer, true);
    }
    if buffer.len() > limit {
        buffer.truncate(limit);
        truncated = true;
    }
    (buffer, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(workspace: PathBuf) -> App {
        App {
            token: "t".to_owned(),
            workspace,
            proxy: None,
            max_output_bytes: 4096,
        }
    }

    fn temp_workspace(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("aegis-worker-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&path).expect("mkdir");
        path.canonicalize().expect("canonical")
    }

    #[test]
    fn a_path_that_escapes_the_workspace_is_refused() {
        let workspace = temp_workspace("escape");
        for bad in [
            "../etc/passwd",
            "/etc/passwd",
            "/workspace/../../etc/passwd",
        ] {
            assert!(resolve(&workspace, bad).is_err(), "{bad} must be refused");
        }
        let good = resolve(&workspace, "/workspace/notes.txt").expect("ok");
        assert_eq!(good, workspace.join("notes.txt"));
        std::fs::remove_dir_all(&workspace).ok();
    }

    #[test]
    fn a_command_runs_without_a_shell() {
        let workspace = temp_workspace("exec");
        let response = run_command(
            &app(workspace.clone()),
            ExecRequest {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    "echo should-not-run".to_owned(),
                ],
                timeout_secs: Some(5),
                stdin: None,
            },
        );
        // The worker refuses a shell even if the orchestrator asks for one.
        let error = response.expect_err("refused");
        assert!(error.contains("shell or launcher"), "{error}");

        let echo = run_command(
            &app(workspace.clone()),
            ExecRequest {
                argv: vec!["/bin/echo".to_owned(), "hello".to_owned()],
                timeout_secs: Some(5),
                stdin: None,
            },
        )
        .expect("ran");
        assert_eq!(echo.stdout.trim(), "hello");
        assert_eq!(echo.exit_code, 0);
        std::fs::remove_dir_all(&workspace).ok();
    }

    #[test]
    fn a_command_that_overstays_is_killed_and_reported() {
        let workspace = temp_workspace("timeout");
        let response = run_command(
            &app(workspace.clone()),
            ExecRequest {
                argv: vec!["/bin/sleep".to_owned(), "5".to_owned()],
                timeout_secs: Some(1),
                stdin: None,
            },
        )
        .expect("ran");
        assert_eq!(response.exit_code, 124);
        assert!(response.truncated);
        assert!(response.stderr.contains("killed"));
        std::fs::remove_dir_all(&workspace).ok();
    }

    #[test]
    fn a_huge_output_is_capped() {
        let workspace = temp_workspace("cap");
        let mut app = app(workspace.clone());
        app.max_output_bytes = 1024;
        let big = workspace.join("big.txt");
        std::fs::write(&big, "x".repeat(20_000)).expect("write");
        let response = run_command(
            &app,
            ExecRequest {
                argv: vec!["/bin/cat".to_owned(), "big.txt".to_owned()],
                timeout_secs: Some(10),
                stdin: None,
            },
        )
        .expect("ran");
        assert!(response.stdout.len() <= 1024);
        assert!(response.truncated);
        std::fs::remove_dir_all(&workspace).ok();
    }

    #[test]
    fn a_program_outside_bin_is_refused() {
        let workspace = temp_workspace("program");
        let error = run_command(
            &app(workspace.clone()),
            ExecRequest {
                argv: vec!["/tmp/evil".to_owned()],
                timeout_secs: Some(1),
                stdin: None,
            },
        )
        .expect_err("refused");
        assert!(error.contains("not under /usr or /bin"));
        std::fs::remove_dir_all(&workspace).ok();
    }

    #[test]
    fn the_token_gate_is_exact() {
        let app = app(PathBuf::from("/tmp"));
        let mut headers = HeaderMap::new();
        assert!(!authorized(&app, &headers));
        headers.insert("authorization", "Bearer t".parse().expect("header"));
        assert!(authorized(&app, &headers));
        headers.insert("authorization", "Bearer tt".parse().expect("header"));
        assert!(!authorized(&app, &headers));
    }
}
