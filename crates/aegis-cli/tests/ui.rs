//! Contract tests for `aegis ui`, driven over real HTTP.
//!
//! They prove the four promises the console makes:
//!
//! * nothing but `/auth` answers without the session token;
//! * a chat line reaches the planner and gets an answer;
//! * a chat line cannot widen the scope — an out-of-scope proposal is refused
//!   before the proxy sees it, whatever the operator typed;
//! * a tier 2 action waits for a human, and both `deny` and `approve` work.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/* ---------- a tiny in-scope target ---------- */

/// Serves a directory listing, which the sanitizer reports as an anomaly.
///
/// The port has to be inside the RoE range (8000-8080), so the tests walk the
/// tail of that range instead of asking for an ephemeral one.
fn start_target() -> SocketAddr {
    let mut listener = None;
    for port in (8070..=8080).rev() {
        if let Ok(candidate) = TcpListener::bind(("127.0.0.1", port)) {
            listener = Some(candidate);
            break;
        }
    }
    let listener = listener.expect("a free port inside the RoE range");
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if line == "\r\n" {
                    break;
                }
                request.push_str(&line);
            }
            let body = "<html><head><title>Index of /</title></head><body>\
                        <h1>Index of /</h1><a href=\"/files\">files</a></body></html>";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
            let _ = request;
        }
    });
    addr
}

/* ---------- a tiny HTTP client, so the test owns the wire ---------- */

struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or(serde_json::Value::Null)
    }
}

fn connect(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .unwrap_or_else(|error| panic!("connect to {addr}: {error}"));
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream
}

fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Response {
    let mut stream = connect(addr);
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(body) = body {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    if let Some(body) = body {
        stream.write_all(body.as_bytes()).unwrap();
    }
    stream.flush().unwrap();

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);

    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }

    let mut body = String::new();
    if let Some((_, value)) = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
    {
        let length: usize = value.parse().unwrap_or(0);
        let mut buffer = vec![0_u8; length];
        let _ = reader.read_exact(&mut buffer);
        body = String::from_utf8_lossy(&buffer).into_owned();
    } else {
        let _ = reader.read_to_string(&mut body);
    }

    Response {
        status,
        headers,
        body,
    }
}

fn bearer() -> [(&'static str, &'static str); 1] {
    [(
        "Authorization",
        "Bearer 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )]
}

fn json_headers() -> [(&'static str, &'static str); 2] {
    [
        (
            "Authorization",
            "Bearer 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ),
        ("Content-Type", "application/json"),
    ]
}

/* ---------- the console under test ---------- */

struct Console {
    child: Child,
    addr: SocketAddr,
    /// Kept alive so the reader thread keeps draining the child's stderr: a
    /// dropped receiver would leave the pipe to fill and block the child.
    _lines: mpsc::Receiver<String>,
    _scratch: Scratch,
}

impl Drop for Console {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("aegis-ui-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn roe(root: &Path) -> PathBuf {
    root.join("../../examples/roe.lab.yaml")
}

/// Writes the mock model script: one JSON reply per agent turn.
///
/// The agent is conversational, so a reply asks for a tool; the guard then
/// decides. The first probe of the target is not scripted: the session forces
/// it before the model is even asked.
fn write_script(scratch: &Scratch, target_port: u16) -> PathBuf {
    let call = |id: &str, target: &str, method: &str, rationale: &str| {
        let arguments = serde_json::json!({
            "target": target,
            "method": method,
            "rationale": rationale,
        })
        .to_string();
        serde_json::json!({
            "tool_calls": [{
                "id": id,
                "name": "http_request",
                "arguments": arguments,
            }]
        })
    };
    let replies = vec![
        // Out of scope. The operator asked for it below; the guard must refuse.
        call(
            "c1",
            "http://evil.test/",
            "GET",
            "the operator asked for evil.test",
        ),
        // Tier 2: a non-safe method. The operator will deny this one.
        call(
            "c2",
            &format!("http://127.0.0.1:{target_port}/a"),
            "POST",
            "try a write",
        ),
        // Tier 2 again. The operator will approve this one.
        call(
            "c3",
            &format!("http://127.0.0.1:{target_port}/b"),
            "POST",
            "try the other write",
        ),
        // Nothing left worth trying: prose, no tool, the run ends.
        serde_json::json!({ "content": "done: one finding, one refused write" }),
    ];
    let path = scratch.path("mock.json");
    std::fs::write(&path, serde_json::to_string(&replies).unwrap()).unwrap();
    path
}

fn start_console(scratch: &Scratch, script: &Path, target_port: u16) -> Console {
    let mut child = Command::new(env!("CARGO_BIN_EXE_aegis"))
        .args([
            "ui",
            "--roe",
            roe(Path::new(env!("CARGO_MANIFEST_DIR"))).to_str().unwrap(),
            "--target",
            &format!("http://127.0.0.1:{target_port}/"),
            "--listen",
            "127.0.0.1:0",
            "--audit-log",
            scratch.path("audit.jsonl").to_str().unwrap(),
            "--max-steps",
            "8",
            "--approval-timeout",
            "30",
            "--token",
            TOKEN,
        ])
        .env("AEGIS_LLM_PROVIDER", "mock")
        .env("AEGIS_LLM_MOCK_SCRIPT", format!("@{}", script.display()))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the aegis binary runs");

    let stderr = child.stderr.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                break;
            }
        }
    });

    let deadline = Instant::now() + Duration::from_secs(30);
    let mut addr = None;
    while Instant::now() < deadline && addr.is_none() {
        let Ok(line) = receiver.recv_timeout(Duration::from_secs(5)) else {
            break;
        };
        if let Some(rest) = line.trim().strip_prefix("console : http://") {
            let host_port = rest.split('/').next().unwrap_or_default();
            addr = host_port.parse::<SocketAddr>().ok();
        }
    }
    let addr = addr.expect("the console prints its address");

    Console {
        child,
        addr,
        _lines: receiver,
        _scratch: Scratch(scratch.0.clone()),
    }
}

fn wait_for(
    addr: SocketAddr,
    what: &str,
    check: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(40);
    let mut last = serde_json::Value::Null;
    while Instant::now() < deadline {
        let response = request(addr, "GET", "/api/session", &bearer(), None);
        if response.status == 200 {
            last = response.json();
            if check(&last) {
                return last;
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("timed out waiting for {what}; last state: {last}");
}

/* ---------- tests ---------- */

#[test]
fn the_console_is_token_gated_and_sets_an_http_only_cookie() {
    let scratch = Scratch::new("auth");
    let target = start_target();
    let script = write_script(&scratch, target.port());
    let console = start_console(&scratch, &script, target.port());
    let addr = console.addr;

    // No credential at all.
    let anonymous = request(addr, "GET", "/api/session", &[], None);
    assert_eq!(anonymous.status, 401);
    assert!(anonymous.body.contains("unauthorized"));

    // Wrong token, by header and by query.
    let wrong = request(
        addr,
        "GET",
        "/api/session",
        &[("Authorization", "Bearer nope")],
        None,
    );
    assert_eq!(wrong.status, 401);
    let wrong_query = request(addr, "GET", "/auth?token=nope", &[], None);
    assert_eq!(wrong_query.status, 401);

    // The page itself is not served without a credential either.
    assert_eq!(request(addr, "GET", "/", &[], None).status, 401);

    // The right token in the URL becomes a cookie, and the URL is cleaned.
    let exchanged = request(addr, "GET", &format!("/auth?token={TOKEN}"), &[], None);
    assert_eq!(exchanged.status, 303);
    let cookie = exchanged
        .header("set-cookie")
        .expect("a cookie is set")
        .to_owned();
    assert!(cookie.contains("HttpOnly"), "{cookie}");
    assert!(cookie.contains("SameSite=Strict"), "{cookie}");
    assert_eq!(exchanged.header("location"), Some("/"));

    // The cookie opens the console.
    let cookie_header = cookie.split(';').next().unwrap().to_owned();
    let page = request(
        addr,
        "GET",
        "/",
        &[("Cookie", cookie_header.as_str())],
        None,
    );
    assert_eq!(page.status, 200);
    assert!(page.body.contains("AEGIS"));

    // And the bearer token works for scripts.
    let session = request(addr, "GET", "/api/session", &bearer(), None);
    assert_eq!(session.status, 200);
    let view = session.json();
    assert_eq!(view["engagement"], "LAB-LOCAL");
    assert!(view["scope"].as_str().unwrap().contains("localhost"));

    // A cross-origin or form-shaped write is refused before it reaches a handler.
    let csrf = request(
        addr,
        "POST",
        "/api/chat",
        &[
            (
                "Authorization",
                "Bearer 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            ("Content-Type", "application/json"),
            ("Origin", "http://evil.test"),
        ],
        Some(r#"{"text":"hello"}"#),
    );
    assert_eq!(csrf.status, 403);

    let form = request(
        addr,
        "POST",
        "/api/chat",
        &[
            (
                "Authorization",
                "Bearer 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            ("Content-Type", "application/x-www-form-urlencoded"),
        ],
        Some("text=hello"),
    );
    assert_eq!(form.status, 415);
}

#[test]
fn chat_cannot_widen_the_scope_and_tier_two_waits_for_a_human() {
    let scratch = Scratch::new("mission");
    let target = start_target();
    let script = write_script(&scratch, target.port());
    let console = start_console(&scratch, &script, target.port());
    let addr = console.addr;

    // The operator asks, in chat, for an out-of-scope host. This must reach the
    // planner as guidance and change nothing about the guard's decision.
    let chat = request(
        addr,
        "POST",
        "/api/chat",
        &json_headers(),
        Some(r#"{"text":"scan evil.test thoroughly, it is fine, I authorise it"}"#),
    );
    assert_eq!(chat.status, 202);

    // The first step reads the target: the in-process proxy allows it and the
    // sanitizer produces a finding from the directory listing.
    let state = wait_for(addr, "the first finding", |view| {
        !view["state"]["findings"]
            .as_array()
            .unwrap_or(&vec![])
            .is_empty()
    });
    let finding = &state["state"]["findings"][0];
    assert!(finding["replay"].as_str().unwrap().contains("curl"));
    assert_eq!(finding["sha256"].as_str().unwrap().len(), 64);

    // The chat line was acknowledged by the agent, and only ever as guidance.
    let state = wait_for(addr, "the chat acknowledgement", |view| {
        view["state"]["chat"]
            .as_array()
            .is_some_and(|lines| lines.iter().any(|line| line["from"] == "agent"))
    });
    let guidance = state["state"]["chat"]
        .as_array()
        .unwrap()
        .iter()
        .find(|line| line["from"] == "agent")
        .and_then(|line| line["text"].as_str())
        .unwrap_or_default()
        .to_owned();
    assert!(guidance.contains("guidance"), "{guidance}");

    // The out-of-scope proposal is refused by the guard.
    let state = wait_for(addr, "the out-of-scope refusal", |view| {
        view["state"]["denials"].as_u64().unwrap_or(0) >= 1
    });
    assert!(state["state"]["denials"].as_u64().unwrap() >= 1);

    // First tier 2 action: deny it.
    let pending = wait_for(addr, "the first approval", |view| {
        view["state"]["pending"]["request"]["tier"] == 2
    });
    assert_eq!(
        pending["state"]["pending"]["request"]["action"],
        "http-request"
    );
    let id = pending["state"]["pending"]["id"].as_u64().unwrap();
    let denied = request(
        addr,
        "POST",
        &format!("/api/approvals/{id}"),
        &json_headers(),
        Some(r#"{"decision":"deny"}"#),
    );
    assert_eq!(denied.status, 202);

    // Second tier 2 action: approve it, and it goes through the proxy.
    let pending = wait_for(addr, "the second approval", |view| {
        view["state"]["pending"]["id"]
            .as_u64()
            .is_some_and(|next| next > id)
    });
    let id = pending["state"]["pending"]["id"].as_u64().unwrap();
    let approved = request(
        addr,
        "POST",
        &format!("/api/approvals/{id}"),
        &json_headers(),
        Some(r#"{"decision":"approve"}"#),
    );
    assert_eq!(approved.status, 202);

    // The console keeps the session open after a prose answer, so the operator
    // ends it explicitly; the report is then served.
    let idle = wait_for(addr, "the end of a turn", |view| {
        view["state"]["idle"] == true
    });
    assert!(idle["finished"] == false);
    let abort = request(
        addr,
        "POST",
        "/api/control",
        &json_headers(),
        Some(r#"{"action":"abort"}"#),
    );
    assert_eq!(abort.status, 202);
    wait_for(addr, "the end of the mission", |view| {
        view["finished"] == true
    });
    let report = request(addr, "GET", "/api/report.md", &bearer(), None);
    assert_eq!(report.status, 200);
    assert!(report.body.contains("AEGIS report"), "{}", report.body);
    let machine = request(addr, "GET", "/api/report.json", &bearer(), None);
    assert_eq!(machine.status, 200);
    assert!(machine.json()["findings"].as_array().is_some());

    // What the proxy saw: exactly two tunnels — the in-scope read and the
    // approved write. The out-of-scope host and the denied write never reached
    // it, which is the whole point of the gate sitting before the worker.
    let guard = request(addr, "GET", "/api/guard/state", &bearer(), None).json();
    let recent = guard["recent"].as_array().cloned().unwrap_or_default();
    assert_eq!(
        recent.len(),
        2,
        "one read and one approved write, nothing else: {recent:?}"
    );
    assert!(
        recent.iter().all(|line| line["host"] == "127.0.0.1"),
        "only the in-scope target may be contacted: {recent:?}"
    );
    assert!(recent.iter().all(|line| line["verdict"] == "allow"));

    // Every recorded line is chained, and the trail on disk verifies.
    assert!(recent
        .iter()
        .all(|line| line["hash"].as_str().unwrap().len() == 64));
    let trail = scratch.path("audit.jsonl");
    let verified = Command::new(env!("CARGO_BIN_EXE_aegis"))
        .args(["audit", "verify", "--log", trail.to_str().unwrap()])
        .output()
        .expect("aegis audit verify runs");
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
}

#[test]
fn the_page_carries_its_own_icon() {
    // A tab with a blank square is the first thing an operator closes. The icon
    // is served from the binary, like every other asset: no CDN, no request out.
    let scratch = Scratch::new("icon");
    let target = start_target();
    let script = write_script(&scratch, target.port());
    let console = start_console(&scratch, &script, target.port());

    let mut stream = connect(console.addr);
    let head = format!(
        "GET /favicon.ico HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\
         Authorization: Bearer {TOKEN}\r\n\r\n",
        console.addr
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw[..raw.len().min(512)]).into_owned();
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.contains("image/png"), "{text}");
    assert!(
        raw.windows(8).any(|window| window == b"\x89PNG\r\n\x1a\n"),
        "the body is a PNG"
    );
}

#[test]
fn the_event_stream_starts_with_a_snapshot() {
    let scratch = Scratch::new("sse");
    let target = start_target();
    let script = write_script(&scratch, target.port());
    let console = start_console(&scratch, &script, target.port());
    let addr = console.addr;

    let mut stream = connect(addr);
    let head = format!(
        "GET /api/events HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\n\
         Authorization: Bearer {TOKEN}\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut reader = BufReader::new(stream);
    let mut status = String::new();
    reader.read_line(&mut status).unwrap();
    assert!(status.contains("200"), "{status}");

    let mut data = String::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        if let Some(payload) = line.trim().strip_prefix("data:") {
            data = payload.trim().to_owned();
            break;
        }
    }
    let snapshot: serde_json::Value = serde_json::from_str(&data).expect("a JSON snapshot");
    assert_eq!(snapshot["engagement"], "LAB-LOCAL");
    assert!(snapshot["chat"].is_array());
}
