//! End-to-end: the agent asks for a tool, the guard judges it, the worker runs it.
//!
//! These tests start the real `aegis worker serve` process and drive a real
//! `aegis mission`, with a mock model that only emits tool calls. Nothing is
//! stubbed between the model and the bytes on disk, which is exactly the chain
//! that broke in practice: a model that can only describe, never act.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("aegis-sandbox-{tag}-{}", std::process::id()));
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

struct Worker {
    child: Child,
    url: String,
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("a free port")
        .local_addr()
        .unwrap()
        .port()
}

fn start_worker(scratch: &Scratch) -> Worker {
    let workspace = scratch.path("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let port = free_port();
    let mut child = Command::new(env!("CARGO_BIN_EXE_aegis"))
        .args([
            "worker",
            "serve",
            "--listen",
            &format!("127.0.0.1:{port}"),
            "--workspace",
            workspace.to_str().unwrap(),
            "--token",
            TOKEN,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("aegis worker serve runs");

    let stderr = child.stderr.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Ok(line) = receiver.recv_timeout(Duration::from_secs(5)) {
            if line.contains("listen    : http://") {
                break;
            }
        } else {
            break;
        }
    }
    // Poll /healthz until it answers, so the test never races the bind. The
    // child is owned from here on, so a panic still kills and reaps it.
    let worker = Worker {
        child,
        url: format!("http://127.0.0.1:{port}"),
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if http_get(&format!("{}/healthz", worker.url)).is_some() {
            return worker;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("the worker never answered on {}", worker.url);
}

fn http_get(url: &str) -> Option<String> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let addr: SocketAddr = authority.parse().ok()?;
    let mut stream = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut body = String::new();
    stream.read_to_string(&mut body).ok()?;
    Some(body)
}

/// A target that answers every request with a directory listing.
fn start_target() -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("target binds");
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                request.push_str(&line);
            }
            let body = "<html><head><title>Index of /</title></head>\
                        <body><h1>Index of /</h1></body></html>";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });
    (port, handle)
}

fn write_script(scratch: &Scratch, replies: Vec<serde_json::Value>) -> PathBuf {
    let path = scratch.path("mock.json");
    std::fs::write(&path, serde_json::to_string(&replies).unwrap()).unwrap();
    path
}

fn call(id: &str, name: &str, arguments: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "tool_calls": [{
            "id": id,
            "name": name,
            "arguments": arguments.to_string(),
        }]
    })
}

fn run_mission(scratch: &Scratch, script: &Path, worker: &Worker, target_port: u16) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_aegis"))
        .args([
            "mission",
            "--target",
            &format!("http://127.0.0.1:{target_port}/"),
            "--mode",
            "lab",
            "--sandbox",
            &worker.url,
            "--max-steps",
            "6",
            "--out",
            scratch.path("reports").to_str().unwrap(),
            "--yes",
        ])
        .env("AEGIS_LLM_PROVIDER", "mock")
        .env("AEGIS_LLM_MOCK_SCRIPT", format!("@{}", script.display()))
        .env("AEGIS_SANDBOX_TOKEN", TOKEN)
        .env("HOME", scratch.path("home"))
        .env_remove("AEGIS_CONFIG")
        .output()
        .expect("aegis mission runs");
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn a_tool_call_reaches_the_worker_and_its_result_reaches_the_model() {
    let scratch = Scratch::new("exec");
    std::fs::create_dir_all(scratch.path("home")).unwrap();
    let (target_port, _target) = start_target();
    let worker = start_worker(&scratch);
    let script = write_script(
        &scratch,
        vec![
            call(
                "c1",
                "worker_write_file",
                serde_json::json!({
                    "path": "/workspace/notes.txt",
                    "content": "written by the agent",
                }),
            ),
            call(
                "c2",
                "worker_shell",
                serde_json::json!({ "argv": ["/bin/cat", "notes.txt"] }),
            ),
            serde_json::json!({ "content": "done" }),
        ],
    );

    let log = run_mission(&scratch, &script, &worker, target_port);
    assert!(
        scratch.path("workspace/notes.txt").is_file(),
        "the file must exist in the worker workspace\n{log}"
    );
    assert_eq!(
        std::fs::read_to_string(scratch.path("workspace/notes.txt")).unwrap(),
        "written by the agent"
    );
    assert!(log.contains("findings"), "{log}");
}

#[test]
fn a_shell_command_is_refused_before_the_worker_sees_it() {
    let scratch = Scratch::new("refused");
    std::fs::create_dir_all(scratch.path("home")).unwrap();
    let (target_port, _target) = start_target();
    let worker = start_worker(&scratch);
    let script = write_script(
        &scratch,
        vec![
            call(
                "c1",
                "worker_shell",
                serde_json::json!({ "argv": ["bash", "-c", "id > /workspace/pwned"] }),
            ),
            serde_json::json!({ "content": "the guard said no, I will stay in scope" }),
        ],
    );

    let log = run_mission(&scratch, &script, &worker, target_port);
    assert!(
        !scratch.path("workspace/pwned").exists(),
        "nothing may run when the guard refuses\n{log}"
    );
    assert!(log.contains("refusals  : 1"), "{log}");
}

#[test]
fn an_out_of_scope_url_inside_a_command_is_refused() {
    let scratch = Scratch::new("scope");
    std::fs::create_dir_all(scratch.path("home")).unwrap();
    let (target_port, _target) = start_target();
    let worker = start_worker(&scratch);
    let script = write_script(
        &scratch,
        vec![
            call(
                "c1",
                "worker_shell",
                serde_json::json!({ "argv": ["curl", "-sS", "http://evil.test/"] }),
            ),
            serde_json::json!({ "content": "out of scope, noted" }),
        ],
    );

    let log = run_mission(&scratch, &script, &worker, target_port);
    assert!(log.contains("refusals  : 1"), "{log}");
}
