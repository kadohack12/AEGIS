//! One-shot HTTP/1.1 server used by the provider tests.
//!
//! It answers exactly one request and returns the raw request bytes, so a test
//! can assert on the headers and the body that the client really sent, without
//! adding a mock-server dependency.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread::{self, JoinHandle};

pub struct TestServer {
    pub url: String,
    handle: JoinHandle<String>,
}

pub struct Reply {
    pub status: u16,
    pub body: String,
}

impl Reply {
    pub fn json(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            body: body.into(),
        }
    }
}

impl TestServer {
    /// Bind on an ephemeral loopback port; `url` is the `/v1` base.
    pub fn start(reply: Reply) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let address = listener.local_addr().expect("test server address");
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept one connection");
            let request = read_request(&mut stream);
            let response = format!(
                "HTTP/1.1 {} {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                reply.status,
                reason(reply.status),
                reply.body.len(),
                reply.body
            );
            stream
                .write_all(response.as_bytes())
                .expect("write response");
            stream.flush().ok();
            request
        });
        Self {
            url: format!("http://{address}/v1"),
            handle,
        }
    }

    /// Wait for the client and return the request it sent.
    pub fn request(self) -> String {
        self.handle.join().expect("test server thread")
    }
}

fn read_request(stream: &mut std::net::TcpStream) -> String {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let read = stream.read(&mut chunk).expect("read request");
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(head_end) = find_headers_end(&buffer) {
            let headers = String::from_utf8_lossy(&buffer[..head_end]).to_ascii_lowercase();
            let length = content_length(&headers);
            if buffer.len() >= head_end + 4 + length {
                break;
            }
        }
    }
    String::from_utf8_lossy(&buffer).into_owned()
}

fn find_headers_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn content_length(headers: &str) -> usize {
    headers
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(0)
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}
