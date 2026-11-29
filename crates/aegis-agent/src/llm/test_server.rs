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

/// What a [`ProxyServer`] saw.
#[derive(Debug, Clone)]
pub struct ProxyCapture {
    /// The `CONNECT host:port HTTP/1.1` line, or the raw request if the client
    /// did not tunnel.
    pub connect_line: String,
    /// The request that travelled inside the tunnel.
    pub inner_request: String,
}

/// A one-shot CONNECT proxy, which is what ureq speaks.
///
/// It answers `CONNECT` with `200 Connection Established`, then reads the
/// tunnelled request and replies to it. A test can therefore assert both that
/// the client tunneled and what it asked for.
pub struct ProxyServer {
    pub url: String,
    handle: JoinHandle<ProxyCapture>,
}

impl ProxyServer {
    pub fn start(reply: Reply) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
        let address = listener.local_addr().expect("proxy address");
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept one connection");
            let first = read_request(&mut stream);
            let connect_line = first.lines().next().unwrap_or_default().to_owned();
            if connect_line.starts_with("CONNECT ") {
                stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .expect("acknowledge CONNECT");
                stream.flush().ok();
                let inner = read_request(&mut stream);
                write_response(&mut stream, &reply);
                ProxyCapture {
                    connect_line,
                    inner_request: inner,
                }
            } else {
                write_response(&mut stream, &reply);
                ProxyCapture {
                    connect_line,
                    inner_request: first,
                }
            }
        });
        Self {
            url: format!("http://{address}"),
            handle,
        }
    }

    pub fn capture(self) -> ProxyCapture {
        self.handle.join().expect("proxy thread")
    }
}

fn write_response(stream: &mut std::net::TcpStream, reply: &Reply) {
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
}
