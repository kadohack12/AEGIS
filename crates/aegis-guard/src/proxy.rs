//! Egress proxy: the only path from the sandbox to the network.
//!
//! The proxy speaks three protocols on purpose:
//!
//! * HTTP forward proxying (absolute-form request lines);
//! * `CONNECT` tunnelling, which every HTTPS client uses;
//! * SOCKS5 `CONNECT`, so tools that cannot use an HTTP proxy still work.
//!
//! Whatever the protocol, one pipeline runs:
//!
//! 1. the request is turned into an [`Action`] and assessed by the
//!    [`PolicyEngine`] (scope, tier, approval);
//! 2. the global circuit breaker and rate limiter are consulted;
//! 3. the hostname is resolved **once**, every returned address is validated
//!    against the scope, and the TCP connection is opened to one of those
//!    addresses — never to a second lookup of the name. That is the DNS
//!    pinning that defeats rebinding;
//! 4. the outcome is written to the audit trail, allowed or blocked.
//!
//! The worker container has no route to the Internet: if the proxy refuses,
//! the packet does not exist.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use aegis_core::{validate_domain, Action, ActionKind, HttpMethod, Target};
use tracing::{debug, warn};

use crate::audit::{now_ms, AuditEntry, AuditLog};
use crate::circuit_breaker::{BreakerConfig, CircuitBreaker, Sample};
use crate::policy::{Decision, PolicyEngine};
use crate::ratelimit::{LimitVerdict, RateLimiter};

const MAX_HEAD_BYTES: usize = 16 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_CONNECTIONS: usize = 256;

/// A refusal, with the reason code written to the audit trail.
#[derive(Debug, Clone)]
pub struct Denial {
    /// Stable code shared with the audit trail and the HTTP body.
    pub code: String,
    /// HTTP status returned to the client (also used for SOCKS5 errors).
    pub status: u16,
    pub tier: u8,
    pub resolved: Vec<String>,
}

impl Denial {
    #[must_use]
    pub fn new(code: &str, status: u16) -> Self {
        Self {
            code: code.to_owned(),
            status,
            tier: 0,
            resolved: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_tier(mut self, tier: u8) -> Self {
        self.tier = tier;
        self
    }

    #[must_use]
    pub fn with_resolved(mut self, addresses: &[SocketAddr]) -> Self {
        self.resolved = addresses.iter().map(ToString::to_string).collect();
        self
    }
}

/// Shared state behind every proxy listener.
pub struct Proxy {
    engine: Arc<PolicyEngine>,
    breaker: Mutex<CircuitBreaker>,
    limiter: Mutex<RateLimiter>,
    audit: Arc<AuditLog>,
    active: AtomicUsize,
}

/// What a dashboard may show about the guard.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ProxyStatus {
    /// `closed`, `open` or `half_open`.
    pub breaker: String,
    pub max_rps: u32,
    pub issued: u64,
    pub max_requests: Option<u64>,
}

impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Proxy")
            .field("engagement", &self.engine.engagement())
            .finish_non_exhaustive()
    }
}

impl Proxy {
    #[must_use]
    pub fn new(engine: Arc<PolicyEngine>, audit: Arc<AuditLog>) -> Self {
        let max_rps = engine.constraints().max_rps;
        let max_requests = engine.constraints().max_requests;
        Self {
            engine,
            breaker: Mutex::new(CircuitBreaker::new(BreakerConfig::default())),
            limiter: Mutex::new(RateLimiter::new(max_rps, max_requests)),
            audit,
            active: AtomicUsize::new(0),
        }
    }

    #[must_use]
    pub fn audit(&self) -> &AuditLog {
        &self.audit
    }

    #[must_use]
    pub fn engine(&self) -> &PolicyEngine {
        &self.engine
    }

    /// Breaker state and rate budget, for a dashboard. Read-only: reading the
    /// state never changes what the proxy allows.
    #[must_use]
    pub fn status(&self) -> ProxyStatus {
        let breaker = self
            .breaker
            .lock()
            .map_or(crate::circuit_breaker::BreakerState::Closed, |breaker| {
                breaker.state()
            });
        let (issued, max_requests) = self.limiter.lock().map_or((0, None), |limiter| {
            (limiter.issued(), limiter.max_requests())
        });
        ProxyStatus {
            breaker: breaker.as_str().to_owned(),
            max_rps: self.engine.constraints().max_rps,
            issued,
            max_requests,
        }
    }

    /// Waits until no handler is still running, and returns `false` on timeout.
    ///
    /// A handler writes its audit record *after* it has handed the last byte to
    /// the client, because the record carries the byte counts. A mission that
    /// stops right after its final answer can therefore exit before that write:
    /// the report would be built from a trail missing the last entry, and the
    /// signature check would disagree with the operator's screen. Draining
    /// before the report closes that window. A connection kept open by the
    /// client bounds the wait by `timeout`, never by the client.
    pub fn drain(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while self.active.load(Ordering::Acquire) > 0 {
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
        true
    }

    /// Serves HTTP forward proxying and `CONNECT` on `listener`, one thread per
    /// connection. Blocks forever.
    pub fn serve_http(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        for incoming in listener.incoming() {
            let Ok(client) = incoming else { continue };
            let proxy = Arc::clone(&self);
            thread::spawn(move || proxy.handle_http(client));
        }
        Ok(())
    }

    /// Serves SOCKS5 `CONNECT` on `listener`. Blocks forever.
    pub fn serve_socks5(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        for incoming in listener.incoming() {
            let Ok(client) = incoming else { continue };
            let proxy = Arc::clone(&self);
            thread::spawn(move || proxy.handle_socks5(client));
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // HTTP forward proxy and CONNECT
    // ------------------------------------------------------------------

    fn handle_http(self: Arc<Self>, mut client: TcpStream) {
        let Some(_slot) = Slot::acquire(&self.active) else {
            let _ = write_denial(&mut client, &Denial::new("too_many_connections", 503));
            return;
        };
        let started = Instant::now();
        let _ = client.set_read_timeout(Some(IO_TIMEOUT));

        let head = match read_head(&mut client) {
            Ok(head) if !head.is_empty() => head,
            _ => return,
        };
        let Some(line) = head.lines().next() else {
            return;
        };
        let mut parts = line.split_whitespace();
        let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
            let _ = write_denial(&mut client, &Denial::new("malformed_request", 400));
            return;
        };

        if method.eq_ignore_ascii_case("CONNECT") {
            self.handle_connect(client, target, started);
        } else {
            self.handle_forward(client, &head, method, target, started);
        }
    }

    fn handle_connect(self: &Arc<Self>, mut client: TcpStream, authority: &str, started: Instant) {
        let Some((host, port)) = parse_authority(authority, 443) else {
            let _ = write_denial(&mut client, &Denial::new("invalid_target", 400));
            return;
        };
        let kind = tunnel_kind(port);
        let mut entry = AuditEntry::new(self.engine.engagement(), "connect", &host, port);

        match self.open(&host, port, kind, None, &mut entry) {
            Ok(upstream) => {
                if write_all(&mut client, b"HTTP/1.1 200 Connection Established\r\n\r\n").is_err() {
                    return;
                }
                let (up, down) = tunnel(client, upstream);
                entry = entry
                    .with_traffic(up, down, elapsed_ms(started))
                    .allow("in_scope", 200);
                self.audit.record(&entry);
                return;
            }
            Err(denial) => {
                let _ = write_denial(&mut client, &denial);
                entry = apply_denial(entry, &denial, started);
            }
        }
        self.audit.record(&entry);
    }

    fn handle_forward(
        self: &Arc<Self>,
        mut client: TcpStream,
        head: &str,
        method: &str,
        uri: &str,
        started: Instant,
    ) {
        let Some((host, port, path)) = parse_absolute_uri(uri) else {
            let _ = write_denial(&mut client, &Denial::new("invalid_target", 400));
            return;
        };
        let mut entry =
            AuditEntry::new(self.engine.engagement(), "http", &host, port).with_method(method);

        let Ok(http_method) = method.parse::<HttpMethod>() else {
            let denial = Denial::new("method_not_allowed", 405);
            let _ = write_denial(&mut client, &denial);
            self.audit.record(&apply_denial(entry, &denial, started));
            return;
        };

        let mut upstream = match self.open(
            &host,
            port,
            ActionKind::HttpRequest,
            Some(http_method),
            &mut entry,
        ) {
            Ok(stream) => stream,
            Err(denial) => {
                let _ = write_denial(&mut client, &denial);
                self.audit.record(&apply_denial(entry, &denial, started));
                return;
            }
        };

        let host_header = if port == 80 {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let rewritten = rewrite_head(head, method, &path, &host_header);
        if write_all(&mut upstream, rewritten.as_bytes()).is_err() {
            let denial = Denial::new("connect_failed", 502);
            let _ = write_denial(&mut client, &denial);
            self.audit.record(&apply_denial(entry, &denial, started));
            return;
        }

        let mut bytes_up = rewritten.len() as u64;
        if let Some(length) = content_length(head) {
            let mut body = (&mut client).take(length);
            match io::copy(&mut body, &mut upstream) {
                Ok(copied) => bytes_up += copied,
                Err(error) => {
                    warn!(host = %host, %error, "request body forwarding failed");
                    return;
                }
            }
        }
        let _ = upstream.flush();

        let (status, bytes_down) = match relay_response(&mut upstream, &mut client) {
            Ok(result) => result,
            Err(error) => {
                warn!(host = %host, %error, "response relay failed");
                (0, 0)
            }
        };

        self.record_sample(status, elapsed_ms(started));
        entry = entry
            .with_traffic(bytes_up, bytes_down, elapsed_ms(started))
            .allow("in_scope", status);
        self.audit.record(&entry);
    }

    // ------------------------------------------------------------------
    // SOCKS5
    // ------------------------------------------------------------------

    fn handle_socks5(self: Arc<Self>, mut client: TcpStream) {
        let Some(_slot) = Slot::acquire(&self.active) else {
            let _ = socks_reply(&mut client, SOCKS5_GENERAL_FAILURE);
            return;
        };
        let started = Instant::now();
        let _ = client.set_read_timeout(Some(IO_TIMEOUT));

        if socks_handshake(&mut client).is_err() {
            return;
        }
        let Some(request) = socks_read_request(&mut client) else {
            let _ = socks_reply(&mut client, SOCKS5_COMMAND_UNSUPPORTED);
            return;
        };
        let mut entry = AuditEntry::new(
            self.engine.engagement(),
            "socks5",
            &request.host,
            request.port,
        );

        let kind = tunnel_kind(request.port);
        match self.open(&request.host, request.port, kind, None, &mut entry) {
            Ok(upstream) => {
                if socks_reply(&mut client, SOCKS5_SUCCEEDED).is_err() {
                    return;
                }
                let (up, down) = tunnel(client, upstream);
                entry = entry
                    .with_traffic(up, down, elapsed_ms(started))
                    .allow("in_scope", 200);
                self.audit.record(&entry);
                return;
            }
            Err(denial) => {
                let _ = socks_reply(&mut client, socks_status(&denial));
                entry = apply_denial(entry, &denial, started);
            }
        }
        self.audit.record(&entry);
    }

    // ------------------------------------------------------------------
    // Shared decision pipeline
    // ------------------------------------------------------------------

    /// Runs the full pipeline and returns a connected, pinned socket.
    fn open(
        &self,
        host: &str,
        port: u16,
        kind: ActionKind,
        method: Option<HttpMethod>,
        entry: &mut AuditEntry,
    ) -> Result<TcpStream, Denial> {
        let tier = self.check_request(host, port, kind, method)?;
        entry.tier = tier;

        let addresses = resolve(host, port)?;
        entry.resolved = addresses.iter().map(ToString::to_string).collect();
        self.validate_resolved(&addresses, tier)?;
        self.connect_pinned(&addresses)
    }

    /// Scope, tier and approval. No I/O, so it is cheap to unit-test.
    fn check_request(
        &self,
        host: &str,
        port: u16,
        kind: ActionKind,
        method: Option<HttpMethod>,
    ) -> Result<u8, Denial> {
        let target = build_target(host, port, kind)?;
        let mut action = Action::new(kind, target);
        if let Some(method) = method {
            action = action.with_method(method);
        }

        let assessment = self.engine.assess(&action);
        let tier = assessment.tier.as_u8();
        match assessment.decision {
            Decision::Deny => {
                return Err(Denial::new(assessment.scope.reason_code(), 403).with_tier(tier))
            }
            Decision::RequireApproval => {
                return Err(Denial::new("approval_required", 403).with_tier(tier))
            }
            Decision::Allow => {}
        }

        let mut breaker = self
            .breaker
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !breaker.allows(now_ms()) {
            return Err(Denial::new("circuit_open", 503).with_tier(tier));
        }
        drop(breaker);

        let mut limiter = self
            .limiter
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        match limiter.acquire() {
            LimitVerdict::Allowed => Ok(tier),
            LimitVerdict::RateLimited => Err(Denial::new("rate_limited", 429).with_tier(tier)),
            LimitVerdict::BudgetExhausted => {
                Err(Denial::new("budget_exhausted", 403).with_tier(tier))
            }
        }
    }

    /// Validates *every* resolved address. One bad answer poisons the name: a
    /// resolver that returns one public and one metadata address must not be
    /// allowed to choose which one we connect to.
    fn validate_resolved(&self, addresses: &[SocketAddr], tier: u8) -> Result<(), Denial> {
        for address in addresses {
            let verdict = self.engine.scope().check_resolved_ip(address.ip());
            if !verdict.is_allowed() {
                return Err(Denial::new(verdict.reason_code(), 403)
                    .with_tier(tier)
                    .with_resolved(addresses));
            }
        }
        Ok(())
    }

    /// Opens the TCP connection to an address that was already validated, never
    /// to a freshly resolved name.
    fn connect_pinned(&self, addresses: &[SocketAddr]) -> Result<TcpStream, Denial> {
        let mut last_error = None;
        for address in addresses {
            match TcpStream::connect_timeout(address, CONNECT_TIMEOUT) {
                Ok(stream) => {
                    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
                    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                    return Ok(stream);
                }
                Err(error) => last_error = Some(error),
            }
        }
        debug!(?last_error, "no pinned address accepted the connection");
        Err(Denial::new("connect_failed", 502).with_resolved(addresses))
    }

    fn record_sample(&self, status: u16, latency_ms: u64) {
        let sample = if status == 0 {
            Sample::transport_error(latency_ms)
        } else {
            Sample { status, latency_ms }
        };
        let mut breaker = self
            .breaker
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        breaker.record(sample, now_ms());
    }
}

// ----------------------------------------------------------------------
// Helpers
// ----------------------------------------------------------------------

/// Keeps the per-process connection count bounded.
struct Slot<'a>(&'a AtomicUsize);

impl<'a> Slot<'a> {
    fn acquire(counter: &'a AtomicUsize) -> Option<Self> {
        let mut current = counter.load(Ordering::Relaxed);
        loop {
            if current >= MAX_CONNECTIONS {
                return None;
            }
            match counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(Self(counter)),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn tunnel_kind(port: u16) -> ActionKind {
    if port == 443 {
        ActionKind::TlsHandshake
    } else {
        ActionKind::ServiceProbe
    }
}

fn build_target(host: &str, port: u16, kind: ActionKind) -> Result<Target, Denial> {
    let authority = match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
        _ => host.to_owned(),
    };
    if host.parse::<IpAddr>().is_err() && validate_domain(host).is_err() {
        return Err(Denial::new("invalid_target", 400));
    }
    let scheme = match kind {
        ActionKind::TlsHandshake => "https",
        _ => "http",
    };
    Target::parse(&format!("{scheme}://{authority}:{port}/"))
        .map_err(|_| Denial::new("invalid_target", 400))
}

fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>, Denial> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addresses = (host, port)
        .to_socket_addrs()
        .map_err(|error| {
            debug!(%host, %error, "resolution failed");
            Denial::new("resolution_failed", 403)
        })?
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        return Err(Denial::new("resolution_failed", 403));
    }
    Ok(addresses)
}

fn apply_denial(mut entry: AuditEntry, denial: &Denial, started: Instant) -> AuditEntry {
    entry = entry
        .with_tier(denial.tier)
        .with_traffic(0, 0, elapsed_ms(started))
        .deny(&denial.code, denial.status);
    if !denial.resolved.is_empty() {
        entry = entry.with_resolved(&denial.resolved);
    }
    entry
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Reads one HTTP head, byte by byte, so that no body byte is consumed.
fn read_head(stream: &mut TcpStream) -> io::Result<String> {
    let mut buffer = Vec::with_capacity(512);
    let mut byte = [0_u8; 1];
    while buffer.len() < MAX_HEAD_BYTES {
        let read = stream.read(&mut byte)?;
        if read == 0 {
            break;
        }
        buffer.push(byte[0]);
        if buffer.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buffer).into_owned())
}

fn write_all(stream: &mut TcpStream, bytes: &[u8]) -> io::Result<()> {
    stream.write_all(bytes)?;
    stream.flush()
}

fn write_denial(stream: &mut TcpStream, denial: &Denial) -> io::Result<()> {
    let body = format!(
        "{{\"verdict\":\"deny\",\"code\":\"{}\",\"status\":{}}}",
        denial.code, denial.status
    );
    let head = format!(
        "HTTP/1.1 {} {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        denial.status,
        reason_phrase(denial.status),
        body.len()
    );
    write_all(stream, head.as_bytes())?;
    write_all(stream, body.as_bytes())
}

const fn reason_phrase(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        429 => "Too Many Requests",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Forbidden",
    }
}

/// Parses `host`, `host:port`, `[::1]` or `[::1]:8443`.
fn parse_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = match tail {
            "" => default_port,
            _ => tail.strip_prefix(':')?.parse().ok()?,
        };
        return Some((host.to_owned(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => {
            let port = port.parse().ok()?;
            Some((host.to_owned(), port))
        }
        None => Some((authority.to_owned(), default_port)),
    }
}

/// Parses an absolute-form request URI: `http://host:port/path?query`.
fn parse_absolute_uri(uri: &str) -> Option<(String, u16, String)> {
    let rest = uri
        .strip_prefix("http://")
        .or_else(|| uri.strip_prefix("HTTP://"))?;
    let (authority, path) = match rest.find(['/', '?']) {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let (host, port) = parse_authority(authority, 80)?;
    let path = if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_owned()
    };
    Some((host, port, path))
}

fn header_lines(head: &str) -> impl Iterator<Item = &str> {
    head.lines().skip(1).filter(|line| !line.is_empty())
}

fn content_length(head: &str) -> Option<u64> {
    header_lines(head).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.eq_ignore_ascii_case("content-length") {
            value.trim().parse().ok()
        } else {
            None
        }
    })
}

/// Rebuilds the request head for the origin server: origin-form target, no
/// hop-by-hop proxy headers, one `Host`, and `Connection: close` so that the
/// response ends with EOF.
fn rewrite_head(head: &str, method: &str, path: &str, host_header: &str) -> String {
    const DROPPED: [&str; 7] = [
        "proxy-connection",
        "connection",
        "proxy-authorization",
        "keep-alive",
        "te",
        "trailer",
        "upgrade",
    ];
    let mut out = format!("{method} {path} HTTP/1.1\r\n");
    for line in header_lines(head) {
        let Some((name, _)) = line.split_once(':') else {
            continue;
        };
        let lower = name.trim().to_ascii_lowercase();
        if lower == "host" || DROPPED.contains(&lower.as_str()) {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str(&format!("Host: {host_header}\r\nConnection: close\r\n\r\n"));
    out
}

/// Copies the origin response back, returning the status code and byte count.
fn relay_response(upstream: &mut TcpStream, client: &mut TcpStream) -> io::Result<(u16, u64)> {
    let mut first = [0_u8; 1];
    let mut head = Vec::with_capacity(256);
    while head.len() < MAX_HEAD_BYTES {
        if upstream.read(&mut first)? == 0 {
            break;
        }
        head.push(first[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    if head.is_empty() {
        return Ok((0, 0));
    }
    let status = String::from_utf8_lossy(&head)
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);

    client.write_all(&head)?;
    let body = io::copy(upstream, client)?;
    client.flush()?;
    Ok((status, head.len() as u64 + body))
}

/// Copies bytes both ways until one side closes.
fn tunnel(client: TcpStream, upstream: TcpStream) -> (u64, u64) {
    let mut client_read = match client.try_clone() {
        Ok(stream) => stream,
        Err(_) => return (0, 0),
    };
    let mut client_write = client;
    let mut upstream_read = match upstream.try_clone() {
        Ok(stream) => stream,
        Err(_) => return (0, 0),
    };
    let mut upstream_write = upstream;

    let upload = thread::spawn(move || {
        let copied = io::copy(&mut client_read, &mut upstream_write).unwrap_or(0);
        let _ = upstream_write.shutdown(std::net::Shutdown::Write);
        copied
    });
    let download = io::copy(&mut upstream_read, &mut client_write).unwrap_or(0);
    let _ = client_write.shutdown(std::net::Shutdown::Write);
    let upload = upload.join().unwrap_or(0);
    (upload, download)
}

const SOCKS5_SUCCEEDED: u8 = 0x00;
const SOCKS5_GENERAL_FAILURE: u8 = 0x01;
const SOCKS5_COMMAND_UNSUPPORTED: u8 = 0x07;

fn socks_status(denial: &Denial) -> u8 {
    match denial.status {
        403 => 0x02, // connection not allowed by ruleset
        503 => SOCKS5_GENERAL_FAILURE,
        _ => SOCKS5_GENERAL_FAILURE,
    }
}

fn socks_reply(stream: &mut TcpStream, status: u8) -> io::Result<()> {
    write_all(stream, &[0x05, status, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
}

fn socks_handshake(stream: &mut TcpStream) -> io::Result<()> {
    let mut head = [0_u8; 2];
    stream.read_exact(&mut head)?;
    if head[0] != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not SOCKS5"));
    }
    let mut methods = vec![0_u8; head[1] as usize];
    stream.read_exact(&mut methods)?;
    if !methods.contains(&0x00) {
        socks_reply(stream, 0xFF)?;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "no acceptable auth method",
        ));
    }
    write_all(stream, &[0x05, 0x00])
}

struct SocksRequest {
    host: String,
    port: u16,
}

fn socks_read_request(stream: &mut TcpStream) -> Option<SocksRequest> {
    let mut head = [0_u8; 4];
    stream.read_exact(&mut head).ok()?;
    if head[0] != 0x05 || head[1] != 0x01 {
        return None;
    }
    let host = match head[3] {
        0x01 => {
            let mut raw = [0_u8; 4];
            stream.read_exact(&mut raw).ok()?;
            IpAddr::from(raw).to_string()
        }
        0x03 => {
            let mut length = [0_u8; 1];
            stream.read_exact(&mut length).ok()?;
            let mut name = vec![0_u8; length[0] as usize];
            stream.read_exact(&mut name).ok()?;
            String::from_utf8(name).ok()?
        }
        0x04 => {
            let mut raw = [0_u8; 16];
            stream.read_exact(&mut raw).ok()?;
            IpAddr::from(raw).to_string()
        }
        _ => return None,
    };
    let mut port = [0_u8; 2];
    stream.read_exact(&mut port).ok()?;
    Some(SocksRequest {
        host,
        port: u16::from_be_bytes(port),
    })
}

#[cfg(test)]
mod tests {
    use aegis_core::RoE;

    use super::*;

    fn proxy() -> Arc<Proxy> {
        let roe = RoE::from_yaml_str(
            r#"
apiVersion: aegis.dev/v1
kind: RulesOfEngagement
metadata:
  engagement: LAB
  client: LAB
  operator: test
  authorized_by: test
  valid_from: 2026-01-01T00:00:00Z
  valid_until: 2027-01-01T00:00:00Z
scope:
  domains: [lab.example]
  cidrs: [10.0.0.0/8]
  ports: [80, 443]
  methods: [GET, HEAD, POST]
constraints:
  max_rps: 1
  allow_private_ranges: true
authorization:
  tiers:
    0: auto
    1: auto
    2: human
    3: forbidden
"#,
        )
        .expect("test RoE must validate");
        Arc::new(Proxy::new(
            Arc::new(PolicyEngine::from_roe(&roe).unwrap()),
            Arc::new(AuditLog::discard()),
        ))
    }

    #[test]
    fn drain_waits_for_the_handler_that_is_still_writing_its_record() {
        let proxy = proxy();
        // The handler occupies its slot for the whole request, and writes its
        // record just before releasing it: this is the window drain must close.
        proxy.active.store(1, Ordering::Release);
        let writer = {
            let proxy = Arc::clone(&proxy);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(120));
                proxy.active.fetch_sub(1, Ordering::AcqRel);
            })
        };

        let started = Instant::now();
        assert!(proxy.drain(Duration::from_secs(2)));
        assert!(started.elapsed() >= Duration::from_millis(100));
        writer.join().expect("join");

        assert!(proxy.drain(Duration::from_millis(50)));
    }

    #[test]
    fn metadata_addresses_are_denied_even_in_lab_mode() {
        let proxy = proxy();
        let denial = proxy
            .check_request("169.254.169.254", 80, ActionKind::ServiceProbe, None)
            .unwrap_err();
        assert_eq!(denial.code, "reserved_address");
        assert_eq!(denial.status, 403);
    }

    #[test]
    fn out_of_scope_names_are_denied_before_any_resolution() {
        let proxy = proxy();
        let denial = proxy
            .check_request("evil.example", 80, ActionKind::ServiceProbe, None)
            .unwrap_err();
        assert_eq!(denial.code, "not_in_scope");
    }

    #[test]
    fn ports_outside_the_roe_are_denied() {
        let proxy = proxy();
        let denial = proxy
            .check_request("lab.example", 8080, ActionKind::ServiceProbe, None)
            .unwrap_err();
        assert_eq!(denial.code, "port_not_allowed");
    }

    #[test]
    fn intrusive_methods_need_a_human() {
        let proxy = proxy();
        let denial = proxy
            .check_request(
                "lab.example",
                80,
                ActionKind::HttpRequest,
                Some(HttpMethod::Post),
            )
            .unwrap_err();
        assert_eq!(denial.code, "approval_required");
    }

    #[test]
    fn the_global_rate_limit_applies_to_every_request() {
        let proxy = proxy();
        assert!(proxy
            .check_request(
                "lab.example",
                80,
                ActionKind::HttpRequest,
                Some(HttpMethod::Get)
            )
            .is_ok());
        let denial = proxy
            .check_request(
                "lab.example",
                80,
                ActionKind::HttpRequest,
                Some(HttpMethod::Get),
            )
            .unwrap_err();
        assert_eq!(denial.code, "rate_limited");
        assert_eq!(denial.status, 429);
    }

    #[test]
    fn every_resolved_address_is_validated() {
        let proxy = proxy();
        let good = "10.1.2.3:80".parse().unwrap();
        let outside = "8.8.8.8:80".parse().unwrap();
        assert!(proxy.validate_resolved(&[good], 1).is_ok());
        let denial = proxy.validate_resolved(&[good, outside], 1).unwrap_err();
        assert_eq!(denial.code, "not_in_scope");
    }

    #[test]
    fn authorities_are_parsed() {
        assert_eq!(
            parse_authority("example.com", 80),
            Some(("example.com".into(), 80))
        );
        assert_eq!(
            parse_authority("example.com:8443", 80),
            Some(("example.com".into(), 8443))
        );
        assert_eq!(parse_authority("[::1]:443", 80), Some(("::1".into(), 443)));
        assert_eq!(parse_authority("[::1]", 80), Some(("::1".into(), 80)));
        assert_eq!(parse_authority("user@example.com", 80), None);
        assert_eq!(parse_authority("example.com:notaport", 80), None);
        assert_eq!(parse_authority("", 80), None);
    }

    #[test]
    fn absolute_uris_are_parsed() {
        assert_eq!(
            parse_absolute_uri("http://example.com/a?b=1"),
            Some(("example.com".into(), 80, "/a?b=1".into()))
        );
        assert_eq!(
            parse_absolute_uri("http://example.com:8080"),
            Some(("example.com".into(), 8080, "/".into()))
        );
        assert_eq!(
            parse_absolute_uri("http://example.com?q=1"),
            Some(("example.com".into(), 80, "/?q=1".into()))
        );
        assert_eq!(parse_absolute_uri("https://example.com/"), None);
        assert_eq!(parse_absolute_uri("/relative"), None);
    }

    #[test]
    fn head_rewriting_drops_proxy_headers() {
        let head = "GET http://example.com/a HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\nUser-Agent: curl\r\nConnection: keep-alive\r\n\r\n";
        let rewritten = rewrite_head(head, "GET", "/a", "example.com");
        assert!(rewritten.starts_with("GET /a HTTP/1.1\r\n"));
        assert!(rewritten.contains("User-Agent: curl\r\n"));
        assert!(!rewritten.to_ascii_lowercase().contains("proxy-connection"));
        assert_eq!(rewritten.matches("Host: ").count(), 1);
        assert!(rewritten.ends_with("Connection: close\r\n\r\n"));
    }

    #[test]
    fn content_length_is_read() {
        assert_eq!(
            content_length("POST / HTTP/1.1\r\nContent-Length: 12\r\n\r\n"),
            Some(12)
        );
        assert_eq!(content_length("GET / HTTP/1.1\r\n\r\n"), None);
    }
}
