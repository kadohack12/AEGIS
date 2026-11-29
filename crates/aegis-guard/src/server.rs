use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use aegis_core::{Action, ActionKind, HttpMethod, Intensity, Target};
use serde::Deserialize;

use crate::policy::PolicyEngine;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;

/// Minimal HTTP request, already de-framed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
}

/// Minimal HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: String,
}

impl Response {
    #[must_use]
    pub fn json(status: u16, body: String) -> Self {
        Self { status, body }
    }

    #[must_use]
    pub fn to_http(&self) -> Vec<u8> {
        let head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.status,
            reason_phrase(self.status),
            self.body.len()
        );
        let mut bytes = head.into_bytes();
        bytes.extend_from_slice(self.body.as_bytes());
        bytes
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Unknown",
    }
}

/// Body sent whenever the guard cannot decide. It is always a denial: a broken
/// request must never be interpreted as permission.
fn deny_body(code: &str, message: &str) -> String {
    serde_json::json!({
        "verdict": "deny",
        "scope": code,
        "approval": "forbidden",
        "tier": 3,
        "reasons": [message],
    })
    .to_string()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EvaluateRequest {
    kind: ActionKind,
    target: String,
    #[serde(default)]
    method: Option<HttpMethod>,
    #[serde(default)]
    intensity: Intensity,
    #[serde(default)]
    destructive: bool,
}

/// Pure routing function: no sockets, no clock, easy to unit-test.
#[must_use]
pub fn route(request: &Request, engine: &PolicyEngine) -> Response {
    let path = request.path.split('?').next().unwrap_or_default();

    match (request.method.as_str(), path) {
        ("GET", "/healthz") => Response::json(
            200,
            serde_json::json!({
                "status": "ok",
                "engagement": engine.engagement(),
            })
            .to_string(),
        ),
        ("GET", "/v1/scope") => {
            let summary = engine.scope().summary();
            Response::json(
                200,
                serde_json::json!({
                    "engagement": engine.engagement(),
                    "domains": summary.domains,
                    "cidrs": summary.cidrs,
                    "ports": summary.ports,
                    "methods": summary.methods,
                    "excluded_domains": summary.excluded_domains,
                    "excluded_cidrs": summary.excluded_cidrs,
                    "allow_private_ranges": summary.allow_private_ranges,
                    "port_count": summary.port_count,
                })
                .to_string(),
            )
        }
        ("POST", "/v1/evaluate") => evaluate(&request.body, engine),
        ("GET" | "POST", _) => Response::json(404, deny_body("not_found", "unknown route")),
        _ => Response::json(
            405,
            deny_body("method_not_allowed", "unsupported HTTP method"),
        ),
    }
}

fn evaluate(body: &[u8], engine: &PolicyEngine) -> Response {
    let Ok(payload) = serde_json::from_slice::<EvaluateRequest>(body) else {
        return Response::json(
            400,
            deny_body("invalid_request", "invalid JSON body or unknown field"),
        );
    };

    let Ok(target) = Target::parse(&payload.target) else {
        return Response::json(
            400,
            deny_body("invalid_target", "target rejected by the strict parser"),
        );
    };

    let mut action = Action::new(payload.kind, target);
    if let Some(method) = payload.method {
        action = action.with_method(method);
    }
    action = action.with_intensity(payload.intensity);
    if payload.destructive {
        action = action.destructive();
    }

    let assessment = engine.assess(&action);
    Response::json(
        200,
        serde_json::json!({
            "verdict": assessment.decision.as_str(),
            "tier": assessment.tier.as_u8(),
            "scope": assessment.scope.reason_code(),
            "approval": assessment.approval.as_str(),
            "reasons": assessment.reasons,
        })
        .to_string(),
    )
}

/// Parses a complete HTTP/1.1 request from a byte buffer.
pub fn parse_request(raw: &[u8]) -> Result<Request, String> {
    let head_end = find_subslice(raw, b"\r\n\r\n").ok_or("incomplete HTTP headers")?;
    let head = std::str::from_utf8(&raw[..head_end]).map_err(|_| "headers are not UTF-8")?;
    let body = &raw[head_end + 4..];

    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or("missing request line")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or("missing method")?.to_owned();
    let path = parts.next().ok_or("missing path")?.to_owned();
    let version = parts.next().ok_or("missing version")?;

    if !version.starts_with("HTTP/1.") {
        return Err("unsupported HTTP version".to_owned());
    }
    if method != "GET" && method != "POST" {
        return Err(format!("method {method} not supported"));
    }

    let mut content_length = 0_usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value
                    .trim()
                    .parse()
                    .map_err(|_| "invalid Content-Length".to_owned())?;
            }
        }
    }

    if content_length > MAX_BODY_BYTES {
        return Err("request body too large".to_owned());
    }
    if body.len() < content_length {
        return Err("incomplete request body".to_owned());
    }

    Ok(Request {
        method,
        path,
        body: body[..content_length].to_vec(),
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn read_request(stream: &mut TcpStream) -> Result<Request, String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));

    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 1024];

    loop {
        if let Some(head_end) = find_subslice(&buffer, b"\r\n\r\n") {
            let head_len = head_end + 4;
            let content_length = content_length_of(&buffer[..head_len])?;
            if buffer.len() >= head_len + content_length {
                return parse_request(&buffer[..head_len + content_length]);
            }
        }
        if buffer.len() > MAX_HEADER_BYTES + MAX_BODY_BYTES {
            return Err("request too large".to_owned());
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(format!("read failed: {error}")),
        }
    }

    parse_request(&buffer)
}

fn content_length_of(head: &[u8]) -> Result<usize, String> {
    let head = std::str::from_utf8(head).map_err(|_| "headers are not UTF-8")?;
    for line in head.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                return value
                    .trim()
                    .parse()
                    .map_err(|_| "Content-Length invalide".to_owned());
            }
        }
    }
    Ok(0)
}

fn handle_connection(stream: &mut TcpStream, engine: &PolicyEngine) -> io::Result<()> {
    let response = match read_request(stream) {
        Ok(request) => route(&request, engine),
        Err(error) => Response::json(400, deny_body("invalid_request", &error)),
    };
    tracing::debug!(status = response.status, "requete traitee par aegis-guard");
    stream.write_all(&response.to_http())?;
    stream.flush()
}

/// HTTP front-end for the policy engine.
#[derive(Debug, Clone)]
pub struct GuardServer {
    engine: Arc<PolicyEngine>,
}

impl GuardServer {
    #[must_use]
    pub fn new(engine: PolicyEngine) -> Self {
        Self {
            engine: Arc::new(engine),
        }
    }

    /// Blocks forever, serving one thread per connection.
    pub fn serve(self, listener: TcpListener) -> io::Result<()> {
        tracing::info!(engagement = self.engine.engagement(), "aegis-guard pret");
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let engine = Arc::clone(&self.engine);
            std::thread::spawn(move || {
                let _ = handle_connection(&mut stream, &engine);
            });
        }
        Ok(())
    }
}

pub fn serve(listener: TcpListener, engine: Arc<PolicyEngine>) -> io::Result<()> {
    GuardServer { engine }.serve(listener)
}

#[cfg(test)]
mod tests {
    use aegis_core::RoE;

    use super::*;

    fn engine() -> PolicyEngine {
        let roe = RoE::from_yaml_str(
            r#"
apiVersion: aegis.dev/v1
kind: RulesOfEngagement
metadata:
  engagement: TEST
  client: TEST
  operator: test
  authorized_by: test
  valid_from: 2026-01-01T00:00:00Z
  valid_until: 2027-01-01T00:00:00Z
scope:
  domains: [example.com]
  cidrs: [203.0.113.0/24]
  ports: [80, 443]
  methods: [GET, HEAD, POST]
"#,
        )
        .expect("RoE de test valide");
        PolicyEngine::from_roe(&roe).expect("politique compilable")
    }

    fn request(method: &str, path: &str, body: &str) -> Request {
        Request {
            method: method.to_owned(),
            path: path.to_owned(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn health_endpoint_reports_engagement() {
        let response = route(&request("GET", "/healthz", ""), &engine());
        assert_eq!(response.status, 200);
        assert!(response.body.contains("TEST"));
    }

    #[test]
    fn scope_endpoint_exposes_the_perimeter() {
        let response = route(&request("GET", "/v1/scope", ""), &engine());
        assert_eq!(response.status, 200);
        assert!(response.body.contains("203.0.113.0/24"));
        assert!(response.body.contains("\"port_count\":2"));
    }

    #[test]
    fn evaluate_allows_in_scope_get() {
        let body = r#"{"kind":"http-request","target":"https://example.com/","method":"GET"}"#;
        let response = route(&request("POST", "/v1/evaluate", body), &engine());
        assert_eq!(response.status, 200);
        assert!(response.body.contains("\"verdict\":\"allow\""));
        assert!(response.body.contains("\"tier\":1"));
    }

    #[test]
    fn evaluate_denies_out_of_scope_target() {
        let body = r#"{"kind":"http-request","target":"https://evil.test/"}"#;
        let response = route(&request("POST", "/v1/evaluate", body), &engine());
        assert_eq!(response.status, 200);
        assert!(response.body.contains("\"verdict\":\"deny\""));
        assert!(response.body.contains("not_in_scope"));
    }

    #[test]
    fn evaluate_requires_approval_for_post() {
        let body =
            r#"{"kind":"http-request","target":"https://example.com/login","method":"POST"}"#;
        let response = route(&request("POST", "/v1/evaluate", body), &engine());
        assert!(response.body.contains("\"verdict\":\"require_approval\""));
    }

    #[test]
    fn evaluate_denies_a_verb_outside_the_scope() {
        let body =
            r#"{"kind":"http-request","target":"https://example.com/item","method":"DELETE"}"#;
        let response = route(&request("POST", "/v1/evaluate", body), &engine());
        assert_eq!(response.status, 200);
        assert!(response.body.contains("method_not_allowed"));
        assert!(response.body.contains("\"verdict\":\"deny\""));
    }

    #[test]
    fn malformed_json_fails_closed() {
        let response = route(&request("POST", "/v1/evaluate", "{not json"), &engine());
        assert_eq!(response.status, 400);
        assert!(response.body.contains("\"verdict\":\"deny\""));
    }

    #[test]
    fn unknown_field_fails_closed() {
        let body = r#"{"kind":"http-request","target":"https://example.com/","force":true}"#;
        let response = route(&request("POST", "/v1/evaluate", body), &engine());
        assert_eq!(response.status, 400);
        assert!(response.body.contains("\"verdict\":\"deny\""));
    }

    #[test]
    fn unknown_route_is_a_denial() {
        let response = route(&request("GET", "/admin", ""), &engine());
        assert_eq!(response.status, 404);
        assert!(response.body.contains("\"verdict\":\"deny\""));
    }

    #[test]
    fn parses_a_get_request() {
        let raw = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let request = parse_request(raw).expect("valid request");
        assert_eq!(request.method, "GET");
        assert_eq!(request.path, "/healthz");
        assert!(request.body.is_empty());
    }

    #[test]
    fn parses_a_post_with_body() {
        let raw = b"POST /v1/evaluate HTTP/1.1\r\nContent-Length: 4\r\n\r\nabcd";
        let request = parse_request(raw).expect("valid request");
        assert_eq!(request.body, b"abcd");
    }

    #[test]
    fn rejects_truncated_body() {
        let raw = b"POST /v1/evaluate HTTP/1.1\r\nContent-Length: 10\r\n\r\nabcd";
        assert!(parse_request(raw).is_err());
    }

    #[test]
    fn rejects_unsupported_http_versions() {
        let raw = b"GET / HTTP/2.0\r\n\r\n";
        assert!(parse_request(raw).is_err());
    }

    #[test]
    fn serialises_a_valid_http_response() {
        let bytes = Response::json(200, "{}".to_owned()).to_http();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("Content-Length: 2\r\n"));
        assert!(text.ends_with("\r\n\r\n{}"));
    }
}
