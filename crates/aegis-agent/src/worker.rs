//! The restricted runner: the only component that touches the network.
//!
//! Design constraints, all enforced here:
//!
//! 1. **No Docker socket.** The runner is a plain HTTP-shaped executor. It
//!    never talks to the Docker API, never spawns a process and never reads the
//!    host filesystem, so compromising it gives an attacker a short, narrow
//!    HTTP client.
//! 2. **Tool whitelist.** Only the kinds in [`Runner::supported_kinds`] are
//!    executed. Everything else is refused with an explicit error, never
//!    silently skipped.
//! 3. **Bounded.** One global timeout per action and a hard output cap; the
//!    sanitizer applies its own, smaller cap on top.
//! 4. **Proxy only.** A runner cannot be constructed without an egress proxy.
//!    Every request leaves through `aegis-guard`, which is where scope, DNS
//!    pinning and the audit trail live. A missing proxy is a startup error, not
//!    a direct connection.

use std::io::Read;
use std::net::IpAddr;
use std::time::Duration;

use aegis_core::{Action, ActionKind, Host, HttpMethod};
use ureq::{Agent, Proxy};

use crate::sanitizer::ToolOutput;

/// Absolute ceiling on what the runner will read from a target.
pub const MAX_OUTPUT_BYTES: usize = 256 * 1024;
/// Default per-action timeout.
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// Where the egress proxy listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyEndpoint {
    pub host: String,
    pub port: u16,
}

impl ProxyEndpoint {
    /// Accepts `host:port` or `http://host:port`.
    pub fn parse(raw: &str) -> Result<Self, WorkerError> {
        let trimmed = raw.trim();
        let authority = trimmed
            .strip_prefix("http://")
            .or_else(|| trimmed.strip_prefix("https://"))
            .unwrap_or(trimmed);
        let authority = authority.split('/').next().unwrap_or(authority);
        let (host, port) = authority
            .rsplit_once(':')
            .ok_or_else(|| WorkerError::InvalidProxy(raw.to_owned()))?;
        let port: u16 = port
            .parse()
            .map_err(|_| WorkerError::InvalidProxy(raw.to_owned()))?;
        if host.is_empty() || port == 0 {
            return Err(WorkerError::InvalidProxy(raw.to_owned()));
        }
        Ok(Self {
            host: host.to_owned(),
            port,
        })
    }

    #[must_use]
    pub fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Runner settings.
#[derive(Debug, Clone)]
pub struct RunnerConfig {
    pub proxy: ProxyEndpoint,
    pub timeout: Duration,
    pub max_output_bytes: usize,
}

impl RunnerConfig {
    #[must_use]
    pub fn new(proxy: ProxyEndpoint) -> Self {
        Self {
            proxy,
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            max_output_bytes: MAX_OUTPUT_BYTES,
        }
    }

    /// Read settings from the environment.
    ///
    /// `AEGIS_EGRESS_PROXY` is mandatory: without it there is no way to reach a
    /// target, which is the intended failure mode.
    pub fn from_env() -> Result<Self, WorkerError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, WorkerError> {
        let proxy = lookup("AEGIS_EGRESS_PROXY").ok_or(WorkerError::NoProxy)?;
        let proxy = ProxyEndpoint::parse(&proxy)?;
        let mut config = Self::new(proxy);
        if let Some(raw) = lookup("AEGIS_WORKER_TIMEOUT_SECS") {
            let seconds: u64 = raw
                .trim()
                .parse()
                .map_err(|_| WorkerError::InvalidSetting("AEGIS_WORKER_TIMEOUT_SECS"))?;
            config.timeout = Duration::from_secs(seconds.clamp(1, 600));
        }
        if let Some(raw) = lookup("AEGIS_WORKER_MAX_OUTPUT_BYTES") {
            let bytes: usize = raw
                .trim()
                .parse()
                .map_err(|_| WorkerError::InvalidSetting("AEGIS_WORKER_MAX_OUTPUT_BYTES"))?;
            config.max_output_bytes = bytes.clamp(1024, MAX_OUTPUT_BYTES);
        }
        Ok(config)
    }
}

/// One action to execute.
#[derive(Debug, Clone)]
pub struct ToolRequest {
    pub engagement: String,
    pub action: Action,
}

#[derive(Debug, thiserror::Error)]
pub enum WorkerError {
    #[error("AEGIS_EGRESS_PROXY is not set: refusing to contact a target directly")]
    NoProxy,
    #[error("invalid proxy endpoint `{0}`")]
    InvalidProxy(String),
    #[error("invalid runner setting `{0}`")]
    InvalidSetting(&'static str),
    #[error("action kind `{0}` is not supported by this worker")]
    Unsupported(&'static str),
    #[error("transport failure: {0}")]
    Transport(String),
}

/// Absolute URL a request will hit, with the scheme forced for TLS probes and
/// IPv6 literals bracketed so the result parses.
#[must_use]
pub fn request_url(action: &Action) -> String {
    let scheme = if action.kind == ActionKind::TlsHandshake || action.target.is_https() {
        "https"
    } else {
        "http"
    };
    let host = match &action.target.host {
        Host::Ip(IpAddr::V6(v6)) => format!("[{v6}]"),
        other => other.to_string(),
    };
    let path = action.target.path.clone().unwrap_or_else(|| "/".to_owned());
    let path = if path.starts_with('/') {
        path
    } else {
        format!("/{path}")
    };
    format!("{scheme}://{host}:{}{path}", action.target.effective_port())
}

/// Executes HTTP-shaped actions through the egress proxy.
pub struct Runner {
    config: RunnerConfig,
    agent: Agent,
}

impl std::fmt::Debug for Runner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runner")
            .field("proxy", &self.config.proxy)
            .field("timeout", &self.config.timeout)
            .field("max_output_bytes", &self.config.max_output_bytes)
            .finish()
    }
}

impl Runner {
    pub fn new(config: RunnerConfig) -> Result<Self, WorkerError> {
        let proxy = Proxy::new(&format!("http://{}", config.proxy.authority()))
            .map_err(|error| WorkerError::InvalidProxy(error.to_string()))?;
        let agent = Agent::config_builder()
            .proxy(Some(proxy))
            .timeout_global(Some(config.timeout))
            .http_status_as_error(false)
            .user_agent("aegis-worker/0.3 (+https://github.com/kadohack12/AEGIS)")
            .build()
            .new_agent();
        Ok(Self { config, agent })
    }

    /// The kinds this build can actually execute.
    #[must_use]
    pub const fn supported_kinds() -> &'static [ActionKind] {
        &[
            ActionKind::HttpRequest,
            ActionKind::ContentDiscovery,
            ActionKind::ServiceProbe,
            ActionKind::TlsHandshake,
        ]
    }

    #[must_use]
    pub fn supports(kind: ActionKind) -> bool {
        Self::supported_kinds().contains(&kind)
    }

    #[must_use]
    pub fn config(&self) -> &RunnerConfig {
        &self.config
    }

    /// Execute one action and return the raw output, already truncated.
    pub fn run(&self, request: &ToolRequest) -> Result<ToolOutput, WorkerError> {
        let action = &request.action;
        if !Self::supports(action.kind) {
            return Err(WorkerError::Unsupported(action.kind.as_str()));
        }
        let url = request_url(action);
        let method = match action.kind {
            ActionKind::ServiceProbe | ActionKind::TlsHandshake => HttpMethod::Head,
            _ => action.method.unwrap_or(HttpMethod::Get),
        };

        let mut response = self
            .send(method, &url)
            .map_err(|error| WorkerError::Transport(error.to_string()))?;
        let status = response.status().as_u16();

        let cap = self.config.max_output_bytes;
        let mut raw = Vec::new();
        response
            .body_mut()
            .with_config()
            .reader()
            .take(u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|error| WorkerError::Transport(error.to_string()))?;

        let truncated = raw.len() > cap;
        let mut body = String::from_utf8_lossy(&raw[..raw.len().min(cap)]).into_owned();
        if truncated {
            let mut end = body.len().min(cap);
            while !body.is_char_boundary(end) {
                end -= 1;
            }
            body.truncate(end);
        }
        Ok(ToolOutput {
            tool: action.kind.as_str().to_owned(),
            target: url,
            status: Some(status),
            body,
            truncated,
        })
    }

    fn send(
        &self,
        method: HttpMethod,
        url: &str,
    ) -> Result<ureq::http::Response<ureq::Body>, ureq::Error> {
        match method {
            HttpMethod::Get => self.agent.get(url).call(),
            HttpMethod::Head => self.agent.head(url).call(),
            HttpMethod::Options => self.agent.options(url).call(),
            HttpMethod::Post => self.agent.post(url).send_empty(),
            HttpMethod::Put => self.agent.put(url).send_empty(),
            HttpMethod::Patch => self.agent.patch(url).send_empty(),
            HttpMethod::Delete => self.agent.delete(url).call(),
            HttpMethod::Trace => self.agent.trace(url).call(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::llm::test_server::{ProxyServer, Reply};
    use aegis_core::Target;

    fn action(kind: ActionKind, target: &str, method: Option<HttpMethod>) -> Action {
        let mut action = Action::new(kind, Target::parse(target).expect("target"));
        if let Some(method) = method {
            action = action.with_method(method);
        }
        action
    }

    fn runner_for(proxy: &str, max_output_bytes: usize) -> Runner {
        let mut config = RunnerConfig::new(ProxyEndpoint::parse(proxy).expect("proxy"));
        config.max_output_bytes = max_output_bytes;
        Runner::new(config).expect("runner")
    }

    #[test]
    fn a_runner_without_a_proxy_is_refused() {
        let error = RunnerConfig::from_lookup(|_| None).expect_err("must fail");
        assert!(matches!(error, WorkerError::NoProxy));
    }

    #[test]
    fn invalid_proxy_and_settings_are_rejected() {
        assert!(ProxyEndpoint::parse("no-port").is_err());
        assert!(ProxyEndpoint::parse(":8080").is_err());
        assert_eq!(
            ProxyEndpoint::parse("http://127.0.0.1:8080/").expect("proxy"),
            ProxyEndpoint {
                host: "127.0.0.1".to_owned(),
                port: 8080
            }
        );

        let bad_timeout = RunnerConfig::from_lookup(|key| match key {
            "AEGIS_EGRESS_PROXY" => Some("127.0.0.1:8080".to_owned()),
            "AEGIS_WORKER_TIMEOUT_SECS" => Some("soon".to_owned()),
            _ => None,
        });
        assert!(matches!(bad_timeout, Err(WorkerError::InvalidSetting(_))));
    }

    #[test]
    fn bounds_are_clamped() {
        let config = RunnerConfig::from_lookup(|key| match key {
            "AEGIS_EGRESS_PROXY" => Some("127.0.0.1:8080".to_owned()),
            "AEGIS_WORKER_TIMEOUT_SECS" => Some("100000".to_owned()),
            "AEGIS_WORKER_MAX_OUTPUT_BYTES" => Some("999999999".to_owned()),
            _ => None,
        })
        .expect("config");
        assert_eq!(config.timeout, Duration::from_secs(600));
        assert_eq!(config.max_output_bytes, MAX_OUTPUT_BYTES);
    }

    #[test]
    fn kinds_outside_the_whitelist_are_refused() {
        let runner = runner_for("127.0.0.1:9", 4096);
        let request = ToolRequest {
            engagement: "eng".to_owned(),
            action: action(ActionKind::PortScan, "http://acme.test", None),
        };
        match runner.run(&request) {
            Err(WorkerError::Unsupported(kind)) => assert_eq!(kind, "port-scan"),
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn http_requests_are_tunnelled_through_the_proxy() {
        let server = ProxyServer::start(Reply::json(200, "<title>Acme</title>"));
        let runner = runner_for(&server.url.replace("http://", ""), 4096);
        let request = ToolRequest {
            engagement: "eng".to_owned(),
            action: action(
                ActionKind::HttpRequest,
                "http://acme.test/login?next=/",
                Some(HttpMethod::Get),
            ),
        };
        let output = runner.run(&request).expect("run");
        assert_eq!(output.status, Some(200));
        assert!(output.body.contains("Acme"));
        assert_eq!(output.tool, "http-request");
        assert_eq!(output.target, "http://acme.test:80/login?next=/");

        let capture = server.capture();
        assert_eq!(capture.connect_line, "CONNECT acme.test:80 HTTP/1.1");
        assert!(
            capture
                .inner_request
                .starts_with("GET /login?next=/ HTTP/1.1"),
            "{}",
            capture.inner_request
        );
        assert!(capture
            .inner_request
            .to_ascii_lowercase()
            .contains("user-agent: aegis-worker/0.3"));
    }

    #[test]
    fn service_probes_use_head() {
        let server = ProxyServer::start(Reply::json(200, ""));
        let runner = runner_for(&server.url.replace("http://", ""), 4096);
        let request = ToolRequest {
            engagement: "eng".to_owned(),
            action: action(ActionKind::ServiceProbe, "http://acme.test", None),
        };
        runner.run(&request).expect("run");
        let capture = server.capture();
        assert_eq!(capture.connect_line, "CONNECT acme.test:80 HTTP/1.1");
        assert!(
            capture.inner_request.starts_with("HEAD / HTTP/1.1"),
            "{}",
            capture.inner_request
        );
    }

    #[test]
    fn oversized_bodies_are_cut_before_they_leave_the_worker() {
        let body = "A".repeat(9000);
        let server = ProxyServer::start(Reply::json(200, body));
        let runner = runner_for(&server.url.replace("http://", ""), 1024);
        let request = ToolRequest {
            engagement: "eng".to_owned(),
            action: action(ActionKind::HttpRequest, "http://acme.test", None),
        };
        let output = runner.run(&request).expect("run");
        assert_eq!(output.body.len(), 1024);
        assert!(output.truncated);
        server.capture();
    }

    #[test]
    fn urls_are_built_from_the_target() {
        let tls = action(ActionKind::TlsHandshake, "acme.test:8443", None);
        assert_eq!(request_url(&tls), "https://acme.test:8443/");

        let ipv6 = action(ActionKind::HttpRequest, "https://[::1]:8443/x", None);
        assert_eq!(request_url(&ipv6), "https://[::1]:8443/x");

        let bare = action(ActionKind::HttpRequest, "acme.test", None);
        assert_eq!(request_url(&bare), "http://acme.test:443/");
    }
}
