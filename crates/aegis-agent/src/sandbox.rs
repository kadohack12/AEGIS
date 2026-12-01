//! The client side of the worker sandbox.
//!
//! The agent never executes anything itself. It sends an **argv vector** to a
//! worker process that lives in its own container: no Docker socket, no host
//! filesystem, no route to the network except the egress proxy. This module is
//! the only place that talks to that worker, so "does the agent have a shell?"
//! has one answer, in one file.
//!
//! Two implementations exist:
//!
//! * [`HttpSandbox`] — the real one, speaking JSON over loopback or the compose
//!   network to `aegis worker serve`.
//! * [`NoSandbox`] — the default. It refuses every call with an actionable
//!   message, so a deployment without a worker cannot silently fall back to
//!   running commands on the host.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;

/// Absolute ceiling the client accepts from a worker.
pub const MAX_TIMEOUT_SECS: u64 = 600;
/// Cap on what the client reads back, mirroring the worker's own cap.
pub const MAX_OUTPUT_BYTES: usize = 256 * 1024;

/// One command to run in the sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellRequest {
    pub argv: Vec<String>,
    pub timeout_secs: u64,
    pub stdin: Option<String>,
}

impl ShellRequest {
    #[must_use]
    pub fn new(argv: Vec<String>) -> Self {
        Self {
            argv,
            timeout_secs: 60,
            stdin: None,
        }
    }

    #[must_use]
    pub fn with_timeout(mut self, seconds: u64) -> Self {
        self.timeout_secs = seconds.clamp(1, MAX_TIMEOUT_SECS);
        self
    }
}

/// What the sandbox returned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub duration_ms: u64,
}

impl ShellResult {
    /// Everything the operator and the sanitizer should see, bounded.
    #[must_use]
    pub fn combined(&self) -> String {
        let mut text = String::new();
        if !self.stdout.is_empty() {
            text.push_str(&self.stdout);
        }
        if !self.stderr.is_empty() {
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str("[stderr] ");
            text.push_str(&self.stderr);
        }
        if self.truncated {
            text.push_str("\n[output truncated by the worker]");
        }
        if text.chars().count() > MAX_OUTPUT_BYTES {
            let mut cut: String = text.chars().take(MAX_OUTPUT_BYTES).collect();
            cut.push_str("\n[truncated by the client]");
            return cut;
        }
        text
    }
}

/// Why a sandbox call failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SandboxError {
    #[error("no worker sandbox configured: start `aegis worker serve` and set AEGIS_SANDBOX_URL")]
    NotConfigured,
    #[error("the worker refused `{path}`: {reason}")]
    PathRefused { path: String, reason: String },
    #[error("worker transport failure: {0}")]
    Transport(String),
    #[error("worker answered {status}: {message}")]
    Rejected { status: u16, message: String },
    #[error("could not decode the worker answer: {0}")]
    Decode(String),
}

/// Anything that can run a command in an isolated worker.
pub trait Sandbox: Send + Sync {
    fn run(&self, request: &ShellRequest) -> Result<ShellResult, SandboxError>;
    fn read_file(&self, path: &str) -> Result<String, SandboxError>;
    fn write_file(&self, path: &str, content: &str) -> Result<(), SandboxError>;
    /// Human-readable description for the banner and the report.
    fn describe(&self) -> String;
}

impl std::fmt::Debug for dyn Sandbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.describe())
    }
}

/// The default: refuse, with a message that says what to do.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoSandbox;

impl Sandbox for NoSandbox {
    fn run(&self, _request: &ShellRequest) -> Result<ShellResult, SandboxError> {
        Err(SandboxError::NotConfigured)
    }

    fn read_file(&self, _path: &str) -> Result<String, SandboxError> {
        Err(SandboxError::NotConfigured)
    }

    fn write_file(&self, _path: &str, _content: &str) -> Result<(), SandboxError> {
        Err(SandboxError::NotConfigured)
    }

    fn describe(&self) -> String {
        "none (worker_shell disabled)".to_owned()
    }
}

/// JSON over HTTP to `aegis worker serve`.
pub struct HttpSandbox {
    endpoint: String,
    token: Option<String>,
    agent: ureq::Agent,
}

impl HttpSandbox {
    /// Builds a client for `endpoint` (for example `http://127.0.0.1:8789`).
    pub fn new(
        endpoint: &str,
        token: Option<String>,
        timeout: Duration,
    ) -> Result<Self, SandboxError> {
        let endpoint = endpoint.trim().trim_end_matches('/').to_owned();
        if !endpoint.starts_with("http://") && !endpoint.starts_with("https://") {
            return Err(SandboxError::Transport(format!(
                "sandbox URL must start with http:// or https://, got `{endpoint}`"
            )));
        }
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .http_status_as_error(false)
            .build()
            .new_agent();
        Ok(Self {
            endpoint,
            token,
            agent,
        })
    }

    /// Reads `AEGIS_SANDBOX_URL` and `AEGIS_SANDBOX_TOKEN`.
    pub fn from_env() -> Result<Option<Self>, SandboxError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, SandboxError> {
        let Some(url) = lookup("AEGIS_SANDBOX_URL").filter(|value| !value.trim().is_empty()) else {
            return Ok(None);
        };
        let token = lookup("AEGIS_SANDBOX_TOKEN").filter(|value| !value.trim().is_empty());
        Self::new(&url, token, Duration::from_secs(MAX_TIMEOUT_SECS + 30)).map(Some)
    }

    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    fn post(
        &self,
        route: &str,
        body: &serde_json::Value,
    ) -> Result<serde_json::Value, SandboxError> {
        let url = format!("{}{route}", self.endpoint);
        let mut call = self
            .agent
            .post(&url)
            .header("content-type", "application/json");
        if let Some(token) = &self.token {
            call = call.header("authorization", format!("Bearer {token}"));
        }
        let mut response = call
            .send(body.to_string())
            .map_err(|error| SandboxError::Transport(error.to_string()))?;
        let status = response.status().as_u16();
        let text = response
            .body_mut()
            .read_to_string()
            .map_err(|error| SandboxError::Transport(error.to_string()))?;
        if !(200..300).contains(&status) {
            let message = serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|value| {
                    value
                        .get("error")
                        .and_then(|error| error.as_str())
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| text.chars().take(200).collect());
            return Err(SandboxError::Rejected { status, message });
        }
        serde_json::from_str(&text).map_err(|error| SandboxError::Decode(error.to_string()))
    }
}

impl std::fmt::Debug for HttpSandbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpSandbox")
            .field("endpoint", &self.endpoint)
            .field(
                "token",
                &if self.token.is_some() {
                    "<set>"
                } else {
                    "<none>"
                },
            )
            .finish()
    }
}

impl Sandbox for HttpSandbox {
    fn run(&self, request: &ShellRequest) -> Result<ShellResult, SandboxError> {
        let value = self.post(
            "/exec",
            &json!({
                "argv": request.argv,
                "timeout_secs": request.timeout_secs.clamp(1, MAX_TIMEOUT_SECS),
                "stdin": request.stdin,
            }),
        )?;
        serde_json::from_value(value).map_err(|error| SandboxError::Decode(error.to_string()))
    }

    fn read_file(&self, path: &str) -> Result<String, SandboxError> {
        let value = self.post("/read", &json!({ "path": path }))?;
        value
            .get("content")
            .and_then(|content| content.as_str())
            .map(str::to_owned)
            .ok_or_else(|| SandboxError::Decode("missing `content`".to_owned()))
    }

    fn write_file(&self, path: &str, content: &str) -> Result<(), SandboxError> {
        self.post("/write", &json!({ "path": path, "content": content }))?;
        Ok(())
    }

    fn describe(&self) -> String {
        self.endpoint.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_url_means_no_sandbox_not_a_host_shell() {
        assert!(HttpSandbox::from_lookup(|_| None).expect("ok").is_none());
        let error = NoSandbox.run(&ShellRequest::new(vec!["curl".to_owned()]));
        assert_eq!(error.expect_err("refused"), SandboxError::NotConfigured);
    }

    #[test]
    fn a_url_without_scheme_is_refused() {
        let error =
            HttpSandbox::new("127.0.0.1:8789", None, Duration::from_secs(1)).expect_err("refused");
        assert!(matches!(error, SandboxError::Transport(_)));
    }

    #[test]
    fn combined_output_keeps_stdout_and_stderr_apart() {
        let result = ShellResult {
            exit_code: 7,
            stdout: "hello".to_owned(),
            stderr: "boom".to_owned(),
            truncated: true,
            duration_ms: 3,
        };
        let text = result.combined();
        assert!(text.starts_with("hello"));
        assert!(text.contains("[stderr] boom"));
        assert!(text.contains("truncated"));
    }

    #[test]
    fn a_huge_output_is_cut_by_the_client_too() {
        let result = ShellResult {
            exit_code: 0,
            stdout: "x".repeat(MAX_OUTPUT_BYTES + 100),
            stderr: String::new(),
            truncated: false,
            duration_ms: 0,
        };
        assert!(result.combined().contains("truncated by the client"));
    }
}
