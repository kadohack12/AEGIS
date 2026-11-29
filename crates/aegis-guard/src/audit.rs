//! Structured, append-only audit trail for the egress proxy.
//!
//! Every proxied request produces exactly one JSON line, allowed or blocked.
//! The sink is shared by several threads, so it sits behind a mutex and is
//! flushed after each line: a crash must not swallow the last decision.

use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

/// One proxied request, allowed or blocked.
#[derive(Debug, Clone, Serialize)]
pub struct AuditEntry {
    /// Unix epoch milliseconds.
    pub ts_ms: u64,
    pub engagement: String,
    /// `http`, `connect` or `socks5`.
    pub protocol: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    pub host: String,
    pub port: u16,
    /// Every address the resolver returned, whether it was accepted or not.
    pub resolved: Vec<String>,
    pub tier: u8,
    /// `allow` or `deny`.
    pub verdict: &'static str,
    /// Stable reason code: `in_scope`, `reserved_address`, `rate_limited`, …
    pub code: String,
    pub status: u16,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub duration_ms: u64,
}

impl AuditEntry {
    #[must_use]
    pub fn new(engagement: &str, protocol: &'static str, host: &str, port: u16) -> Self {
        Self {
            ts_ms: now_ms(),
            engagement: engagement.to_owned(),
            protocol,
            method: None,
            host: host.to_owned(),
            port,
            resolved: Vec::new(),
            tier: 0,
            verdict: "deny",
            code: "unknown".to_owned(),
            status: 0,
            bytes_up: 0,
            bytes_down: 0,
            duration_ms: 0,
        }
    }

    #[must_use]
    pub fn allow(mut self, code: &str, status: u16) -> Self {
        self.verdict = "allow";
        self.code = code.to_owned();
        self.status = status;
        self
    }

    #[must_use]
    pub fn deny(mut self, code: &str, status: u16) -> Self {
        self.verdict = "deny";
        self.code = code.to_owned();
        self.status = status;
        self
    }

    #[must_use]
    pub fn with_method(mut self, method: &str) -> Self {
        self.method = Some(method.to_owned());
        self
    }

    #[must_use]
    pub fn with_tier(mut self, tier: u8) -> Self {
        self.tier = tier;
        self
    }

    #[must_use]
    pub fn with_resolved<S: AsRef<str>>(mut self, addresses: &[S]) -> Self {
        self.resolved = addresses.iter().map(|a| a.as_ref().to_owned()).collect();
        self
    }

    #[must_use]
    pub fn with_traffic(mut self, up: u64, down: u64, duration_ms: u64) -> Self {
        self.bytes_up = up;
        self.bytes_down = down;
        self.duration_ms = duration_ms;
        self
    }
}

/// Append-only JSONL sink shared by every proxy thread.
pub struct AuditLog {
    sink: Mutex<Box<dyn Write + Send>>,
}

impl fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditLog").finish_non_exhaustive()
    }
}

impl AuditLog {
    /// Appends to `path`, creating the file when missing.
    pub fn file(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            sink: Mutex::new(Box::new(BufWriter::new(file))),
        })
    }

    /// Writes JSONL to stderr, for foreground runs.
    #[must_use]
    pub fn stderr() -> Self {
        Self {
            sink: Mutex::new(Box::new(io::stderr())),
        }
    }

    /// Drops every entry; used by tests and by `--audit-log none`.
    #[must_use]
    pub fn discard() -> Self {
        Self {
            sink: Mutex::new(Box::new(io::sink())),
        }
    }

    /// Serialises and flushes one entry. Never panics: a broken audit sink must
    /// not turn into an availability bug.
    pub fn record(&self, entry: &AuditEntry) {
        let Ok(line) = serde_json::to_string(entry) else {
            return;
        };
        if let Ok(mut sink) = self.sink.lock() {
            let _ = writeln!(sink, "{line}");
            let _ = sink.flush();
        }
    }
}

/// Current time as Unix epoch milliseconds.
#[must_use]
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_serialise_to_one_json_line() {
        let entry = AuditEntry::new("ACME", "http", "acme.example", 443)
            .with_method("GET")
            .with_tier(1)
            .with_resolved(&["203.0.113.10"])
            .allow("in_scope", 200)
            .with_traffic(120, 4096, 42);

        let line = serde_json::to_string(&entry).unwrap();
        assert!(!line.contains('\n'));
        assert!(line.contains("\"verdict\":\"allow\""));
        assert!(line.contains("\"code\":\"in_scope\""));
        assert!(line.contains("\"resolved\":[\"203.0.113.10\"]"));
        assert!(line.contains("\"bytes_down\":4096"));
    }

    #[test]
    fn denials_are_marked_as_such() {
        let entry =
            AuditEntry::new("ACME", "socks5", "169.254.169.254", 80).deny("reserved_address", 403);
        let line = serde_json::to_string(&entry).unwrap();
        assert!(line.contains("\"verdict\":\"deny\""));
        assert!(line.contains("\"code\":\"reserved_address\""));
        assert!(!line.contains("\"method\""));
    }

    #[test]
    fn a_file_sink_appends_one_line_per_entry() {
        let dir = std::env::temp_dir().join(format!("aegis-audit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");
        let _ = std::fs::remove_file(&path);

        let log = AuditLog::file(&path).unwrap();
        log.record(&AuditEntry::new("ACME", "http", "a.example", 80).allow("in_scope", 200));
        log.record(&AuditEntry::new("ACME", "http", "b.example", 80).deny("not_in_scope", 403));

        let body = std::fs::read_to_string(&path).unwrap();
        assert_eq!(body.lines().count(), 2);
        assert!(body.lines().next().unwrap().contains("a.example"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
