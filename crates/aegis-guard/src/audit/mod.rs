//! Structured, append-only, tamper-evident audit trail for the egress proxy.
//!
//! Every proxied request produces exactly one JSON line, allowed or blocked.
//! The sink is shared by several threads, so it sits behind a mutex and is
//! flushed after each line: a crash must not swallow the last decision.
//!
//! Each line is a [`chain::Record`]: the decision, the hash of the record
//! before it, its own sha256, and optionally an Ed25519 signature over that
//! hash. `aegis audit verify` walks the file and names the first line that no
//! longer adds up.

pub mod chain;
pub mod key;

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub use chain::{verify, Chain, Options, Record, Report, VerifyError};
pub use key::{KeyError, Signer};

/// How far back a resumed log is inspected for its last record.
const TAIL_BYTES: u64 = 1024 * 1024;

/// One proxied request, allowed or blocked.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    /// Unix epoch milliseconds.
    pub ts_ms: u64,
    pub engagement: String,
    /// `http`, `connect` or `socks5`.
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    pub host: String,
    pub port: u16,
    /// Every address the resolver returned, whether it was accepted or not.
    pub resolved: Vec<String>,
    pub tier: u8,
    /// `allow` or `deny`.
    pub verdict: String,
    /// Stable reason code: `in_scope`, `reserved_address`, `rate_limited`, …
    pub code: String,
    pub status: u16,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub duration_ms: u64,
}

impl AuditEntry {
    #[must_use]
    pub fn new(engagement: &str, protocol: &str, host: &str, port: u16) -> Self {
        Self {
            ts_ms: now_ms(),
            engagement: engagement.to_owned(),
            protocol: protocol.to_owned(),
            method: None,
            host: host.to_owned(),
            port,
            resolved: Vec::new(),
            tier: 0,
            verdict: "deny".to_owned(),
            code: "unknown".to_owned(),
            status: 0,
            bytes_up: 0,
            bytes_down: 0,
            duration_ms: 0,
        }
    }

    #[must_use]
    pub fn allow(mut self, code: &str, status: u16) -> Self {
        self.verdict = "allow".to_owned();
        self.code = code.to_owned();
        self.status = status;
        self
    }

    #[must_use]
    pub fn deny(mut self, code: &str, status: u16) -> Self {
        self.verdict = "deny".to_owned();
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

    /// True when the decision let the action through.
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        self.verdict == "allow"
    }
}

struct Sink {
    writer: Box<dyn Write + Send>,
    chain: Chain,
    signer: Option<Signer>,
}

/// Append-only JSONL sink shared by every proxy thread.
pub struct AuditLog {
    sink: Mutex<Sink>,
    /// Called with every record after it is written, so a live UI can show the
    /// decision without re-reading the file.
    tap: Option<Tap>,
}

/// A listener for written records. Never allowed to influence the write.
pub type Tap = Arc<dyn Fn(&Record) + Send + Sync>;

impl fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditLog").finish_non_exhaustive()
    }
}

impl AuditLog {
    /// Appends to `path`, creating the file when missing.
    ///
    /// An existing log is resumed: the chain continues after its last record,
    /// so a guard restart does not break the hash chain. A log whose tail does
    /// not parse is refused instead of being silently extended.
    pub fn file(path: &Path) -> io::Result<Self> {
        let chain = resume(path)?;
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            sink: Mutex::new(Sink {
                writer: Box::new(BufWriter::new(file)),
                chain,
                signer: None,
            }),
            tap: None,
        })
    }

    /// Writes JSONL to stderr, for foreground runs.
    #[must_use]
    pub fn stderr() -> Self {
        Self {
            sink: Mutex::new(Sink {
                writer: Box::new(io::stderr()),
                chain: Chain::new(),
                signer: None,
            }),
            tap: None,
        }
    }

    /// Drops every entry; used by tests and by `--audit-log none`.
    #[must_use]
    pub fn discard() -> Self {
        Self {
            sink: Mutex::new(Sink {
                writer: Box::new(io::sink()),
                chain: Chain::new(),
                signer: None,
            }),
            tap: None,
        }
    }

    /// Watches every record as it is written. The listener cannot block the
    /// write: it runs after the line is flushed, and its result is ignored.
    #[must_use]
    pub fn tap(mut self, listener: impl Fn(&Record) + Send + Sync + 'static) -> Self {
        self.tap = Some(Arc::new(listener));
        self
    }

    /// Signs every record written from now on.
    #[must_use]
    pub fn signed(mut self, signer: Signer) -> Self {
        if let Ok(sink) = self.sink.get_mut() {
            sink.signer = Some(signer);
        }
        self
    }

    /// True when the sink signs its records.
    #[must_use]
    pub fn is_signed(&self) -> bool {
        self.sink
            .lock()
            .map(|sink| sink.signer.is_some())
            .unwrap_or(false)
    }

    /// Current head hash, so a report can pin the trail it saw.
    #[must_use]
    pub fn head(&self) -> Option<String> {
        self.sink
            .lock()
            .ok()
            .map(|sink| key::to_hex(&sink.chain.head()))
    }

    /// Number of records written by this sink, including resumed ones.
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.sink.lock().map(|sink| sink.chain.seq()).unwrap_or(0)
    }

    /// Serialises, chains and flushes one entry. Never panics: a broken audit
    /// sink must not turn into an availability bug.
    pub fn record(&self, entry: &AuditEntry) {
        let Ok(mut sink) = self.sink.lock() else {
            return;
        };
        let record = sink.chain.next(entry.clone());
        let record = match &sink.signer {
            Some(signer) => record.sign(signer),
            None => record,
        };
        let Ok(line) = serde_json::to_string(&record) else {
            return;
        };
        let _ = writeln!(sink.writer, "{line}");
        let _ = sink.writer.flush();
        if let Some(tap) = &self.tap {
            let tap = Arc::clone(tap);
            let record = record.clone();
            drop(sink);
            tap(&record);
        }
    }
}

/// Reads the last record of an existing log, if there is one.
fn resume(path: &Path) -> io::Result<Chain> {
    if !path.exists() {
        return Ok(Chain::new());
    }
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok(Chain::new());
    }
    file.seek(SeekFrom::Start(len.saturating_sub(TAIL_BYTES)))?;
    let mut buffer = Vec::new();
    file.read_to_end(&mut buffer)?;
    let text = String::from_utf8_lossy(&buffer);

    let last = text
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "the audit log is unreadable"))?;

    let record: Record = serde_json::from_str(last).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the audit log ends with a record that does not parse ({error}); rotate it"),
        )
    })?;
    Chain::resume_after(&record).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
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

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("aegis-audit-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn verify_file(path: &Path, options: Options<'_>) -> Result<Report, VerifyError> {
        let file = File::open(path).unwrap();
        chain::verify(io::BufReader::new(file), options)
    }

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
        assert!(entry.is_allowed());
    }

    #[test]
    fn denials_are_marked_as_such() {
        let entry =
            AuditEntry::new("ACME", "socks5", "169.254.169.254", 80).deny("reserved_address", 403);
        let line = serde_json::to_string(&entry).unwrap();
        assert!(line.contains("\"verdict\":\"deny\""));
        assert!(line.contains("\"code\":\"reserved_address\""));
        assert!(!line.contains("\"method\""));
        assert!(!entry.is_allowed());
    }

    #[test]
    fn a_file_sink_appends_one_line_per_entry() {
        let dir = temp_dir("append");
        let path = dir.join("audit.jsonl");
        let _ = std::fs::remove_file(&path);

        let log = AuditLog::file(&path).unwrap();
        log.record(&AuditEntry::new("ACME", "http", "a.example", 80).allow("in_scope", 200));
        log.record(&AuditEntry::new("ACME", "http", "b.example", 80).deny("not_in_scope", 403));

        let body = std::fs::read_to_string(&path).unwrap();
        assert_eq!(body.lines().count(), 2);
        assert!(body.lines().next().unwrap().contains("a.example"));
        assert_eq!(verify_file(&path, Options::default()).unwrap().records, 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_signed_sink_writes_verifiable_records() {
        let dir = temp_dir("signed");
        let path = dir.join("audit.jsonl");
        let _ = std::fs::remove_file(&path);

        let signer = Signer::from_seed(&[11_u8; 32]);
        let public = signer.public_hex();
        let log = AuditLog::file(&path).unwrap().signed(signer);
        assert!(log.is_signed());
        log.record(&AuditEntry::new("ACME", "http", "a.example", 80).allow("in_scope", 200));

        let report = verify_file(
            &path,
            Options {
                key: Some(&public),
                require_signature: true,
                ..Options::default()
            },
        )
        .unwrap();
        assert_eq!(report.records, 1);
        assert_eq!(report.signed, 1);
        assert_eq!(report.key.as_deref(), Some(public.as_str()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reopening_a_log_continues_the_chain() {
        let dir = temp_dir("resume");
        let path = dir.join("audit.jsonl");
        let _ = std::fs::remove_file(&path);

        let first = AuditLog::file(&path).unwrap();
        first.record(&AuditEntry::new("ACME", "http", "a.example", 80).allow("in_scope", 200));
        drop(first);

        let second = AuditLog::file(&path).unwrap();
        assert_eq!(second.seq(), 1);
        second.record(&AuditEntry::new("ACME", "http", "b.example", 80).allow("in_scope", 200));

        let report = verify_file(&path, Options::default()).unwrap();
        assert_eq!(report.records, 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_corrupt_tail_refuses_to_be_extended() {
        let dir = temp_dir("corrupt");
        let path = dir.join("audit.jsonl");
        std::fs::write(&path, "{not json}\n").unwrap();

        let error = AuditLog::file(&path).expect_err("must refuse");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_head_is_the_last_record_hash() {
        let dir = temp_dir("head");
        let path = dir.join("audit.jsonl");
        let _ = std::fs::remove_file(&path);

        let log = AuditLog::file(&path).unwrap();
        log.record(&AuditEntry::new("ACME", "http", "a.example", 80).allow("in_scope", 200));
        let head = log.head().unwrap();

        let report = verify_file(&path, Options::default()).unwrap();
        assert_eq!(report.head, head);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
