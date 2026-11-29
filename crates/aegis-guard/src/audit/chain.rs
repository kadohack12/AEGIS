//! Tamper-evident hash chain over the audit trail.
//!
//! Every record carries the hash of the record before it and a sha256 over its
//! own contents, so removing, reordering or editing a line breaks the chain at
//! a known position. Signing the hash with an Ed25519 key additionally binds
//! the chain to a key the operator keeps out of the machine, which is what
//! makes the trail usable as evidence rather than as a log file.

use std::io::BufRead;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use super::key::{self, KeyError};
use super::{now_ms, AuditEntry};

/// Versioned domain separator: a hash from a future format can never be
/// mistaken for one produced by this one.
const DOMAIN: &[u8] = b"aegis-audit-v1";

/// The hash before the first record: 32 zero bytes.
pub const GENESIS: [u8; 32] = [0; 32];

/// One line of the audit trail: the entry, its chain link and its signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// 1-based position in the chain.
    pub seq: u64,
    /// Hex hash of the previous record, or 64 zeros for the first one.
    pub prev: String,
    /// Unix epoch milliseconds at write time.
    pub ts_ms: u64,
    /// The decision itself.
    pub entry: AuditEntry,
    /// Hex sha256 over the domain, `seq`, `ts_ms`, `prev` and `entry`.
    pub hash: String,
    /// Hex Ed25519 signature over the raw 32 bytes of `hash`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
    /// Hex public key of the signer, so the log says who vouched for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

impl Record {
    /// Signs the record hash. The signature covers the 32 raw bytes, not their
    /// hexadecimal spelling.
    #[must_use]
    pub fn sign(mut self, signer: &key::Signer) -> Self {
        let hash = self.hash.clone();
        if let Ok(raw) = key::from_hex(&hash) {
            self.sig = Some(key::to_hex(&signer.sign(&raw)));
            self.key = Some(signer.public_hex());
        }
        self
    }

    /// True when the record carries a signature.
    #[must_use]
    pub fn is_signed(&self) -> bool {
        self.sig.is_some() && self.key.is_some()
    }
}

/// Hash of one record.
///
/// The entry is hashed through its canonical serialisation, which is the field
/// order of the struct: re-serialising a parsed entry therefore reproduces the
/// bytes that were hashed, and a verifier never has to trust the way the line
/// was formatted.
#[must_use]
pub fn hash_of(seq: u64, ts_ms: u64, prev: &[u8; 32], entry: &AuditEntry) -> [u8; 32] {
    // `AuditEntry` is a flat struct of strings, integers and booleans: its
    // serialisation cannot fail. If it ever did, both sides would fall back to
    // the same empty body and the chain would stay consistent, never silently
    // accepting a different entry.
    let body = serde_json::to_vec(entry).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN);
    hasher.update(seq.to_be_bytes());
    hasher.update(ts_ms.to_be_bytes());
    hasher.update(prev);
    hasher.update(u64::try_from(body.len()).unwrap_or(u64::MAX).to_be_bytes());
    hasher.update(&body);
    hasher.finalize().into()
}

/// Append-only chain state: the next sequence number and the current head.
#[derive(Debug, Clone)]
pub struct Chain {
    seq: u64,
    prev: [u8; 32],
}

impl Chain {
    /// A chain that starts at the genesis hash.
    #[must_use]
    pub fn new() -> Self {
        Self {
            seq: 0,
            prev: GENESIS,
        }
    }

    /// Resumes after `last`, so a restarted guard keeps one unbroken chain.
    pub fn resume_after(last: &Record) -> Result<Self, VerifyError> {
        let prev: [u8; 32] = key::from_hex(&last.hash)
            .ok()
            .and_then(|bytes| bytes.as_slice().try_into().ok())
            .ok_or(VerifyError::BadHash {
                line: usize::try_from(last.seq).unwrap_or(usize::MAX),
            })?;
        Ok(Self {
            seq: last.seq,
            prev,
        })
    }

    /// Builds the next record, unsigned.
    pub fn next(&mut self, entry: AuditEntry) -> Record {
        let seq = self.seq + 1;
        let ts_ms = now_ms();
        let hash = hash_of(seq, ts_ms, &self.prev, &entry);
        let record = Record {
            seq,
            prev: key::to_hex(&self.prev),
            ts_ms,
            entry,
            hash: key::to_hex(&hash),
            sig: None,
            key: None,
        };
        self.seq = seq;
        self.prev = hash;
        record
    }

    /// Number of records written by this chain.
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Current head hash.
    #[must_use]
    pub fn head(&self) -> [u8; 32] {
        self.prev
    }
}

impl Default for Chain {
    fn default() -> Self {
        Self::new()
    }
}

/// What a successful verification proves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    /// Number of records in the log.
    pub records: usize,
    /// Number of records that carried a valid signature.
    pub signed: usize,
    /// Hex hash of the last record; 64 zeros for an empty log.
    pub head: String,
    /// Hex public key that signed the log, when it is signed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

/// Constraints a verification may add on top of the chain itself.
#[derive(Debug, Clone, Copy, Default)]
pub struct Options<'a> {
    /// Expected signer, as hex. Records signed by another key are refused.
    pub key: Option<&'a str>,
    /// Fail when a record has no signature.
    pub require_signature: bool,
    /// Fail when the log does not hold exactly this many records.
    pub expect_count: Option<usize>,
    /// Fail when the last record hash is not this one. Detects truncation of
    /// the tail, which the chain alone cannot see.
    pub expect_head: Option<&'a str>,
}

/// Why a log failed verification. The line is 1-based and refers to the file.
#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("line {line}: not a valid record: {source}")]
    Json {
        line: usize,
        #[source]
        source: serde_json::Error,
    },
    #[error("line {line}: expected sequence {expected}, found {found}")]
    Sequence {
        line: usize,
        expected: u64,
        found: u64,
    },
    #[error("line {line}: the chain link does not match the previous record")]
    Link { line: usize },
    #[error("line {line}: the record hash does not match its contents")]
    Hash { line: usize },
    #[error("line {line}: the hash is not 32 bytes of hexadecimal")]
    BadHash { line: usize },
    #[error("line {line}: unsigned record in a log that must be signed")]
    MissingSignature { line: usize },
    #[error("line {line}: the signature does not verify")]
    BadSignature { line: usize },
    #[error("line {line}: signed by {found}, expected {expected}")]
    WrongKey {
        line: usize,
        found: String,
        expected: String,
    },
    #[error("line {line}: a signature without a public key")]
    OrphanSignature { line: usize },
    #[error("line {line}: the public key changes mid-chain")]
    KeyChanged { line: usize },
    #[error("reading the log: {0}")]
    Io(#[from] std::io::Error),
    #[error("the log holds {found} records, expected {expected}")]
    Count { expected: usize, found: usize },
    #[error("the log ends at {found}, expected {expected}")]
    Head { expected: String, found: String },
    #[error(transparent)]
    Key(#[from] KeyError),
}

/// Walks a JSONL log and checks every link, hash and signature.
pub fn verify<R: BufRead>(reader: R, options: Options<'_>) -> Result<Report, VerifyError> {
    let mut expected_prev = GENESIS;
    let mut seq = 0_u64;
    let mut records = 0_usize;
    let mut signed = 0_usize;
    let mut signer: Option<String> = None;

    for (index, line) in reader.lines().enumerate() {
        let line = line?;
        let line_number = index + 1;
        if line.trim().is_empty() {
            continue;
        }

        let record: Record = serde_json::from_str(&line).map_err(|source| VerifyError::Json {
            line: line_number,
            source,
        })?;

        seq += 1;
        if record.seq != seq {
            return Err(VerifyError::Sequence {
                line: line_number,
                expected: seq,
                found: record.seq,
            });
        }
        if record.prev != key::to_hex(&expected_prev) {
            return Err(VerifyError::Link { line: line_number });
        }

        let recomputed = hash_of(record.seq, record.ts_ms, &expected_prev, &record.entry);
        if key::to_hex(&recomputed) != record.hash {
            return Err(VerifyError::Hash { line: line_number });
        }

        match (&record.sig, &record.key) {
            (Some(signature), Some(public)) => {
                if let Some(previous) = &signer {
                    if previous != public {
                        return Err(VerifyError::KeyChanged { line: line_number });
                    }
                }
                if let Some(expected) = options.key {
                    if !public.eq_ignore_ascii_case(expected) {
                        return Err(VerifyError::WrongKey {
                            line: line_number,
                            found: public.clone(),
                            expected: expected.to_owned(),
                        });
                    }
                }
                if !key::verify_hex(public, &recomputed, signature)? {
                    return Err(VerifyError::BadSignature { line: line_number });
                }
                signer.get_or_insert_with(|| public.clone());
                signed += 1;
            }
            (None, None) => {
                if options.require_signature {
                    return Err(VerifyError::MissingSignature { line: line_number });
                }
            }
            _ => return Err(VerifyError::OrphanSignature { line: line_number }),
        }

        expected_prev = recomputed;
        records += 1;
    }

    if let Some(expected) = options.expect_count {
        if records != expected {
            return Err(VerifyError::Count {
                expected,
                found: records,
            });
        }
    }

    let head = key::to_hex(&expected_prev);
    if let Some(expected) = options.expect_head {
        if !head.eq_ignore_ascii_case(expected.trim()) {
            return Err(VerifyError::Head {
                expected: expected.trim().to_owned(),
                found: head,
            });
        }
    }

    Ok(Report {
        records,
        signed,
        head,
        key: signer,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::key::Signer;

    fn entry(host: &str) -> AuditEntry {
        AuditEntry::new("LAB", "http", host, 80)
            .with_method("GET")
            .allow("in_scope", 200)
    }

    fn build(count: usize, signer: Option<&Signer>) -> Vec<String> {
        let mut chain = Chain::new();
        (0..count)
            .map(|index| {
                let record = chain.next(entry(&format!("host{index}.example")));
                let record = match signer {
                    Some(signer) => record.sign(signer),
                    None => record,
                };
                serde_json::to_string(&record).unwrap()
            })
            .collect()
    }

    fn verify_lines(lines: &[String], options: Options<'_>) -> Result<Report, VerifyError> {
        let mut body = lines.join("\n");
        body.push('\n');
        verify(std::io::Cursor::new(body), options)
    }

    #[test]
    fn a_fresh_chain_verifies_and_reports_its_head() {
        let lines = build(3, None);
        let report = verify_lines(&lines, Options::default()).unwrap();
        assert_eq!(report.records, 3);
        assert_eq!(report.signed, 0);
        assert!(report.key.is_none());

        let last: Record = serde_json::from_str(lines.last().unwrap()).unwrap();
        assert_eq!(report.head, last.hash);
        assert_eq!(last.prev.len(), 64);
    }

    #[test]
    fn the_first_record_links_to_the_genesis_hash() {
        let lines = build(1, None);
        let first: Record = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(first.prev, key::to_hex(&GENESIS));
        assert_eq!(first.seq, 1);
    }

    #[test]
    fn editing_an_entry_breaks_the_hash() {
        let mut lines = build(3, None);
        lines[1] = lines[1].replace("host1.example", "evil.example");
        assert!(matches!(
            verify_lines(&lines, Options::default()),
            Err(VerifyError::Hash { line: 2 })
        ));
    }

    #[test]
    fn editing_the_verdict_breaks_the_hash() {
        let mut lines = build(2, None);
        lines[0] = lines[0].replace("\"allow\"", "\"deny\"");
        assert!(matches!(
            verify_lines(&lines, Options::default()),
            Err(VerifyError::Hash { line: 1 })
        ));
    }

    #[test]
    fn removing_a_record_breaks_the_link() {
        let lines = build(3, None);
        let trimmed = vec![lines[0].clone(), lines[2].clone()];
        assert!(matches!(
            verify_lines(&trimmed, Options::default()),
            Err(VerifyError::Sequence { line: 2, .. })
        ));
    }

    #[test]
    fn swapping_two_records_breaks_the_chain() {
        let mut lines = build(3, None);
        lines.swap(0, 1);
        assert!(matches!(
            verify_lines(&lines, Options::default()),
            Err(VerifyError::Sequence { line: 1, .. })
        ));
    }

    #[test]
    fn truncating_the_tail_is_caught_by_the_expected_head() {
        let lines = build(3, None);
        let head: Record = serde_json::from_str(lines.last().unwrap()).unwrap();
        let truncated = &lines[..2];
        assert!(verify_lines(truncated, Options::default()).is_ok());
        assert!(matches!(
            verify_lines(
                truncated,
                Options {
                    expect_head: Some(&head.hash),
                    expect_count: Some(3),
                    ..Options::default()
                }
            ),
            Err(VerifyError::Count { .. })
        ));
        assert!(matches!(
            verify_lines(
                truncated,
                Options {
                    expect_head: Some(&head.hash),
                    ..Options::default()
                }
            ),
            Err(VerifyError::Head { .. })
        ));
    }

    #[test]
    fn a_signed_log_verifies_and_names_its_signer() {
        let signer = Signer::from_seed(&[4_u8; 32]);
        let lines = build(2, Some(&signer));
        let report = verify_lines(&lines, Options::default()).unwrap();
        assert_eq!(report.signed, 2);
        assert_eq!(report.key.as_deref(), Some(signer.public_hex().as_str()));
    }

    #[test]
    fn a_forged_signature_is_refused() {
        let signer = Signer::from_seed(&[5_u8; 32]);
        let mut lines = build(2, Some(&signer));
        // Re-sign nothing: flip a hex digit of the signature itself.
        let record: Record = serde_json::from_str(&lines[0]).unwrap();
        let mut signature = record.sig.clone().unwrap();
        let flipped = if signature.starts_with('a') { "b" } else { "a" };
        signature.replace_range(0..1, flipped);
        lines[0] = lines[0].replace(&record.sig.unwrap(), &signature);
        assert!(matches!(
            verify_lines(&lines, Options::default()),
            Err(VerifyError::BadSignature { line: 1 })
        ));
    }

    #[test]
    fn another_key_is_refused_when_one_is_expected() {
        let signer = Signer::from_seed(&[6_u8; 32]);
        let other = Signer::from_seed(&[7_u8; 32]);
        let lines = build(1, Some(&signer));
        assert!(matches!(
            verify_lines(
                &lines,
                Options {
                    key: Some(&other.public_hex()),
                    ..Options::default()
                }
            ),
            Err(VerifyError::WrongKey { line: 1, .. })
        ));
    }

    #[test]
    fn a_mixed_log_is_refused() {
        let signer = Signer::from_seed(&[8_u8; 32]);
        let signed = build(1, Some(&signer));
        let mut chain = Chain::resume_after(&serde_json::from_str(&signed[0]).unwrap()).unwrap();
        let unsigned = serde_json::to_string(&chain.next(entry("later.example"))).unwrap();
        let lines = vec![signed[0].clone(), unsigned];
        assert!(matches!(
            verify_lines(
                &lines,
                Options {
                    require_signature: true,
                    ..Options::default()
                }
            ),
            Err(VerifyError::MissingSignature { line: 2 })
        ));
    }

    #[test]
    fn a_restarted_chain_resumes_where_the_log_stopped() {
        let mut first = Chain::new();
        let one = first.next(entry("a.example"));
        let mut second = Chain::resume_after(&one).unwrap();
        let two = second.next(entry("b.example"));

        assert_eq!(two.seq, 2);
        assert_eq!(two.prev, one.hash);
        let lines = vec![
            serde_json::to_string(&one).unwrap(),
            serde_json::to_string(&two).unwrap(),
        ];
        assert_eq!(verify_lines(&lines, Options::default()).unwrap().records, 2);
    }

    #[test]
    fn an_unknown_field_is_refused_rather_than_ignored() {
        let lines = build(1, None);
        let tampered = lines[0].replace("\"seq\":1", "\"seq\":1,\"extra\":true");
        assert!(matches!(
            verify_lines(&[tampered], Options::default()),
            Err(VerifyError::Json { line: 1, .. })
        ));
    }
}
