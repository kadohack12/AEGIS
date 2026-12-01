//! Verified-only evidence.
//!
//! A finding is only stored once its proof is replayable: the exact request,
//! the status and a hash of the body that came back, and the identifier of the
//! guard decision that allowed the request. An unverified suspicion stays a
//! suspicion and never reaches the report as a finding.
//!
//! The bundle is built from values the worker and the sanitizer produced, never
//! from model text: the model can suggest a title, it cannot fabricate a hash.

use aegis_core::{Action, HttpMethod, Target};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::str::FromStr;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

use crate::memory::{FindingRecord, Severity};
use crate::sanitizer::{SanitizedObservation, ToolOutput};

/// How much of the body is quoted in the report.
pub const EXCERPT_CHARS: usize = 400;

/// The request a human can replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
}

/// What came back, with a hash the reviewer can check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub body_sha256: String,
    pub body_len: usize,
    pub excerpt: String,
}

/// Link back to the guard's audit trail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCorrelation {
    pub action: String,
    pub verdict: String,
    pub scope_code: String,
    /// Sequence number in the proxy audit log, when the proxy reported one.
    pub audit_seq: Option<u64>,
}

/// What the sanitizer did with the output, so a reviewer can see whether the
/// page tried to talk to the model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizerTrace {
    pub mode: String,
    pub injection_markers: usize,
    pub truncated: bool,
    pub rejected: usize,
}

/// Everything needed to check a finding without re-running the mission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceBundle {
    pub request: ReplayRequest,
    pub response: ReplayResponse,
    pub audit: AuditCorrelation,
    pub sanitizer: SanitizerTrace,
    pub observed_at: String,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EvidenceError {
    #[error("the action was not allowed by the guard: {0}")]
    NotAllowed(String),
    #[error("the bundle is incomplete: {0}")]
    Incomplete(&'static str),
    #[error("the body hash is not a sha256 digest")]
    BadHash,
}

impl EvidenceBundle {
    /// Assemble a bundle from the worker output and the sanitizer result.
    #[must_use]
    pub fn build(
        action: &Action,
        output: &ToolOutput,
        observation: &SanitizedObservation,
        audit: AuditCorrelation,
        sanitizer_mode: &str,
    ) -> Self {
        Self {
            request: ReplayRequest {
                method: action.method.unwrap_or(HttpMethod::Get).as_str().to_owned(),
                url: output.target.clone(),
                headers: vec![
                    (
                        "user-agent".to_owned(),
                        "aegis-worker/0.5 (+https://github.com/kadohack12/AEGIS)".to_owned(),
                    ),
                    ("accept".to_owned(), "*/*".to_owned()),
                ],
            },
            response: ReplayResponse {
                status: output.status.unwrap_or(0),
                content_type: None,
                body_sha256: sha256_hex(&output.body),
                body_len: output.body.len(),
                excerpt: excerpt(&output.body),
            },
            audit,
            sanitizer: SanitizerTrace {
                mode: sanitizer_mode.to_owned(),
                injection_markers: observation.injection_markers,
                truncated: observation.truncated,
                rejected: observation.rejected.len(),
            },
            observed_at: OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_else(|_| "unknown".to_owned()),
        }
    }

    /// Structural checks. A bundle that fails here must not become a finding.
    pub fn verify(&self) -> Result<(), EvidenceError> {
        if self.audit.verdict != "allow" {
            return Err(EvidenceError::NotAllowed(self.audit.verdict.clone()));
        }
        if HttpMethod::from_str(&self.request.method).is_err() {
            return Err(EvidenceError::Incomplete("unknown HTTP method"));
        }
        if Target::parse(&self.request.url).is_err() {
            return Err(EvidenceError::Incomplete("unparseable replay URL"));
        }
        if !(100..=599).contains(&self.response.status) {
            return Err(EvidenceError::Incomplete("status is not a response code"));
        }
        if self.response.body_sha256.len() != 64
            || !self
                .response
                .body_sha256
                .chars()
                .all(|c| c.is_ascii_hexdigit())
        {
            return Err(EvidenceError::BadHash);
        }
        if self.response.excerpt.trim().is_empty() {
            return Err(EvidenceError::Incomplete("empty excerpt"));
        }
        if self.observed_at == "unknown" {
            return Err(EvidenceError::Incomplete("missing timestamp"));
        }
        Ok(())
    }

    /// A copy-pasteable reproduction.
    #[must_use]
    pub fn replay_command(&self) -> String {
        let mut command = format!(
            "curl -sS -i -X {} '{}'",
            self.request.method, self.request.url
        );
        for (name, value) in &self.request.headers {
            command.push_str(&format!(" -H '{name}: {value}'"));
        }
        command
    }
}

/// A finding that passed verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub asset: String,
    pub kind: String,
    pub severity: Severity,
    pub title: String,
    pub description: String,
    pub evidence: EvidenceBundle,
}

impl Finding {
    /// True when this is the same finding: same asset, same anomaly, same bytes.
    ///
    /// The evidence hash is the identity of a finding — a report that lists the
    /// same proof twice reads as two problems.
    #[must_use]
    pub fn same_evidence(&self, other: &Finding) -> bool {
        self.asset == other.asset
            && self.title == other.title
            && self.evidence.response.body_sha256 == other.evidence.response.body_sha256
    }

    /// Verify the bundle, then convert to the stored form.
    pub fn to_record(&self, engagement: &str) -> Result<FindingRecord, EvidenceError> {
        self.evidence.verify()?;
        Ok(FindingRecord {
            engagement: engagement.to_owned(),
            asset: self.asset.clone(),
            kind: self.kind.clone(),
            severity: self.severity,
            title: self.title.clone(),
            description: self.description.clone(),
            evidence: serde_json::to_value(&self.evidence).unwrap_or(serde_json::Value::Null),
            verified: true,
            embedding: None,
        })
    }
}

/// Lowercase hex sha256 of a byte string.
#[must_use]
pub fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

fn excerpt(body: &str) -> String {
    body.chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                ' '
            } else {
                c
            }
        })
        .take(EXCERPT_CHARS)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sanitizer::ToolOutput;

    fn action() -> Action {
        Action::new(
            aegis_core::ActionKind::HttpRequest,
            Target::parse("http://acme.test/login").expect("target"),
        )
        .with_method(HttpMethod::Get)
    }

    fn audit(verdict: &str) -> AuditCorrelation {
        AuditCorrelation {
            action: "GET http://acme.test:80/login".to_owned(),
            verdict: verdict.to_owned(),
            scope_code: "in_scope".to_owned(),
            audit_seq: Some(42),
        }
    }

    fn bundle(verdict: &str) -> EvidenceBundle {
        let output = ToolOutput::new(
            "http-request",
            "http://acme.test:80/login",
            "<title>Admin</title>",
        )
        .with_status(200);
        EvidenceBundle::build(
            &action(),
            &output,
            &SanitizedObservation::default(),
            audit(verdict),
            "deterministic",
        )
    }

    #[test]
    fn a_complete_bundle_verifies() {
        let bundle = bundle("allow");
        assert!(bundle.verify().is_ok());
        assert_eq!(
            bundle.response.body_sha256,
            sha256_hex("<title>Admin</title>")
        );
        assert_eq!(bundle.response.status, 200);
        assert!(bundle.observed_at.contains('T'));
    }

    #[test]
    fn a_refused_action_never_verifies() {
        let error = bundle("deny").verify().expect_err("must fail");
        assert_eq!(error, EvidenceError::NotAllowed("deny".to_owned()));
    }

    #[test]
    fn tampering_with_the_hash_is_detected() {
        let mut bundle = bundle("allow");
        bundle.response.body_sha256 = "not-a-hash".to_owned();
        assert_eq!(bundle.verify(), Err(EvidenceError::BadHash));
    }

    #[test]
    fn an_empty_excerpt_is_not_evidence() {
        let mut bundle = bundle("allow");
        bundle.response.excerpt = "   ".to_owned();
        assert!(matches!(
            bundle.verify(),
            Err(EvidenceError::Incomplete("empty excerpt"))
        ));
    }

    #[test]
    fn the_replay_command_is_runnable() {
        let command = bundle("allow").replay_command();
        assert!(command.starts_with("curl -sS -i -X GET 'http://acme.test:80/login'"));
        assert!(command.contains("-H 'user-agent: aegis-worker/0.5"));
    }

    #[test]
    fn a_finding_can_only_be_stored_when_verified() {
        let finding = Finding {
            asset: "acme.test".to_owned(),
            kind: "exposure".to_owned(),
            severity: Severity::High,
            title: "admin panel exposed".to_owned(),
            description: "the login page is reachable".to_owned(),
            evidence: bundle("allow"),
        };
        let record = finding.to_record("eng").expect("record");
        assert!(record.verified);
        assert_eq!(record.severity, Severity::High);

        let mut refused = finding.clone();
        refused.evidence = bundle("deny");
        assert!(refused.to_record("eng").is_err());
    }
}
