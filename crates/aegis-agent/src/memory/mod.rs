//! Persistence and semantic memory.
//!
//! Two implementations of the same trait:
//!
//! * [`InMemoryStore`] — deterministic, dependency-free, used by tests and by
//!   the offline demo;
//! * `PostgresStore` — the real one, with pgvector when an embedding model is
//!   configured and pg_trgm when it is not. An embedding is always optional:
//!   the column is nullable and the fallback search works on titles alone.
//!
//! The trait is deliberately small. The mission needs to save what it found,
//! recall what it already knows, and record what the guard decided — nothing
//! else.

mod postgres;

use std::collections::HashMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

pub use postgres::PostgresStore;

use crate::graph::TargetGraph;

/// How bad a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, MemoryError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "info" => Ok(Self::Info),
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "critical" => Ok(Self::Critical),
            other => Err(MemoryError::Invalid(format!("unknown severity `{other}`"))),
        }
    }
}

/// A finding as it is stored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FindingRecord {
    pub engagement: String,
    pub asset: String,
    pub kind: String,
    pub severity: Severity,
    pub title: String,
    pub description: String,
    /// Serialised `EvidenceBundle`, empty when the finding is unverified.
    pub evidence: serde_json::Value,
    pub verified: bool,
    /// `None` when no embedding model is configured: the store then falls back
    /// to trigram search.
    pub embedding: Option<Vec<f32>>,
}

/// One guard decision, mirrored into the database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRecord {
    pub engagement: String,
    pub agent: String,
    pub kind: String,
    pub target: String,
    pub tier: u8,
    pub verdict: String,
    pub scope_code: String,
}

/// A unit of work for the worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRecord {
    pub engagement: String,
    pub agent_role: String,
    pub status: String,
    pub current_action: Option<serde_json::Value>,
}

#[derive(Debug, thiserror::Error)]
pub enum MemoryError {
    #[error("invalid value: {0}")]
    Invalid(String),
    #[error("storage failure: {0}")]
    Backend(String),
}

/// What the mission needs from storage.
pub trait MemoryStore: Send + Sync {
    fn save_graph(&self, engagement: &str, graph: &TargetGraph) -> Result<(), MemoryError>;
    fn save_finding(&self, finding: &FindingRecord) -> Result<i64, MemoryError>;
    /// Most similar findings, best first. Falls back to text similarity when
    /// the query has no embedding or the stored rows have none.
    fn recall(
        &self,
        engagement: &str,
        query: &str,
        embedding: Option<&[f32]>,
        limit: usize,
    ) -> Result<Vec<FindingRecord>, MemoryError>;
    fn save_action(&self, record: &ActionRecord) -> Result<(), MemoryError>;
    fn create_job(&self, job: &JobRecord) -> Result<i64, MemoryError>;
    fn update_job(
        &self,
        id: i64,
        status: &str,
        current_action: Option<&serde_json::Value>,
    ) -> Result<(), MemoryError>;
}

/// Trigrams of a lowercased string, used by the in-memory fallback.
#[must_use]
pub fn trigrams(input: &str) -> Vec<String> {
    let normalised: Vec<char> = input
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { ' ' })
        .collect();
    let text: String = normalised.iter().collect();
    let padded = format!(
        "  {} ",
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    );
    let chars: Vec<char> = padded.chars().collect();
    let mut grams = Vec::new();
    for window in chars.windows(3) {
        grams.push(window.iter().collect());
    }
    grams
}

/// Jaccard similarity over trigrams, in `[0, 1]`.
#[must_use]
pub fn similarity(left: &str, right: &str) -> f32 {
    let left = trigrams(left);
    let right = trigrams(right);
    if left.is_empty() || right.is_empty() {
        return 0.0;
    }
    let left_set: std::collections::BTreeSet<&String> = left.iter().collect();
    let right_set: std::collections::BTreeSet<&String> = right.iter().collect();
    let intersection = left_set.intersection(&right_set).count() as f32;
    let union = left_set.union(&right_set).count() as f32;
    intersection / union
}

/// Deterministic store used by tests, the offline demo and CI.
#[derive(Debug, Default)]
pub struct InMemoryStore {
    inner: Mutex<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    findings: Vec<FindingRecord>,
    actions: Vec<ActionRecord>,
    jobs: Vec<(i64, JobRecord)>,
    next_finding: i64,
    next_job: i64,
    graphs: HashMap<String, TargetGraph>,
}

impl InMemoryStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn findings(&self) -> Vec<FindingRecord> {
        self.inner
            .lock()
            .expect("memory store poisoned")
            .findings
            .clone()
    }

    #[must_use]
    pub fn actions(&self) -> Vec<ActionRecord> {
        self.inner
            .lock()
            .expect("memory store poisoned")
            .actions
            .clone()
    }

    #[must_use]
    pub fn job(&self, id: i64) -> Option<JobRecord> {
        self.inner
            .lock()
            .expect("memory store poisoned")
            .jobs
            .iter()
            .find(|(job_id, _)| *job_id == id)
            .map(|(_, job)| job.clone())
    }

    #[must_use]
    pub fn graph(&self, engagement: &str) -> Option<TargetGraph> {
        self.inner
            .lock()
            .expect("memory store poisoned")
            .graphs
            .get(engagement)
            .cloned()
    }
}

impl MemoryStore for InMemoryStore {
    fn save_graph(&self, engagement: &str, graph: &TargetGraph) -> Result<(), MemoryError> {
        self.inner
            .lock()
            .expect("memory store poisoned")
            .graphs
            .insert(engagement.to_owned(), graph.clone());
        Ok(())
    }

    fn save_finding(&self, finding: &FindingRecord) -> Result<i64, MemoryError> {
        let mut inner = self.inner.lock().expect("memory store poisoned");
        inner.next_finding += 1;
        let id = inner.next_finding;
        inner.findings.push(finding.clone());
        Ok(id)
    }

    fn recall(
        &self,
        engagement: &str,
        query: &str,
        embedding: Option<&[f32]>,
        limit: usize,
    ) -> Result<Vec<FindingRecord>, MemoryError> {
        let inner = self.inner.lock().expect("memory store poisoned");
        let mut scored: Vec<(f32, &FindingRecord)> = inner
            .findings
            .iter()
            .filter(|finding| finding.engagement == engagement)
            .map(|finding| {
                let score = match (embedding, finding.embedding.as_deref()) {
                    (Some(left), Some(right)) => cosine(left, right),
                    _ => similarity(query, &finding.title),
                };
                (score, finding)
            })
            .collect();
        scored.sort_by(|left, right| right.0.total_cmp(&left.0));
        Ok(scored
            .into_iter()
            .take(limit)
            .map(|(_, finding)| finding.clone())
            .collect())
    }

    fn save_action(&self, record: &ActionRecord) -> Result<(), MemoryError> {
        self.inner
            .lock()
            .expect("memory store poisoned")
            .actions
            .push(record.clone());
        Ok(())
    }

    fn create_job(&self, job: &JobRecord) -> Result<i64, MemoryError> {
        let mut inner = self.inner.lock().expect("memory store poisoned");
        inner.next_job += 1;
        let id = inner.next_job;
        inner.jobs.push((id, job.clone()));
        Ok(id)
    }

    fn update_job(
        &self,
        id: i64,
        status: &str,
        current_action: Option<&serde_json::Value>,
    ) -> Result<(), MemoryError> {
        let mut inner = self.inner.lock().expect("memory store poisoned");
        let entry = inner
            .jobs
            .iter_mut()
            .find(|(job_id, _)| *job_id == id)
            .ok_or_else(|| MemoryError::Invalid(format!("no job {id}")))?;
        entry.1.status = status.to_owned();
        if let Some(action) = current_action {
            entry.1.current_action = Some(action.clone());
        }
        Ok(())
    }
}

/// Cosine similarity, `0.0` when either vector is empty.
#[must_use]
pub fn cosine(left: &[f32], right: &[f32]) -> f32 {
    if left.is_empty() || left.len() != right.len() {
        return 0.0;
    }
    let mut dot = 0.0;
    let mut left_norm = 0.0;
    let mut right_norm = 0.0;
    for (a, b) in left.iter().zip(right) {
        dot += a * b;
        left_norm += a * a;
        right_norm += b * b;
    }
    if left_norm == 0.0 || right_norm == 0.0 {
        return 0.0;
    }
    dot / (left_norm.sqrt() * right_norm.sqrt())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(title: &str, embedding: Option<Vec<f32>>) -> FindingRecord {
        FindingRecord {
            engagement: "eng".to_owned(),
            asset: "acme.test".to_owned(),
            kind: "exposure".to_owned(),
            severity: Severity::Medium,
            title: title.to_owned(),
            description: String::new(),
            evidence: serde_json::json!({}),
            verified: false,
            embedding,
        }
    }

    #[test]
    fn trigram_similarity_ranks_related_titles_higher() {
        let close = similarity(
            "directory listing exposed",
            "directory listing exposed on /files",
        );
        let far = similarity("directory listing exposed", "missing security headers");
        assert!(close > far, "close={close} far={far}");
        assert!((0.0..=1.0).contains(&close));
    }

    #[test]
    fn recall_orders_by_text_relevance_when_no_embedding_is_configured() {
        let store = InMemoryStore::new();
        store
            .save_finding(&finding("directory listing exposed", None))
            .expect("save");
        store
            .save_finding(&finding("missing security headers", None))
            .expect("save");
        let recalled = store
            .recall("eng", "directory listing", None, 2)
            .expect("recall");
        assert_eq!(recalled[0].title, "directory listing exposed");
    }

    #[test]
    fn recall_prefers_cosine_when_both_sides_have_vectors() {
        let store = InMemoryStore::new();
        store
            .save_finding(&finding("near", Some(vec![1.0, 0.0, 0.0])))
            .expect("save");
        store
            .save_finding(&finding("far", Some(vec![0.0, 1.0, 0.0])))
            .expect("save");
        let recalled = store
            .recall("eng", "unrelated text", Some(&[1.0, 0.0, 0.0]), 2)
            .expect("recall");
        assert_eq!(recalled[0].title, "near");
    }

    #[test]
    fn recall_is_scoped_to_the_engagement() {
        let store = InMemoryStore::new();
        store.save_finding(&finding("a", None)).expect("save");
        let mut other = finding("b", None);
        other.engagement = "other".to_owned();
        store.save_finding(&other).expect("save");
        assert_eq!(store.recall("eng", "a", None, 10).expect("recall").len(), 1);
    }

    #[test]
    fn jobs_and_actions_roundtrip() {
        let store = InMemoryStore::new();
        let id = store
            .create_job(&JobRecord {
                engagement: "eng".to_owned(),
                agent_role: "recon".to_owned(),
                status: "pending".to_owned(),
                current_action: None,
            })
            .expect("create");
        store
            .update_job(
                id,
                "paused_hitl",
                Some(&serde_json::json!({"kind": "http-request"})),
            )
            .expect("update");
        let job = store.job(id).expect("job");
        assert_eq!(job.status, "paused_hitl");
        assert!(job.current_action.is_some());

        store
            .save_action(&ActionRecord {
                engagement: "eng".to_owned(),
                agent: "recon".to_owned(),
                kind: "http-request".to_owned(),
                target: "http://acme.test/".to_owned(),
                tier: 1,
                verdict: "allow".to_owned(),
                scope_code: "in_scope".to_owned(),
            })
            .expect("action");
        assert_eq!(store.actions().len(), 1);
    }

    #[test]
    fn cosine_handles_degenerate_input() {
        assert_eq!(cosine(&[], &[]), 0.0);
        assert_eq!(cosine(&[1.0], &[1.0, 2.0]), 0.0);
        assert_eq!(cosine(&[0.0, 0.0], &[1.0, 1.0]), 0.0);
        assert!((cosine(&[1.0, 1.0], &[1.0, 1.0]) - 1.0).abs() < 1e-6);
    }

    #[test]
    fn severity_parses_case_insensitively() {
        assert_eq!(Severity::parse("HIGH").expect("high"), Severity::High);
        assert!(Severity::parse("urgent").is_err());
    }
}
