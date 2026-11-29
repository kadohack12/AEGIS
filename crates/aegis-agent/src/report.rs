//! Mission reports.
//!
//! Two rules shape the output:
//!
//! * a finding appears only if its evidence verifies — an unverifiable finding
//!   is moved to the "not verified" section, never silently dropped and never
//!   presented as confirmed;
//! * the report states what was *not* done. An audit that hides its limits is
//!   worse than no audit.

use serde::Serialize;

use crate::evidence::Finding;
use crate::memory::Severity;

/// Mission-level facts that frame the findings.
#[derive(Debug, Clone, Serialize)]
pub struct ReportMeta {
    pub engagement: String,
    pub target: String,
    pub generated_at: String,
    pub roe_digest: String,
    pub steps: usize,
    pub denials: usize,
    /// Observations that looked interesting but were never verified.
    pub unverified: Vec<String>,
}

/// Render the human report.
#[must_use]
pub fn render_markdown(meta: &ReportMeta, findings: &[Finding]) -> String {
    let mut verified = Vec::new();
    let mut rejected = Vec::new();
    for finding in findings {
        match finding.evidence.verify() {
            Ok(()) => verified.push(finding),
            Err(error) => rejected.push(format!("{} — {error}", finding.title)),
        }
    }
    verified.sort_by_key(|finding| std::cmp::Reverse(finding.severity));

    let mut out = String::new();
    out.push_str(&format!("# AEGIS report — {}\n\n", meta.engagement));
    out.push_str("| field | value |\n| --- | --- |\n");
    out.push_str(&format!("| target | `{}` |\n", meta.target));
    out.push_str(&format!("| generated | {} |\n", meta.generated_at));
    out.push_str(&format!(
        "| rules of engagement | `{}` |\n",
        meta.roe_digest
    ));
    out.push_str(&format!("| actions attempted | {} |\n", meta.steps));
    out.push_str(&format!("| refusals | {} |\n", meta.denials));
    out.push_str(&format!("| verified findings | {} |\n\n", verified.len()));

    out.push_str("## Summary\n\n");
    for severity in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ] {
        let count = verified
            .iter()
            .filter(|finding| finding.severity == severity)
            .count();
        out.push_str(&format!("- {}: {count}\n", severity.as_str()));
    }
    out.push('\n');

    out.push_str("## Findings\n\n");
    if verified.is_empty() {
        out.push_str("No finding could be verified during this mission.\n\n");
    }
    for (index, finding) in verified.iter().enumerate() {
        out.push_str(&format!(
            "### {}. [{}] {} — `{}`\n\n",
            index + 1,
            finding.severity.as_str(),
            finding.title,
            finding.asset
        ));
        out.push_str(&format!("{}\n\n", finding.description.trim()));
        out.push_str("Reproduce:\n\n```bash\n");
        out.push_str(&finding.evidence.replay_command());
        out.push_str("\n```\n\n");
        out.push_str(&format!(
            "- observed: {} — HTTP {} ({} bytes, sha256 `{}`)\n",
            finding.evidence.observed_at,
            finding.evidence.response.status,
            finding.evidence.response.body_len,
            finding.evidence.response.body_sha256
        ));
        out.push_str(&format!(
            "- guard: verdict `{}`, scope `{}`{}\n",
            finding.evidence.audit.verdict,
            finding.evidence.audit.scope_code,
            finding
                .evidence
                .audit
                .audit_seq
                .map_or_else(String::new, |seq| format!(", audit #{seq}"))
        ));
        out.push_str(&format!(
            "- sanitizer: {} mode, {} injection marker(s), truncated: {}, {} fact(s) rejected\n\n",
            finding.evidence.sanitizer.mode,
            finding.evidence.sanitizer.injection_markers,
            finding.evidence.sanitizer.truncated,
            finding.evidence.sanitizer.rejected
        ));
        out.push_str("Evidence excerpt:\n\n```\n");
        out.push_str(finding.evidence.response.excerpt.trim_end());
        out.push_str("\n```\n\n");
    }

    out.push_str("## Not verified\n\n");
    if meta.unverified.is_empty() && rejected.is_empty() {
        out.push_str("Nothing was left unverified.\n");
    } else {
        for note in &meta.unverified {
            out.push_str(&format!("- {note}\n"));
        }
        for note in &rejected {
            out.push_str(&format!(
                "- dropped, evidence failed verification: {note}\n"
            ));
        }
    }

    out.push_str("\n## Method and limits\n\n");
    out.push_str(
        "- Every action was checked by the deterministic guard before execution; \
         requests left through the egress proxy, which resolves and pins DNS.\n",
    );
    out.push_str(
        "- Tool output was treated as untrusted: it was truncated, stripped of \
         instruction-like spans, and reduced to typed facts before the model saw it.\n",
    );
    out.push_str(
        "- Only HTTP-shaped actions are supported in this build: port scanning, \
         exploitation and credential attacks are out of scope by design.\n",
    );
    out.push_str(
        "- A finding without a replayable request, a body hash and an allowed \
         guard decision is not reported as a finding.\n",
    );
    out
}

/// Machine-readable form, for pipelines.
pub fn render_json(meta: &ReportMeta, findings: &[Finding]) -> Result<String, serde_json::Error> {
    #[derive(Serialize)]
    struct Document<'a> {
        meta: &'a ReportMeta,
        findings: Vec<&'a Finding>,
    }
    serde_json::to_string_pretty(&Document {
        meta,
        findings: findings
            .iter()
            .filter(|finding| finding.evidence.verify().is_ok())
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{AuditCorrelation, EvidenceBundle, Finding};
    use crate::sanitizer::{SanitizedObservation, ToolOutput};
    use aegis_core::{Action, ActionKind, HttpMethod, Target};

    fn finding(verdict: &str, severity: Severity, title: &str) -> Finding {
        let action = Action::new(
            ActionKind::HttpRequest,
            Target::parse("http://acme.test/admin").expect("target"),
        )
        .with_method(HttpMethod::Get);
        let output = ToolOutput::new(
            "http-request",
            "http://acme.test:80/admin",
            "<title>Admin</title>",
        )
        .with_status(200);
        Finding {
            asset: "acme.test".to_owned(),
            kind: "exposure".to_owned(),
            severity,
            title: title.to_owned(),
            description: "the admin page is reachable without authentication".to_owned(),
            evidence: EvidenceBundle::build(
                &action,
                &output,
                &SanitizedObservation::default(),
                AuditCorrelation {
                    action: "GET http://acme.test:80/admin".to_owned(),
                    verdict: verdict.to_owned(),
                    scope_code: "in_scope".to_owned(),
                    audit_seq: Some(7),
                },
                "deterministic",
            ),
        }
    }

    fn meta() -> ReportMeta {
        ReportMeta {
            engagement: "eng-1".to_owned(),
            target: "http://acme.test".to_owned(),
            generated_at: "2026-11-29T10:00:00Z".to_owned(),
            roe_digest: "abc123".to_owned(),
            steps: 4,
            denials: 1,
            unverified: vec!["directory listing suspected on /files".to_owned()],
        }
    }

    #[test]
    fn markdown_reports_only_verified_findings() {
        let findings = vec![
            finding("allow", Severity::High, "admin panel exposed"),
            finding("deny", Severity::Medium, "refused probe"),
        ];
        let rendered = render_markdown(&meta(), &findings);
        assert!(rendered.contains("# AEGIS report — eng-1"));
        assert!(rendered.contains("### 1. [high] admin panel exposed"));
        assert!(!rendered.contains("refused probe\n\nReproduce"));
        assert!(rendered.contains("dropped, evidence failed verification: refused probe"));
        assert!(rendered.contains("curl -sS -i -X GET 'http://acme.test:80/admin'"));
        assert!(rendered.contains("| verified findings | 1 |"));
        assert!(rendered.contains("directory listing suspected on /files"));
        assert!(rendered.contains("## Method and limits"));
    }

    #[test]
    fn findings_are_sorted_by_severity() {
        let findings = vec![
            finding("allow", Severity::Low, "low one"),
            finding("allow", Severity::Critical, "critical one"),
        ];
        let rendered = render_markdown(&meta(), &findings);
        let critical = rendered.find("critical one").expect("critical");
        let low = rendered.find("low one").expect("low");
        assert!(critical < low);
    }

    #[test]
    fn json_carries_the_evidence() {
        let findings = vec![finding("allow", Severity::High, "admin panel exposed")];
        let json = render_json(&meta(), &findings).expect("json");
        let value: serde_json::Value = serde_json::from_str(&json).expect("parse");
        assert_eq!(value["meta"]["engagement"], "eng-1");
        assert_eq!(
            value["findings"][0]["evidence"]["audit"]["verdict"],
            "allow"
        );
        assert_eq!(value["findings"][0]["evidence"]["response"]["status"], 200);
    }

    #[test]
    fn an_empty_mission_says_so() {
        let rendered = render_markdown(&meta(), &[]);
        assert!(rendered.contains("No finding could be verified during this mission."));
    }
}
