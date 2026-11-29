use aegis_core::{Action, ActionKind, Approval, Constraints, Intensity, RoE, Tier};

use crate::scope::{CompiledScope, ScopeError, ScopeVerdict};

/// What the guard decided for one action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Decision {
    /// Run it.
    Allow,
    /// Queue it for a human (Tier 2 by default).
    RequireApproval,
    /// Never run it.
    Deny,
}

impl Decision {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::RequireApproval => "require_approval",
            Self::Deny => "deny",
        }
    }

    /// Process exit code used by `aegis policy check`.
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::RequireApproval => 3,
            Self::Deny => 4,
        }
    }
}

/// Full explanation of a decision, suitable for logs, JSON and the TUI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    pub tier: Tier,
    pub approval: Approval,
    pub scope: ScopeVerdict,
    pub decision: Decision,
    pub reasons: Vec<String>,
}

impl Assessment {
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        self.decision == Decision::Allow
    }
}

/// Tier classification, independent of any engagement policy.
///
/// Escalation is monotonic: intensity and the `destructive` flag can only raise
/// the tier, never lower it.
#[must_use]
pub fn classify(action: &Action) -> Tier {
    let base = match action.kind {
        ActionKind::PassiveAnalysis | ActionKind::DnsLookup => Tier::T0,
        ActionKind::TlsHandshake | ActionKind::ServiceProbe => Tier::T1,
        ActionKind::HttpRequest => match action.method {
            Some(method) if !method.is_safe() => Tier::T2,
            _ => Tier::T1,
        },
        ActionKind::PortScan => match action.intensity {
            Intensity::Aggressive => Tier::T2,
            Intensity::Light | Intensity::Normal => Tier::T1,
        },
        ActionKind::ContentDiscovery | ActionKind::VulnerabilityScan | ActionKind::FileWrite => {
            Tier::T2
        }
        ActionKind::ExploitAttempt
        | ActionKind::CredentialAttack
        | ActionKind::DataExfiltration => Tier::T3,
    };

    let mut tier = base;
    if action.intensity == Intensity::Aggressive {
        tier = tier.max(Tier::T2);
    }
    if action.destructive || action.kind.is_high_impact() {
        tier = Tier::T3;
    }
    tier
}

/// Scope + tier policy for one engagement.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    scope: CompiledScope,
    approvals: [Approval; 4],
    constraints: Constraints,
    engagement: String,
}

impl PolicyEngine {
    pub fn from_roe(roe: &RoE) -> Result<Self, ScopeError> {
        let scope = CompiledScope::from_roe(roe)?;
        let mut approvals = [Approval::Forbidden; 4];
        for tier in Tier::ALL {
            approvals[tier.as_u8() as usize] = roe.approval_for(tier);
        }
        Ok(Self {
            scope,
            approvals,
            constraints: roe.constraints.clone(),
            engagement: roe.metadata.engagement.clone(),
        })
    }

    /// Scope always wins: an out-of-scope action is denied even if its tier is
    /// `auto`, and a Tier 3 action is denied even if the target is in scope.
    #[must_use]
    pub fn assess(&self, action: &Action) -> Assessment {
        let scope = self.scope.check(action);
        let tier = classify(action);
        let approval = self.approvals[tier.as_u8() as usize];

        let decision = if !scope.is_allowed() {
            Decision::Deny
        } else {
            match approval {
                Approval::Auto => Decision::Allow,
                Approval::Human => Decision::RequireApproval,
                Approval::Forbidden => Decision::Deny,
            }
        };

        let mut reasons = Vec::with_capacity(4);
        reasons.push(format!("tier {} - {}", tier.as_u8(), tier.description()));
        if scope.is_allowed() {
            reasons.push("asset in scope".to_owned());
        } else {
            reasons.push(format!("out of scope: {}", scope.explain()));
        }
        if scope.is_allowed() {
            match approval {
                Approval::Auto => reasons.push("tier allowed automatically".to_owned()),
                Approval::Human => reasons.push("tier requires human approval".to_owned()),
                Approval::Forbidden => reasons.push("tier forbidden by the RoE".to_owned()),
            }
        }
        if action.destructive {
            reasons.push("action flagged destructive: tier 3 forced".to_owned());
        }

        Assessment {
            tier,
            approval,
            scope,
            decision,
            reasons,
        }
    }

    #[must_use]
    pub fn scope(&self) -> &CompiledScope {
        &self.scope
    }

    #[must_use]
    pub fn engagement(&self) -> &str {
        &self.engagement
    }

    /// Operational limits the proxy enforces (rate, budget, private ranges).
    #[must_use]
    pub fn constraints(&self) -> &Constraints {
        &self.constraints
    }

    #[must_use]
    pub fn approval_for(&self, tier: Tier) -> Approval {
        self.approvals[tier.as_u8() as usize]
    }
}

#[cfg(test)]
mod tests {
    use aegis_core::{Action, ActionKind, HttpMethod, Intensity, RoE, Target};

    use super::*;

    fn roe() -> RoE {
        RoE::from_yaml_str(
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
        .expect("valid test RoE")
    }

    fn engine() -> PolicyEngine {
        PolicyEngine::from_roe(&roe()).expect("politique compilable")
    }

    fn action(kind: ActionKind, target: &str) -> Action {
        Action::new(kind, Target::parse(target).expect("valid test target"))
    }

    #[test]
    fn safe_get_is_allowed_automatically() {
        let assessment = engine().assess(
            &action(ActionKind::HttpRequest, "https://example.com/").with_method(HttpMethod::Get),
        );
        assert_eq!(assessment.tier, Tier::T1);
        assert_eq!(assessment.approval, Approval::Auto);
        assert_eq!(assessment.decision, Decision::Allow);
        assert!(assessment.is_allowed());
    }

    #[test]
    fn unsafe_verb_requires_approval() {
        let assessment = engine().assess(
            &action(ActionKind::HttpRequest, "https://example.com/login")
                .with_method(HttpMethod::Post),
        );
        assert_eq!(assessment.tier, Tier::T2);
        assert_eq!(assessment.decision, Decision::RequireApproval);
        assert_eq!(assessment.decision.exit_code(), 3);
    }

    #[test]
    fn verb_outside_the_scope_is_denied() {
        let assessment = engine().assess(
            &action(ActionKind::HttpRequest, "https://example.com/item")
                .with_method(HttpMethod::Delete),
        );
        assert_eq!(assessment.scope.reason_code(), "method_not_allowed");
        assert_eq!(assessment.decision, Decision::Deny);
    }

    #[test]
    fn exploitation_is_denied_by_default() {
        let assessment =
            engine().assess(&action(ActionKind::ExploitAttempt, "https://example.com/"));
        assert_eq!(assessment.tier, Tier::T3);
        assert_eq!(assessment.approval, Approval::Forbidden);
        assert_eq!(assessment.decision, Decision::Deny);
        assert_eq!(assessment.decision.exit_code(), 4);
    }

    #[test]
    fn scope_overrides_tier() {
        let assessment = engine().assess(
            &action(ActionKind::HttpRequest, "https://evil.test/").with_method(HttpMethod::Get),
        );
        assert_eq!(assessment.tier, Tier::T1);
        assert_eq!(assessment.approval, Approval::Auto);
        assert_eq!(assessment.decision, Decision::Deny, "scope must win");
        assert_eq!(assessment.scope.reason_code(), "not_in_scope");
    }

    #[test]
    fn private_target_is_denied_even_when_in_cidr_list() {
        let mut roe = roe();
        roe.scope.cidrs.push("10.0.0.0/8".to_owned());
        let engine = PolicyEngine::from_roe(&roe).unwrap();
        let assessment = engine.assess(&action(ActionKind::TlsHandshake, "10.1.2.3:443"));
        assert_eq!(assessment.decision, Decision::Deny);
        assert_eq!(assessment.scope.reason_code(), "private_address");
    }

    #[test]
    fn aggressive_intensity_escalates_to_tier_2() {
        let assessment = engine().assess(
            &action(ActionKind::PortScan, "203.0.113.10").with_intensity(Intensity::Aggressive),
        );
        assert_eq!(assessment.tier, Tier::T2);
        assert_eq!(assessment.decision, Decision::RequireApproval);
    }

    #[test]
    fn destructive_flag_forces_tier_3() {
        let assessment = engine()
            .assess(&action(ActionKind::ContentDiscovery, "https://example.com/").destructive());
        assert_eq!(assessment.tier, Tier::T3);
        assert_eq!(assessment.decision, Decision::Deny);
    }

    #[test]
    fn classification_is_monotonic() {
        let light = classify(
            &action(ActionKind::PortScan, "203.0.113.10").with_intensity(Intensity::Light),
        );
        let normal = classify(&action(ActionKind::PortScan, "203.0.113.10"));
        let aggressive = classify(
            &action(ActionKind::PortScan, "203.0.113.10").with_intensity(Intensity::Aggressive),
        );
        assert!(light <= normal);
        assert!(normal <= aggressive);
    }

    #[test]
    fn engagement_can_allow_exploitation_explicitly() {
        let mut roe = roe();
        roe.authorization.tiers.insert(3, Approval::Human);
        let engine = PolicyEngine::from_roe(&roe).unwrap();
        let assessment = engine.assess(&action(ActionKind::ExploitAttempt, "https://example.com/"));
        assert_eq!(assessment.decision, Decision::RequireApproval);
    }

    #[test]
    fn decision_strings_and_exit_codes_are_stable() {
        assert_eq!(Decision::Allow.as_str(), "allow");
        assert_eq!(Decision::RequireApproval.as_str(), "require_approval");
        assert_eq!(Decision::Deny.as_str(), "deny");
        assert_eq!(Decision::Allow.exit_code(), 0);
    }
}
