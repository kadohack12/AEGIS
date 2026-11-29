use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use ipnet::IpNet;
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;

use crate::action::HttpMethod;
use crate::error::{CoreError, ValidationError, Violation};
use crate::net::{validate_domain, validate_scope_pattern};
use crate::tier::{Approval, Tier};

/// Only this schema version is accepted. Unknown versions fail closed.
pub const SUPPORTED_API_VERSION: &str = "aegis.dev/v1";

/// The `kind` discriminator every RoE document must carry.
pub const ROE_KIND: &str = "RulesOfEngagement";

/// An inclusive range of TCP ports, written `443` or `8000-8100`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PortRange {
    start: u16,
    end: u16,
}

impl PortRange {
    pub fn new(start: u16, end: u16) -> Result<Self, String> {
        if start == 0 || end == 0 {
            return Err("port 0 is not a valid target".to_owned());
        }
        if start > end {
            return Err(format!("invalid range {start}-{end}: start > end"));
        }
        Ok(Self { start, end })
    }

    #[must_use]
    pub const fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("empty port range".to_owned());
        }
        match trimmed.split_once('-') {
            Some((start, end)) => {
                let start = parse_port(start)?;
                let end = parse_port(end)?;
                Self::new(start, end)
            }
            None => {
                let port = parse_port(trimmed)?;
                Self::new(port, port)
            }
        }
    }

    #[must_use]
    pub const fn start(&self) -> u16 {
        self.start
    }

    #[must_use]
    pub const fn end(&self) -> u16 {
        self.end
    }

    #[must_use]
    pub const fn contains(&self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }

    #[must_use]
    pub fn count(&self) -> u32 {
        u32::from(self.end - self.start) + 1
    }
}

fn parse_port(raw: &str) -> Result<u16, String> {
    let trimmed = raw.trim();
    trimmed
        .parse::<u16>()
        .map_err(|_| format!("invalid port `{trimmed}`"))
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

impl Serialize for PortRange {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for PortRange {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Int(u16),
            Text(String),
        }

        match Raw::deserialize(deserializer)? {
            Raw::Int(port) => Self::new(port, port).map_err(D::Error::custom),
            Raw::Text(text) => Self::parse(&text).map_err(D::Error::custom),
        }
    }
}

/// Who signed the engagement and until when it is valid.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub engagement: String,
    pub client: String,
    pub operator: String,
    /// Human who signed the authorisation (name, role or ticket id).
    pub authorized_by: String,
    /// Contract, purchase order or ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_ref: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub valid_from: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub valid_until: OffsetDateTime,
}

/// Assets explicitly excluded from an otherwise in-scope engagement.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exclusions {
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub cidrs: Vec<String>,
}

/// The allow-list. Everything not listed here is out of scope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeSpec {
    /// Exact names (`api.example.com`) or single-level wildcards (`*.example.com`).
    #[serde(default)]
    pub domains: Vec<String>,
    /// IPv4/IPv6 networks in CIDR notation.
    #[serde(default)]
    pub cidrs: Vec<String>,
    /// TCP ports the engagement authorises.
    #[serde(default)]
    pub ports: Vec<PortRange>,
    /// HTTP verbs allowed for `http-request` actions.
    #[serde(default)]
    pub methods: Vec<HttpMethod>,
    #[serde(default)]
    pub exclude: Exclusions,
}

impl ScopeSpec {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty() && self.cidrs.is_empty()
    }

    #[must_use]
    pub fn port_count(&self) -> u32 {
        self.ports.iter().map(PortRange::count).sum()
    }
}

/// Operational limits enforced by the guard and the orchestrator.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Constraints {
    /// Requests per second allowed towards a single host.
    #[serde(default = "default_max_rps")]
    pub max_rps: u32,
    /// Hard budget of requests for the whole engagement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests: Option<u64>,
    /// Allow RFC 1918 / loopback / link-local targets (lab use only).
    #[serde(default)]
    pub allow_private_ranges: bool,
    #[serde(default)]
    pub follow_redirects: bool,
    #[serde(default)]
    pub max_redirects: u32,
    /// Wall-clock budget; the orchestrator stops when exceeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_runtime_minutes: Option<u32>,
}

fn default_max_rps() -> u32 {
    5
}

impl Default for Constraints {
    fn default() -> Self {
        Self {
            max_rps: default_max_rps(),
            max_requests: None,
            allow_private_ranges: false,
            follow_redirects: false,
            max_redirects: 0,
            max_runtime_minutes: None,
        }
    }
}

/// Where a Tier 2/3 approval request is delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HitlMode {
    /// Interactive terminal dashboard.
    #[default]
    Tui,
    /// Plain CLI prompt.
    Cli,
    /// Out-of-band webhook.
    Webhook,
    /// No approval channel: Tier 2/3 actions simply never run.
    #[serde(rename = "none")]
    Disabled,
}

impl HitlMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tui => "tui",
            Self::Cli => "cli",
            Self::Webhook => "webhook",
            Self::Disabled => "none",
        }
    }
}

/// Tier → approval mapping plus the humans allowed to approve.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    #[serde(default = "default_tiers")]
    pub tiers: BTreeMap<u8, Approval>,
    #[serde(default)]
    pub approvers: Vec<String>,
    #[serde(default)]
    pub hitl: HitlMode,
}

fn default_tiers() -> BTreeMap<u8, Approval> {
    BTreeMap::from([
        (0, Approval::Auto),
        (1, Approval::Auto),
        (2, Approval::Human),
        (3, Approval::Forbidden),
    ])
}

impl Default for Authorization {
    fn default() -> Self {
        Self {
            tiers: default_tiers(),
            approvers: Vec::new(),
            hitl: HitlMode::default(),
        }
    }
}

impl Authorization {
    /// Missing tiers are `Forbidden`: an incomplete map can only tighten access.
    #[must_use]
    pub fn approval_for(&self, tier: Tier) -> Approval {
        self.tiers
            .get(&tier.as_u8())
            .copied()
            .unwrap_or(Approval::Forbidden)
    }
}

/// A parsed and validated Rules of Engagement document.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoE {
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    pub kind: String,
    pub metadata: Metadata,
    pub scope: ScopeSpec,
    #[serde(default)]
    pub constraints: Constraints,
    #[serde(default)]
    pub authorization: Authorization,
}

impl RoE {
    /// Reads, parses and validates a RoE file.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).map_err(|source| CoreError::Read {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_yaml_str(&text).map_err(|error| match error {
            CoreError::Parse { source, .. } => CoreError::Parse {
                path: path.display().to_string(),
                source,
            },
            other => other,
        })
    }

    /// Parses YAML then validates. YAML syntax errors and policy violations are
    /// reported separately so an operator knows what to fix first.
    pub fn from_yaml_str(text: &str) -> Result<Self, CoreError> {
        let roe: Self = serde_yaml_ng::from_str(text).map_err(|source| CoreError::Parse {
            path: "<yaml>".to_owned(),
            source,
        })?;
        roe.validate()?;
        Ok(roe)
    }

    pub fn to_yaml_string(&self) -> Result<String, CoreError> {
        serde_yaml_ng::to_string(self).map_err(|source| CoreError::Parse {
            path: "<yaml>".to_owned(),
            source,
        })
    }

    /// Collects every problem in one pass.
    pub fn validate(&self) -> Result<(), ValidationError> {
        let mut violations = Vec::new();

        if self.api_version != SUPPORTED_API_VERSION {
            violations.push(Violation::new(
                "apiVersion",
                format!(
                    "expected `{SUPPORTED_API_VERSION}`, found `{}`",
                    self.api_version
                ),
            ));
        }
        if self.kind != ROE_KIND {
            violations.push(Violation::new(
                "kind",
                format!("expected `{ROE_KIND}`, found `{}`", self.kind),
            ));
        }

        self.validate_metadata(&mut violations);
        self.validate_scope(&mut violations);
        self.validate_constraints(&mut violations);
        self.validate_authorization(&mut violations);

        if violations.is_empty() {
            Ok(())
        } else {
            Err(ValidationError::new(violations))
        }
    }

    fn validate_metadata(&self, violations: &mut Vec<Violation>) {
        for (field, value) in [
            ("metadata.engagement", &self.metadata.engagement),
            ("metadata.client", &self.metadata.client),
            ("metadata.operator", &self.metadata.operator),
            ("metadata.authorized_by", &self.metadata.authorized_by),
        ] {
            if value.trim().is_empty() {
                violations.push(Violation::new(field, "must not be empty"));
            }
        }

        if self.metadata.valid_from >= self.metadata.valid_until {
            violations.push(Violation::new(
                "metadata.valid_until",
                "must be strictly after metadata.valid_from",
            ));
        }
    }

    fn validate_scope(&self, violations: &mut Vec<Violation>) {
        if self.scope.is_empty() {
            violations.push(Violation::new(
                "scope",
                "empty scope: declare at least one domain or CIDR (deny by default)",
            ));
        }

        for (index, domain) in self.scope.domains.iter().enumerate() {
            if let Err(message) = validate_scope_pattern(domain) {
                violations.push(Violation::new(format!("scope.domains[{index}]"), message));
            }
        }

        for (index, cidr) in self.scope.cidrs.iter().enumerate() {
            match cidr.parse::<IpNet>() {
                Ok(network) if network.prefix_len() == 0 => violations.push(Violation::new(
                    format!("scope.cidrs[{index}]"),
                    "prefix /0 is forbidden: it would authorise the whole Internet",
                )),
                Ok(_) => {}
                Err(error) => violations.push(Violation::new(
                    format!("scope.cidrs[{index}]"),
                    format!("invalid CIDR `{cidr}`: {error}"),
                )),
            }
        }

        if self.scope.ports.is_empty() {
            violations.push(Violation::new(
                "scope.ports",
                "no port allowed: the scope would permit no network action",
            ));
        }

        if self.scope.methods.is_empty() {
            violations.push(Violation::new(
                "scope.methods",
                "no HTTP method allowed: add at least GET or HEAD",
            ));
        }

        for (index, domain) in self.scope.exclude.domains.iter().enumerate() {
            if let Err(message) = validate_scope_pattern(domain) {
                violations.push(Violation::new(
                    format!("scope.exclude.domains[{index}]"),
                    message,
                ));
            }
        }

        for (index, cidr) in self.scope.exclude.cidrs.iter().enumerate() {
            if let Err(error) = cidr.parse::<IpNet>() {
                violations.push(Violation::new(
                    format!("scope.exclude.cidrs[{index}]"),
                    format!("invalid CIDR `{cidr}`: {error}"),
                ));
            }
        }
    }

    fn validate_constraints(&self, violations: &mut Vec<Violation>) {
        if self.constraints.max_rps == 0 {
            violations.push(Violation::new(
                "constraints.max_rps",
                "must be greater than 0",
            ));
        }
        if self.constraints.max_requests == Some(0) {
            violations.push(Violation::new(
                "constraints.max_requests",
                "must be greater than 0",
            ));
        }
        if self.constraints.max_runtime_minutes == Some(0) {
            violations.push(Violation::new(
                "constraints.max_runtime_minutes",
                "must be greater than 0",
            ));
        }
    }

    fn validate_authorization(&self, violations: &mut Vec<Violation>) {
        for key in self.authorization.tiers.keys() {
            if Tier::from_u8(*key).is_none() {
                violations.push(Violation::new(
                    format!("authorization.tiers.{key}"),
                    "unknown tier: only 0, 1, 2 and 3 exist",
                ));
            }
        }

        for tier in Tier::ALL {
            if !self.authorization.tiers.contains_key(&tier.as_u8()) {
                violations.push(Violation::new(
                    format!("authorization.tiers.{}", tier.as_u8()),
                    "missing tier: all four tiers must be defined",
                ));
            }
        }
    }

    #[must_use]
    pub fn is_active_at(&self, now: OffsetDateTime) -> bool {
        now >= self.metadata.valid_from && now <= self.metadata.valid_until
    }

    #[must_use]
    pub fn is_active_now(&self) -> bool {
        self.is_active_at(OffsetDateTime::now_utc())
    }

    #[must_use]
    pub fn approval_for(&self, tier: Tier) -> Approval {
        self.authorization.approval_for(tier)
    }

    /// Canonical, normalised scope entries (lowercase, wildcards checked).
    pub fn normalised_domains(&self) -> Vec<String> {
        self.scope
            .domains
            .iter()
            .filter_map(|pattern| validate_scope_pattern(pattern).ok())
            .collect()
    }

    #[must_use]
    pub fn normalised_cidrs(&self) -> Vec<IpNet> {
        self.scope
            .cidrs
            .iter()
            .filter_map(|cidr| cidr.parse::<IpNet>().ok())
            .collect()
    }

    #[must_use]
    pub fn port_count(&self) -> u32 {
        self.scope.port_count()
    }
}

/// Validates a bare hostname, exposed for callers that do not build a [`RoE`].
pub fn normalise_domain(input: &str) -> Result<String, String> {
    validate_domain(input)
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    fn minimal_yaml() -> String {
        r#"
apiVersion: aegis.dev/v1
kind: RulesOfEngagement
metadata:
  engagement: ACME-Q4
  client: ACME
  operator: kadohack12
  authorized_by: CISO <ciso@acme.test>
  authorization_ref: PO-2026-0421
  valid_from: 2026-11-01T00:00:00Z
  valid_until: 2026-12-31T23:59:59Z
scope:
  domains:
    - example.com
    - "*.example.com"
  cidrs:
    - 203.0.113.0/24
  ports: [80, 443, "8000-8100"]
  methods: [GET, HEAD]
  exclude:
    domains: [admin.example.com]
    cidrs: [203.0.113.128/25]
constraints:
  max_rps: 5
  max_requests: 20000
authorization:
  tiers:
    0: auto
    1: auto
    2: human
    3: forbidden
  approvers: [kadohack12]
  hitl: tui
"#
        .to_owned()
    }

    #[test]
    fn parses_a_complete_document() {
        let roe = RoE::from_yaml_str(&minimal_yaml()).expect("RoE valide");
        assert_eq!(roe.metadata.engagement, "ACME-Q4");
        assert_eq!(roe.scope.domains.len(), 2);
        assert_eq!(roe.scope.ports.len(), 3);
        assert_eq!(roe.port_count(), 1 + 1 + 101);
        assert_eq!(roe.approval_for(Tier::T2), Approval::Human);
        assert_eq!(roe.approval_for(Tier::T3), Approval::Forbidden);
        assert!(roe.constraints.max_rps == 5);
        assert!(!roe.constraints.allow_private_ranges);
    }

    #[test]
    fn defaults_are_fail_closed() {
        let yaml = minimal_yaml()
            .replace("constraints:\n  max_rps: 5\n  max_requests: 20000\n", "")
            .replace(
                "authorization:\n  tiers:\n    0: auto\n    1: auto\n    2: human\n    3: forbidden\n  approvers: [kadohack12]\n  hitl: tui\n",
                "",
            );
        let roe = RoE::from_yaml_str(&yaml).expect("RoE valide");
        assert_eq!(roe.constraints.max_rps, 5);
        assert!(!roe.constraints.follow_redirects);
        assert_eq!(roe.approval_for(Tier::T2), Approval::Human);
        assert_eq!(roe.approval_for(Tier::T3), Approval::Forbidden);
    }

    #[test]
    fn empty_scope_is_rejected() {
        let yaml = minimal_yaml().replace(
            "  domains:\n    - example.com\n    - \"*.example.com\"\n  cidrs:\n    - 203.0.113.0/24\n",
            "",
        );
        let error = RoE::from_yaml_str(&yaml).expect_err("empty scope");
        let violations = match error {
            CoreError::Validation(error) => error,
            other => panic!("erreur inattendue : {other}"),
        };
        assert!(violations
            .violations()
            .iter()
            .any(|violation| violation.field() == "scope"));
    }

    #[test]
    fn all_violations_are_reported_at_once() {
        let yaml = minimal_yaml()
            .replace("apiVersion: aegis.dev/v1", "apiVersion: aegis.dev/v0")
            .replace("kind: RulesOfEngagement", "kind: Something")
            .replace("  engagement: ACME-Q4", "  engagement: \"\"")
            .replace("  ports: [80, 443, \"8000-8100\"]", "  ports: []")
            .replace("  methods: [GET, HEAD]", "  methods: []")
            .replace("  max_rps: 5", "  max_rps: 0");
        let error = RoE::from_yaml_str(&yaml).expect_err("invalid document");
        let violations = match error {
            CoreError::Validation(error) => error,
            other => panic!("erreur inattendue : {other}"),
        };
        assert!(
            violations.violations().len() >= 6,
            "expected at least 6 violations, got {:?}",
            violations.violations()
        );
    }

    #[test]
    fn wildcard_slash_zero_is_rejected() {
        let yaml = minimal_yaml().replace("    - 203.0.113.0/24", "    - 0.0.0.0/0");
        let error = RoE::from_yaml_str(&yaml).expect_err("CIDR /0 forbidden");
        let violations = match error {
            CoreError::Validation(error) => error,
            other => panic!("erreur inattendue : {other}"),
        };
        assert!(violations
            .violations()
            .iter()
            .any(|violation| violation.message().contains("/0")));
    }

    #[test]
    fn invalid_wildcard_is_rejected() {
        let yaml = minimal_yaml().replace("\"*.example.com\"", "\"*example.com\"");
        let error = RoE::from_yaml_str(&yaml).expect_err("invalid wildcard");
        assert!(matches!(error, CoreError::Validation(_)));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let yaml = minimal_yaml().replace("  max_rps: 5", "  max_rps: 5\n  allow_all: true");
        let error = RoE::from_yaml_str(&yaml).expect_err("unknown field");
        assert!(matches!(error, CoreError::Parse { .. }));
    }

    #[test]
    fn inverted_validity_window_is_rejected() {
        let yaml = minimal_yaml().replace(
            "  valid_from: 2026-11-01T00:00:00Z",
            "  valid_from: 2027-01-01T00:00:00Z",
        );
        let error = RoE::from_yaml_str(&yaml).expect_err("inverted window");
        assert!(matches!(error, CoreError::Validation(_)));
    }

    #[test]
    fn missing_tier_is_forbidden_not_default_auto() {
        let yaml = minimal_yaml().replace("    3: forbidden\n", "");
        let error = RoE::from_yaml_str(&yaml).expect_err("missing tier");
        assert!(matches!(error, CoreError::Validation(_)));

        let mut authorization = Authorization::default();
        authorization.tiers.remove(&3);
        assert_eq!(authorization.approval_for(Tier::T3), Approval::Forbidden);
    }

    #[test]
    fn validity_window_is_enforced() {
        let roe = RoE::from_yaml_str(&minimal_yaml()).expect("RoE valide");
        assert!(roe.is_active_at(datetime!(2026-11-15 12:00:00 UTC)));
        assert!(!roe.is_active_at(datetime!(2026-10-31 23:59:59 UTC)));
        assert!(!roe.is_active_at(datetime!(2027-01-01 00:00:00 UTC)));
    }

    #[test]
    fn port_ranges_parse_and_contain() {
        let single = PortRange::parse("443").expect("valide");
        assert!(single.contains(443));
        assert!(!single.contains(444));
        assert_eq!(single.count(), 1);

        let range = PortRange::parse("8000-8100").expect("valide");
        assert!(range.contains(8000));
        assert!(range.contains(8100));
        assert!(!range.contains(8101));
        assert_eq!(range.count(), 101);

        for invalid in ["", "0", "9000-8000", "abc", "1-", "-2", "70000"] {
            assert!(PortRange::parse(invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn port_range_deserialises_from_int_and_string() {
        #[derive(Deserialize)]
        struct Wrapper {
            ports: Vec<PortRange>,
        }
        let parsed: Wrapper =
            serde_yaml_ng::from_str("ports: [80, \"8000-8100\"]").expect("valide");
        assert_eq!(parsed.ports[0], PortRange::single(80));
        assert_eq!(parsed.ports[1], PortRange::new(8000, 8100).unwrap());
    }

    #[test]
    fn roundtrips_through_yaml() {
        let roe = RoE::from_yaml_str(&minimal_yaml()).expect("RoE valide");
        let text = roe.to_yaml_string().expect("serialisation");
        let again = RoE::from_yaml_str(&text).expect("relecture");
        assert_eq!(again.metadata.engagement, roe.metadata.engagement);
        assert_eq!(again.scope.ports, roe.scope.ports);
    }
}
