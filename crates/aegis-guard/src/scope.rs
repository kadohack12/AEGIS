use std::fmt;
use std::net::IpAddr;

use aegis_core::{
    classify_address, validate_scope_pattern, Action, ActionKind, AddressClass, Host, HttpMethod,
    PortRange, RoE,
};
use ipnet::IpNet;
use thiserror::Error;

/// Why an action was refused by the scope matcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DenyReason {
    /// The RoE declares no asset at all.
    EmptyScope,
    /// The asset is not covered by any allow-list entry.
    NotInScope,
    /// The asset matches an explicit exclusion, which always wins.
    Excluded,
    /// Link-local, metadata, multicast or unspecified address. Never allowed,
    /// even in lab mode.
    ReservedAddress,
    /// RFC 1918, loopback or CGNAT address outside lab mode.
    PrivateOrReservedAddress,
    /// The port is not in `scope.ports`.
    PortNotAllowed,
    /// The HTTP verb is not in `scope.methods`.
    MethodNotAllowed,
}

impl DenyReason {
    /// Stable machine-readable code, safe to log and to expose in JSON.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::EmptyScope => "empty_scope",
            Self::NotInScope => "not_in_scope",
            Self::Excluded => "excluded",
            Self::ReservedAddress => "reserved_address",
            Self::PrivateOrReservedAddress => "private_address",
            Self::PortNotAllowed => "port_not_allowed",
            Self::MethodNotAllowed => "method_not_allowed",
        }
    }
}

impl fmt::Display for DenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::EmptyScope => "the RoE declares no asset",
            Self::NotInScope => "asset outside the authorised scope",
            Self::Excluded => "asset explicitly excluded from the scope",
            Self::ReservedAddress => "reserved, link-local or metadata address (SSRF) forbidden",
            Self::PrivateOrReservedAddress => "private or loopback address (SSRF) not authorised",
            Self::PortNotAllowed => "port not authorised by the scope",
            Self::MethodNotAllowed => "HTTP method not authorised by the scope",
        };
        f.write_str(message)
    }
}

/// Result of a scope check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScopeVerdict {
    InScope,
    OutOfScope(DenyReason),
}

impl ScopeVerdict {
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::InScope)
    }

    #[must_use]
    pub const fn reason_code(self) -> &'static str {
        match self {
            Self::InScope => "in_scope",
            Self::OutOfScope(reason) => reason.code(),
        }
    }

    #[must_use]
    pub fn explain(self) -> String {
        match self {
            Self::InScope => "in scope".to_owned(),
            Self::OutOfScope(reason) => reason.to_string(),
        }
    }
}

/// A validated scope entry: either an exact host or a `*.suffix` wildcard.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DomainRule {
    Exact(String),
    Wildcard(String),
}

impl DomainRule {
    pub fn parse(pattern: &str) -> Result<Self, ScopeError> {
        let normalised =
            validate_scope_pattern(pattern).map_err(|message| ScopeError::InvalidEntry {
                field: "scope.domains".to_owned(),
                message: format!("{pattern:?}: {message}"),
            })?;

        Ok(match normalised.strip_prefix("*.") {
            Some(suffix) => Self::Wildcard(suffix.to_owned()),
            None => Self::Exact(normalised),
        })
    }

    /// `*.example.com` matches `a.example.com` and `a.b.example.com`, never the
    /// apex `example.com`.
    #[must_use]
    pub fn matches(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        match self {
            Self::Exact(domain) => host == *domain,
            Self::Wildcard(suffix) => {
                host.len() > suffix.len()
                    && host.ends_with(suffix.as_str())
                    && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
            }
        }
    }

    #[must_use]
    pub fn as_str(&self) -> String {
        match self {
            Self::Exact(domain) => domain.clone(),
            Self::Wildcard(suffix) => format!("*.{suffix}"),
        }
    }
}

/// Errors raised while compiling a RoE into an executable scope.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ScopeError {
    #[error("{field}: {message}")]
    InvalidEntry { field: String, message: String },
    #[error("the RoE declares no asset: the scope would be empty")]
    EmptyScope,
}

/// Read-only view used by the CLI and the TUI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeSummary {
    pub domains: Vec<String>,
    pub cidrs: Vec<String>,
    pub ports: Vec<String>,
    pub methods: Vec<String>,
    pub excluded_domains: Vec<String>,
    pub excluded_cidrs: Vec<String>,
    pub allow_private_ranges: bool,
    pub port_count: u32,
}

/// The RoE scope, pre-parsed into structures that answer in O(n) with no
/// allocation and no I/O.
#[derive(Debug, Clone)]
pub struct CompiledScope {
    domains: Vec<DomainRule>,
    cidrs: Vec<IpNet>,
    ports: Vec<PortRange>,
    methods: Vec<HttpMethod>,
    excluded_domains: Vec<DomainRule>,
    excluded_cidrs: Vec<IpNet>,
    allow_private_ranges: bool,
}

impl CompiledScope {
    pub fn from_roe(roe: &RoE) -> Result<Self, ScopeError> {
        let domains = roe
            .scope
            .domains
            .iter()
            .map(|pattern| DomainRule::parse(pattern))
            .collect::<Result<Vec<_>, _>>()?;

        let excluded_domains = roe
            .scope
            .exclude
            .domains
            .iter()
            .map(|pattern| DomainRule::parse(pattern))
            .collect::<Result<Vec<_>, _>>()?;

        let cidrs = parse_cidrs(&roe.scope.cidrs, "scope.cidrs")?;
        let excluded_cidrs = parse_cidrs(&roe.scope.exclude.cidrs, "scope.exclude.cidrs")?;

        if domains.is_empty() && cidrs.is_empty() {
            return Err(ScopeError::EmptyScope);
        }

        Ok(Self {
            domains,
            cidrs,
            ports: roe.scope.ports.clone(),
            methods: roe.scope.methods.clone(),
            excluded_domains,
            excluded_cidrs,
            allow_private_ranges: roe.constraints.allow_private_ranges,
        })
    }

    /// Full check for one action: host, then verb, then port.
    #[must_use]
    pub fn check(&self, action: &Action) -> ScopeVerdict {
        let host_verdict = self.check_host(&action.target.host);
        if !host_verdict.is_allowed() {
            return host_verdict;
        }

        if let Some(method) = action.method {
            let method_verdict = self.check_method(method);
            if !method_verdict.is_allowed() {
                return method_verdict;
            }
        }

        if requires_port_check(action.kind) {
            let port = action.target.effective_port();
            if !self.port_allowed(port) {
                return ScopeVerdict::OutOfScope(DenyReason::PortNotAllowed);
            }
        }

        ScopeVerdict::InScope
    }

    #[must_use]
    pub fn check_host(&self, host: &Host) -> ScopeVerdict {
        match host {
            Host::Ip(ip) => self.check_ip(*ip),
            Host::Domain(domain) => self.check_domain(domain),
        }
    }

    #[must_use]
    pub fn check_domain(&self, domain: &str) -> ScopeVerdict {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();

        if self
            .excluded_domains
            .iter()
            .any(|rule| rule.matches(&domain))
        {
            return ScopeVerdict::OutOfScope(DenyReason::Excluded);
        }
        if self.domains.is_empty() {
            return ScopeVerdict::OutOfScope(DenyReason::EmptyScope);
        }
        if self.domains.iter().any(|rule| rule.matches(&domain)) {
            ScopeVerdict::InScope
        } else {
            ScopeVerdict::OutOfScope(DenyReason::NotInScope)
        }
    }

    /// Check a resolved address.
    ///
    /// Call this on the IP the connection is *actually* opened to, not on the
    /// name the agent asked for: that is what defeats DNS rebinding and
    /// SSRF-through-resolution.
    #[must_use]
    pub fn check_ip(&self, ip: IpAddr) -> ScopeVerdict {
        if let Some(verdict) = self.check_address_class(ip) {
            return verdict;
        }
        if self.cidrs.is_empty() {
            return ScopeVerdict::OutOfScope(DenyReason::EmptyScope);
        }
        if self.cidrs.iter().any(|network| network.contains(&ip)) {
            ScopeVerdict::InScope
        } else {
            ScopeVerdict::OutOfScope(DenyReason::NotInScope)
        }
    }

    /// Check an address the guard is about to open a connection to.
    ///
    /// Unlike [`Self::check_ip`], a missing CIDR list is not an error: the
    /// hostname was already matched against `scope.domains`, and this call only
    /// adds the SSRF backstop plus the CIDR constraint when one is declared.
    /// Run it on every address returned by the resolver, then connect to one of
    /// them: that is what makes DNS pinning effective.
    #[must_use]
    pub fn check_resolved_ip(&self, ip: IpAddr) -> ScopeVerdict {
        if let Some(verdict) = self.check_address_class(ip) {
            return verdict;
        }
        if self.cidrs.is_empty() || self.cidrs.iter().any(|network| network.contains(&ip)) {
            ScopeVerdict::InScope
        } else {
            ScopeVerdict::OutOfScope(DenyReason::NotInScope)
        }
    }

    fn check_address_class(&self, ip: IpAddr) -> Option<ScopeVerdict> {
        if self
            .excluded_cidrs
            .iter()
            .any(|network| network.contains(&ip))
        {
            return Some(ScopeVerdict::OutOfScope(DenyReason::Excluded));
        }
        match classify_address(ip) {
            AddressClass::Reserved => Some(ScopeVerdict::OutOfScope(DenyReason::ReservedAddress)),
            AddressClass::Private if !self.allow_private_ranges => Some(ScopeVerdict::OutOfScope(
                DenyReason::PrivateOrReservedAddress,
            )),
            _ => None,
        }
    }

    #[must_use]
    pub fn check_method(&self, method: HttpMethod) -> ScopeVerdict {
        if self.methods.contains(&method) {
            ScopeVerdict::InScope
        } else {
            ScopeVerdict::OutOfScope(DenyReason::MethodNotAllowed)
        }
    }

    #[must_use]
    pub fn port_allowed(&self, port: u16) -> bool {
        self.ports.iter().any(|range| range.contains(port))
    }

    #[must_use]
    pub fn allow_private_ranges(&self) -> bool {
        self.allow_private_ranges
    }

    #[must_use]
    pub fn summary(&self) -> ScopeSummary {
        ScopeSummary {
            domains: self.domains.iter().map(DomainRule::as_str).collect(),
            cidrs: self.cidrs.iter().map(ToString::to_string).collect(),
            ports: self.ports.iter().map(ToString::to_string).collect(),
            methods: self.methods.iter().map(ToString::to_string).collect(),
            excluded_domains: self
                .excluded_domains
                .iter()
                .map(DomainRule::as_str)
                .collect(),
            excluded_cidrs: self
                .excluded_cidrs
                .iter()
                .map(ToString::to_string)
                .collect(),
            allow_private_ranges: self.allow_private_ranges,
            port_count: self.ports.iter().map(PortRange::count).sum(),
        }
    }
}

fn parse_cidrs(entries: &[String], field: &str) -> Result<Vec<IpNet>, ScopeError> {
    entries
        .iter()
        .map(|entry| {
            entry
                .parse::<IpNet>()
                .map_err(|error| ScopeError::InvalidEntry {
                    field: field.to_owned(),
                    message: format!("{entry:?}: {error}"),
                })
        })
        .collect()
}

/// Ports matter for anything that opens a connection to a specific service.
///
/// A DNS lookup goes to the resolver, not to a target port; a port scan uses the
/// RoE port list as a whole; passive analysis and file writes touch no socket.
#[must_use]
pub const fn requires_port_check(kind: ActionKind) -> bool {
    !matches!(
        kind,
        ActionKind::PassiveAnalysis
            | ActionKind::DnsLookup
            | ActionKind::FileWrite
            | ActionKind::PortScan
    )
}

#[cfg(test)]
mod tests {
    use aegis_core::{Action, ActionKind, Host, HttpMethod, Intensity, RoE, Target};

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
  domains:
    - example.com
    - "*.example.com"
  cidrs:
    - 203.0.113.0/24
  ports: [80, 443, "8000-8010"]
  methods: [GET, HEAD]
  exclude:
    domains: [admin.example.com]
    cidrs: [203.0.113.128/25]
"#,
        )
        .expect("valid test RoE")
    }

    fn action(kind: ActionKind, target: &str) -> Action {
        Action::new(kind, Target::parse(target).expect("valid test target"))
    }

    #[test]
    fn exact_and_wildcard_domains() {
        let scope = CompiledScope::from_roe(&roe()).unwrap();
        assert_eq!(scope.check_domain("example.com"), ScopeVerdict::InScope);
        assert_eq!(scope.check_domain("api.example.com"), ScopeVerdict::InScope);
        assert_eq!(
            scope.check_domain("deep.api.example.com"),
            ScopeVerdict::InScope
        );
        assert_eq!(
            scope.check_domain("example.com.evil.test"),
            ScopeVerdict::OutOfScope(DenyReason::NotInScope)
        );
        assert_eq!(
            scope.check_domain("evil-example.com"),
            ScopeVerdict::OutOfScope(DenyReason::NotInScope)
        );
        assert_eq!(
            scope.check_domain("example.org"),
            ScopeVerdict::OutOfScope(DenyReason::NotInScope)
        );
    }

    #[test]
    fn wildcard_does_not_match_the_apex() {
        let mut roe = roe();
        roe.scope.domains = vec!["*.example.com".to_owned()];
        let scope = CompiledScope::from_roe(&roe).unwrap();
        assert_eq!(
            scope.check_domain("example.com"),
            ScopeVerdict::OutOfScope(DenyReason::NotInScope)
        );
        assert_eq!(scope.check_domain("api.example.com"), ScopeVerdict::InScope);
    }

    #[test]
    fn exclusions_win_over_inclusions() {
        let scope = CompiledScope::from_roe(&roe()).unwrap();
        assert_eq!(
            scope.check_domain("admin.example.com"),
            ScopeVerdict::OutOfScope(DenyReason::Excluded)
        );
        assert_eq!(
            scope.check_ip("203.0.113.200".parse().unwrap()),
            ScopeVerdict::OutOfScope(DenyReason::Excluded)
        );
    }

    #[test]
    fn cidr_membership_is_enforced() {
        let scope = CompiledScope::from_roe(&roe()).unwrap();
        assert_eq!(
            scope.check_ip("203.0.113.10".parse().unwrap()),
            ScopeVerdict::InScope
        );
        assert_eq!(
            scope.check_ip("203.0.113.127".parse().unwrap()),
            ScopeVerdict::InScope
        );
        assert_eq!(
            scope.check_ip("198.51.100.10".parse().unwrap()),
            ScopeVerdict::OutOfScope(DenyReason::NotInScope)
        );
    }

    #[test]
    fn private_addresses_are_blocked_by_default() {
        let scope = CompiledScope::from_roe(&roe()).unwrap();
        for candidate in ["127.0.0.1", "10.0.0.5", "192.168.0.10", "100.64.0.1"] {
            assert_eq!(
                scope.check_ip(candidate.parse().unwrap()),
                ScopeVerdict::OutOfScope(DenyReason::PrivateOrReservedAddress),
                "{candidate}"
            );
        }
    }

    #[test]
    fn reserved_addresses_are_blocked_even_in_lab_mode() {
        let mut roe = roe();
        roe.constraints.allow_private_ranges = true;
        roe.scope.cidrs.push("169.254.0.0/16".to_owned());
        let scope = CompiledScope::from_roe(&roe).unwrap();
        for candidate in ["169.254.169.254", "0.0.0.0", "224.0.0.1"] {
            assert_eq!(
                scope.check_ip(candidate.parse().unwrap()),
                ScopeVerdict::OutOfScope(DenyReason::ReservedAddress),
                "{candidate}"
            );
        }
    }

    #[test]
    fn resolved_addresses_are_validated_against_the_scope() {
        let scope = CompiledScope::from_roe(&roe()).unwrap();
        // Domain-only entries still constrain the resolved address to public space.
        assert_eq!(
            scope.check_resolved_ip("169.254.169.254".parse().unwrap()),
            ScopeVerdict::OutOfScope(DenyReason::ReservedAddress)
        );
        assert_eq!(
            scope.check_resolved_ip("127.0.0.1".parse().unwrap()),
            ScopeVerdict::OutOfScope(DenyReason::PrivateOrReservedAddress)
        );
        // When the RoE declares CIDRs, a hijacked name cannot leave them.
        assert_eq!(
            scope.check_resolved_ip("203.0.113.10".parse().unwrap()),
            ScopeVerdict::InScope
        );
        assert_eq!(
            scope.check_resolved_ip("198.51.100.10".parse().unwrap()),
            ScopeVerdict::OutOfScope(DenyReason::NotInScope)
        );
    }

    #[test]
    fn resolved_addresses_ignore_cidrs_when_none_are_declared() {
        let mut roe = roe();
        roe.scope.cidrs.clear();
        roe.scope.exclude.cidrs.clear();
        let scope = CompiledScope::from_roe(&roe).unwrap();
        assert_eq!(
            scope.check_resolved_ip("93.184.216.34".parse().unwrap()),
            ScopeVerdict::InScope
        );
        // An IP literal target, however, still needs an explicit CIDR entry.
        assert_eq!(
            scope.check_ip("93.184.216.34".parse().unwrap()),
            ScopeVerdict::OutOfScope(DenyReason::EmptyScope)
        );
    }

    #[test]
    fn lab_mode_allows_private_ranges_when_declared() {
        let mut roe = roe();
        roe.constraints.allow_private_ranges = true;
        roe.scope.cidrs.push("127.0.0.0/8".to_owned());
        let scope = CompiledScope::from_roe(&roe).unwrap();
        assert!(scope.allow_private_ranges());
        assert_eq!(
            scope.check_ip("127.0.0.1".parse().unwrap()),
            ScopeVerdict::InScope
        );
    }

    #[test]
    fn ports_and_methods_are_checked() {
        let scope = CompiledScope::from_roe(&roe()).unwrap();
        let get =
            action(ActionKind::HttpRequest, "https://example.com/").with_method(HttpMethod::Get);
        assert_eq!(scope.check(&get), ScopeVerdict::InScope);

        let post = action(ActionKind::HttpRequest, "https://example.com/login")
            .with_method(HttpMethod::Post);
        assert_eq!(
            scope.check(&post),
            ScopeVerdict::OutOfScope(DenyReason::MethodNotAllowed)
        );

        let odd_port = action(ActionKind::TlsHandshake, "https://example.com:8443/");
        assert_eq!(
            scope.check(&odd_port),
            ScopeVerdict::OutOfScope(DenyReason::PortNotAllowed)
        );

        let allowed_port = action(ActionKind::TlsHandshake, "https://example.com:8005/");
        assert_eq!(scope.check(&allowed_port), ScopeVerdict::InScope);
    }

    #[test]
    fn dns_lookup_does_not_require_a_target_port() {
        let scope = CompiledScope::from_roe(&roe()).unwrap();
        let lookup = action(ActionKind::DnsLookup, "example.com");
        assert_eq!(scope.check(&lookup), ScopeVerdict::InScope);
    }

    #[test]
    fn port_scan_ignores_target_port_and_uses_the_roe_list() {
        let scope = CompiledScope::from_roe(&roe()).unwrap();
        let scan = action(ActionKind::PortScan, "203.0.113.10").with_intensity(Intensity::Light);
        assert_eq!(scope.check(&scan), ScopeVerdict::InScope);
    }

    #[test]
    fn ip_targets_are_matched_against_cidrs() {
        let scope = CompiledScope::from_roe(&roe()).unwrap();
        let inside = action(ActionKind::ServiceProbe, "203.0.113.10:443");
        assert_eq!(scope.check(&inside), ScopeVerdict::InScope);

        let outside = action(ActionKind::ServiceProbe, "198.51.100.10:443");
        assert_eq!(
            scope.check(&outside),
            ScopeVerdict::OutOfScope(DenyReason::NotInScope)
        );

        let host = Host::Ip("203.0.113.10".parse().unwrap());
        assert_eq!(scope.check_host(&host), ScopeVerdict::InScope);
    }

    #[test]
    fn summary_reports_the_compiled_perimeter() {
        let scope = CompiledScope::from_roe(&roe()).unwrap();
        let summary = scope.summary();
        assert_eq!(summary.domains, vec!["example.com", "*.example.com"]);
        assert_eq!(summary.cidrs, vec!["203.0.113.0/24"]);
        assert_eq!(summary.port_count, 13);
        assert!(!summary.allow_private_ranges);
        assert_eq!(summary.excluded_domains, vec!["admin.example.com"]);
    }

    #[test]
    fn empty_scope_is_a_compile_error() {
        let mut roe = roe();
        roe.scope.domains.clear();
        roe.scope.cidrs.clear();
        assert_eq!(
            CompiledScope::from_roe(&roe).unwrap_err(),
            ScopeError::EmptyScope
        );
    }

    #[test]
    fn deny_reason_codes_are_stable() {
        assert_eq!(DenyReason::NotInScope.code(), "not_in_scope");
        assert_eq!(
            DenyReason::PrivateOrReservedAddress.code(),
            "private_address"
        );
        assert_eq!(ScopeVerdict::InScope.reason_code(), "in_scope");
    }
}
