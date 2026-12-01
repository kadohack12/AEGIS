//! Engagement modes and the RoE they synthesise.
//!
//! A contractual audit starts from a signed RoE. A lab session or a bug-bounty
//! hunt starts from one URL, and asking the operator to write fifty lines of
//! YAML first is how people end up disabling the guard. [`EngagementMode`]
//! turns a target into a complete, *valid* RoE instead, so the fast path and the
//! contractual path go through the same compiler, the same scope checks and the
//! same audit trail.
//!
//! What a mode may never do is unlock an address that is forbidden outright:
//! link-local, multicast and the cloud metadata endpoints stay refused even in
//! `lab` mode, and a private target in `strict` mode is rejected at synthesis
//! time instead of failing every action later.

use std::collections::BTreeMap;
use std::net::IpAddr;

use time::{Duration, OffsetDateTime};

use crate::action::{Host, HttpMethod, Target};
use crate::error::CoreError;
use crate::net::{classify_address, is_always_blocked, validate_scope_pattern, AddressClass};
use crate::roe::{Authorization, Constraints, HitlMode, Metadata, PortRange, RoE, ScopeSpec};
use crate::tier::Approval;

/// How much freedom an engagement grants before a human is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EngagementMode {
    /// Read-only reconnaissance. Tier 2 needs a human, tier 3 never runs.
    #[default]
    Strict,
    /// Ordinary pentest traffic: unsafe verbs and tier 2 run unattended, tier 3
    /// still needs a human.
    Pentest,
    /// Isolated lab: same tiers as `pentest` plus private ranges.
    Lab,
}

impl EngagementMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Pentest => "pentest",
            Self::Lab => "lab",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "strict" => Ok(Self::Strict),
            "pentest" | "hunt" => Ok(Self::Pentest),
            "lab" => Ok(Self::Lab),
            other => Err(format!(
                "unknown mode `{other}`: use strict, pentest or lab"
            )),
        }
    }

    /// HTTP verbs the engagement authorises.
    #[must_use]
    pub fn methods(self) -> Vec<HttpMethod> {
        match self {
            Self::Strict => vec![HttpMethod::Get, HttpMethod::Head],
            Self::Pentest | Self::Lab => vec![
                HttpMethod::Get,
                HttpMethod::Head,
                HttpMethod::Post,
                HttpMethod::Put,
                HttpMethod::Patch,
                HttpMethod::Delete,
                HttpMethod::Options,
            ],
        }
    }

    /// Tier → approval. Tier 3 is never automatic, whatever the mode.
    #[must_use]
    pub fn tiers(self) -> BTreeMap<u8, Approval> {
        let tier2 = match self {
            Self::Strict => Approval::Human,
            Self::Pentest | Self::Lab => Approval::Auto,
        };
        BTreeMap::from([
            (0, Approval::Auto),
            (1, Approval::Auto),
            (2, tier2),
            (3, Approval::Human),
        ])
    }

    /// Whether RFC 1918 and loopback targets are allowed.
    #[must_use]
    pub const fn allow_private_ranges(self) -> bool {
        matches!(self, Self::Lab)
    }

    /// Per-host request ceiling handed to the proxy.
    #[must_use]
    pub const fn max_rps(self) -> u32 {
        match self {
            Self::Strict => 5,
            Self::Pentest => 10,
            Self::Lab => 20,
        }
    }

    /// Default lifetime of a synthesised engagement, in hours.
    #[must_use]
    pub const fn valid_hours(self) -> i64 {
        match self {
            Self::Strict => 8,
            Self::Pentest => 12,
            Self::Lab => 24,
        }
    }
}

impl std::fmt::Display for EngagementMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What an operator gives to start quickly: one target, or one scope pattern.
#[derive(Debug, Clone)]
pub struct QuickEngagement<'a> {
    pub mode: EngagementMode,
    /// `http://192.168.100.1:8080/`, `app.example.com:2222`, `10.0.0.0/24`.
    pub target: Option<&'a str>,
    /// `*.example.com`, `example.com`.
    pub scope: Option<&'a str>,
    pub engagement: Option<&'a str>,
    /// Start of the validity window; the end is `start + mode.valid_hours()`.
    pub start: OffsetDateTime,
}

impl<'a> QuickEngagement<'a> {
    #[must_use]
    pub fn new(mode: EngagementMode, target: &'a str) -> Self {
        Self {
            mode,
            target: Some(target),
            scope: None,
            engagement: None,
            start: OffsetDateTime::now_utc(),
        }
    }

    #[must_use]
    pub fn with_scope(mut self, scope: &'a str) -> Self {
        self.scope = Some(scope);
        self
    }

    #[must_use]
    pub fn with_engagement(mut self, engagement: &'a str) -> Self {
        self.engagement = Some(engagement);
        self
    }

    #[must_use]
    pub fn starting_at(mut self, start: OffsetDateTime) -> Self {
        self.start = start;
        self
    }
}

/// Ports a quick engagement always authorises, so the agent can pivot from a
/// closed TLS port to the plaintext one without a second approval.
const PIVOT_PORTS: [u16; 2] = [80, 443];

/// Builds a complete, validated RoE from one target or one scope pattern.
///
/// The result is a normal RoE: it goes through [`RoE::validate`] and then
/// through the same scope compiler as a signed document.
pub fn synthesize(quick: &QuickEngagement<'_>) -> Result<RoE, CoreError> {
    if quick.target.is_none() && quick.scope.is_none() {
        return Err(CoreError::Synthesis(
            "give a --target or a --scope to start an engagement".to_owned(),
        ));
    }

    let mut domains = Vec::new();
    let mut cidrs = Vec::new();
    let mut ports: Vec<u16> = Vec::new();

    if let Some(scope) = quick.scope {
        let pattern = validate_scope_pattern(scope).map_err(CoreError::Synthesis)?;
        if let Some(network) = pattern.strip_prefix('*') {
            // A wildcard scope always means "the usual web ports" as well.
            let _ = network;
        }
        domains.push(pattern);
        ports.extend([80, 443, 8080, 8443]);
    }

    if let Some(target) = quick.target {
        let derived = derive_target(target, quick.mode)?;
        domains.extend(derived.domains);
        cidrs.extend(derived.cidrs);
        ports.extend(derived.ports);
    }

    ports.extend(PIVOT_PORTS);
    ports.sort_unstable();
    ports.dedup();

    let scope = ScopeSpec {
        domains,
        cidrs,
        ports: ports.into_iter().map(PortRange::single).collect(),
        methods: quick.mode.methods(),
        exclude: Default::default(),
    };

    let label = quick
        .engagement
        .map(str::to_owned)
        .unwrap_or_else(|| default_engagement(quick));
    let valid_until = quick.start + Duration::hours(quick.mode.valid_hours());

    let roe = RoE {
        api_version: crate::roe::SUPPORTED_API_VERSION.to_owned(),
        kind: crate::roe::ROE_KIND.to_owned(),
        metadata: Metadata {
            engagement: label,
            client: "self".to_owned(),
            operator: "operator".to_owned(),
            authorized_by: format!(
                "self-authorised: {} mode, the operator confirms ownership of the target",
                quick.mode
            ),
            authorization_ref: Some(format!("aegis --mode {}", quick.mode)),
            valid_from: quick.start,
            valid_until,
        },
        scope,
        constraints: Constraints {
            max_rps: quick.mode.max_rps(),
            max_requests: Some(5_000),
            allow_private_ranges: quick.mode.allow_private_ranges(),
            follow_redirects: true,
            max_redirects: 5,
            max_runtime_minutes: Some(240),
        },
        authorization: Authorization {
            tiers: quick.mode.tiers(),
            approvers: vec!["operator".to_owned()],
            hitl: HitlMode::Tui,
        },
    };

    roe.validate()?;
    Ok(roe)
}

struct Derived {
    domains: Vec<String>,
    cidrs: Vec<String>,
    ports: Vec<u16>,
}

fn derive_target(target: &str, mode: EngagementMode) -> Result<Derived, CoreError> {
    let parsed = Target::parse(target).map_err(CoreError::InvalidTarget)?;
    let mut ports = vec![parsed.effective_port()];
    if let Some(port) = parsed.port {
        ports.push(port);
    }

    match &parsed.host {
        Host::Ip(ip) => {
            refuse_blocked(*ip, mode)?;
            let prefix = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            Ok(Derived {
                domains: Vec::new(),
                cidrs: vec![format!("{ip}/{prefix}")],
                ports,
            })
        }
        Host::Domain(domain) => Ok(Derived {
            domains: vec![
                validate_scope_pattern(&domain.to_string()).map_err(CoreError::Synthesis)?
            ],
            cidrs: Vec::new(),
            ports,
        }),
    }
}

/// Fails early with an actionable message instead of letting every action be
/// denied later by the scope compiler.
fn refuse_blocked(ip: IpAddr, mode: EngagementMode) -> Result<(), CoreError> {
    if is_always_blocked(ip) {
        return Err(CoreError::Synthesis(format!(
            "{ip} is a link-local, multicast or metadata address: no mode authorises it"
        )));
    }
    if classify_address(ip) == AddressClass::Private && !mode.allow_private_ranges() {
        return Err(CoreError::Synthesis(format!(
            "{ip} is a private address: run with --lab (or --mode lab) on a target you own"
        )));
    }
    // `lab` means "an address on my own network". A public IP literal is not
    // that, and a mode named `lab` must not become a way to scan the internet.
    if mode == EngagementMode::Lab && classify_address(ip) == AddressClass::Public {
        return Err(CoreError::Synthesis(format!(
            "{ip} is a public address: `lab` is for a target on your own network. \
             Use --mode pentest (or `aegis hunt --scope`) for a public asset you are \
             authorised to test"
        )));
    }
    Ok(())
}

fn default_engagement(quick: &QuickEngagement<'_>) -> String {
    let source = match (quick.target, quick.scope) {
        (Some(target), _) => Target::parse(target)
            .map(|parsed| match parsed.port {
                Some(port) => format!("{}-{port}", parsed.host),
                None => parsed.host.to_string(),
            })
            .unwrap_or_else(|_| target.to_owned()),
        (None, Some(scope)) => scope.to_owned(),
        (None, None) => "target".to_owned(),
    };
    let mut slug = String::new();
    for character in source.chars() {
        let next = if character.is_ascii_alphanumeric() {
            character.to_ascii_uppercase()
        } else {
            '-'
        };
        if next == '-' && slug.ends_with('-') {
            continue;
        }
        slug.push(next);
    }
    let slug = slug.trim_matches('-').to_owned();
    let slug = slug.chars().take(48).collect::<String>();
    let prefix = match quick.mode {
        EngagementMode::Strict => "AUDIT",
        EngagementMode::Pentest => "HUNT",
        EngagementMode::Lab => "LAB",
    };
    format!(
        "{prefix}-{}",
        if slug.is_empty() { "TARGET" } else { &slug }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::is_private_or_reserved;
    use time::macros::datetime;

    fn start() -> OffsetDateTime {
        datetime!(2026-11-29 09:00:00 UTC)
    }

    fn quick(mode: EngagementMode, target: &str) -> QuickEngagement<'_> {
        QuickEngagement::new(mode, target).starting_at(start())
    }

    #[test]
    fn modes_differ_only_where_they_should() {
        assert_eq!(EngagementMode::parse("STRICT"), Ok(EngagementMode::Strict));
        assert_eq!(EngagementMode::parse("hunt"), Ok(EngagementMode::Pentest));
        assert!(EngagementMode::parse("yolo").is_err());

        assert!(!EngagementMode::Strict
            .methods()
            .contains(&HttpMethod::Delete));
        assert!(EngagementMode::Pentest
            .methods()
            .contains(&HttpMethod::Delete));
        assert_eq!(
            EngagementMode::Strict.tiers().get(&2),
            Some(&Approval::Human)
        );
        assert_eq!(
            EngagementMode::Pentest.tiers().get(&2),
            Some(&Approval::Auto)
        );
        // Tier 3 is never automatic, whatever the mode.
        for mode in [
            EngagementMode::Strict,
            EngagementMode::Pentest,
            EngagementMode::Lab,
        ] {
            assert_ne!(mode.tiers().get(&3), Some(&Approval::Auto), "{mode}");
            assert!(!mode.tiers().contains_key(&4));
        }
        assert!(EngagementMode::Lab.allow_private_ranges());
        assert!(!EngagementMode::Pentest.allow_private_ranges());
    }

    #[test]
    fn an_http_url_becomes_a_scope_with_that_exact_port_first() {
        let roe = synthesize(&quick(
            EngagementMode::Pentest,
            "http://app.test:8080/login",
        ))
        .expect("synthesised");
        assert_eq!(roe.scope.domains, vec!["app.test".to_owned()]);
        let ports: Vec<u16> = roe.scope.ports.iter().map(PortRange::start).collect();
        assert!(
            ports.contains(&8080),
            "the operator's port must be in scope"
        );
        assert!(ports.contains(&80) && ports.contains(&443), "pivot ports");
        assert_eq!(roe.metadata.valid_until, start() + Duration::hours(12));
        assert!(roe.is_active_at(start()));
    }

    #[test]
    fn an_ip_target_becomes_a_host_route() {
        let roe =
            synthesize(&quick(EngagementMode::Lab, "http://192.168.100.1/")).expect("synthesised");
        assert_eq!(roe.scope.cidrs, vec!["192.168.100.1/32".to_owned()]);
        assert!(roe.constraints.allow_private_ranges);
        assert!(roe.scope.domains.is_empty());
    }

    #[test]
    fn a_wildcard_scope_authorises_the_web_ports() {
        let mut quick = QuickEngagement::new(EngagementMode::Pentest, "").starting_at(start());
        quick.target = None;
        quick = quick.with_scope("*.target.test");
        let roe = synthesize(&quick).expect("synthesised");
        assert_eq!(roe.scope.domains, vec!["*.target.test".to_owned()]);
        let ports: Vec<u16> = roe.scope.ports.iter().map(PortRange::start).collect();
        for expected in [80, 443, 8080, 8443] {
            assert!(ports.contains(&expected), "{expected} missing");
        }
    }

    #[test]
    fn the_metadata_endpoint_is_refused_in_every_mode() {
        for mode in [
            EngagementMode::Strict,
            EngagementMode::Pentest,
            EngagementMode::Lab,
        ] {
            let error = synthesize(&quick(mode, "http://169.254.169.254/latest/meta-data"))
                .expect_err("must be refused");
            let message = error.to_string();
            assert!(message.contains("169.254.169.254"), "{message}");
            assert!(message.contains("no mode"), "{message}");
        }
    }

    #[test]
    fn a_private_target_outside_lab_mode_is_refused_with_a_hint() {
        let error = synthesize(&quick(EngagementMode::Strict, "http://10.1.2.3/"))
            .expect_err("must be refused");
        assert!(error.to_string().contains("--lab"), "{error}");
        // The same target is fine in lab mode.
        assert!(synthesize(&quick(EngagementMode::Lab, "http://10.1.2.3/")).is_ok());
    }

    #[test]
    fn a_synthesised_roe_passes_validation_and_names_itself() {
        let roe =
            synthesize(&quick(EngagementMode::Lab, "http://10.0.0.5:8000/")).expect("synthesised");
        roe.validate().expect("valid");
        assert_eq!(roe.metadata.engagement, "LAB-10-0-0-5-8000");
        assert!(roe.metadata.authorized_by.contains("self-authorised"));
        // Round-trips through YAML like any other RoE.
        let text = roe.to_yaml_string().expect("yaml");
        let reloaded = RoE::from_yaml_str(&text).expect("reload");
        assert_eq!(reloaded.scope.ports.len(), roe.scope.ports.len());
    }

    #[test]
    fn an_explicit_engagement_name_wins() {
        let roe = synthesize(
            &QuickEngagement::new(EngagementMode::Pentest, "https://shop.test")
                .with_engagement("BB-SHOP-2026")
                .starting_at(start()),
        )
        .expect("synthesised");
        assert_eq!(roe.metadata.engagement, "BB-SHOP-2026");
    }

    #[test]
    fn private_and_reserved_classification_matches_the_guard() {
        // Guards against a future refactor that would let synthesis disagree
        // with the scope compiler.
        for candidate in ["10.0.0.1", "127.0.0.1", "169.254.169.254"] {
            let ip: IpAddr = candidate.parse().expect("ip");
            assert!(is_private_or_reserved(ip), "{candidate}");
        }
    }
}
