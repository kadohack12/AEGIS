use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::TargetError;
use crate::net::validate_domain;

/// What an agent intends to do.
///
/// The vocabulary is intentionally coarse: it must be stable enough for the
/// policy engine to map every variant to a fixed tier. Adding a variant is a
/// breaking change for the guard, which is the point — new capabilities are
/// reviewed, never inferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActionKind {
    /// Offline analysis of artefacts already collected (no packet to the target).
    PassiveAnalysis,
    /// DNS resolution of a name in scope.
    DnsLookup,
    /// TLS handshake and certificate inspection.
    TlsHandshake,
    /// A single HTTP request.
    HttpRequest,
    /// TCP connect scan over the ports allowed by the RoE.
    PortScan,
    /// Service/banner identification on an allowed port.
    ServiceProbe,
    /// Content discovery: path brute-force, crawling, wordlists.
    ContentDiscovery,
    /// Template-based vulnerability scanning.
    VulnerabilityScan,
    /// Exploitation attempt against an identified vulnerability.
    ExploitAttempt,
    /// Password guessing, spraying or credential stuffing.
    CredentialAttack,
    /// Bulk retrieval of target data.
    DataExfiltration,
    /// Writing a payload or report artefact to the local filesystem.
    FileWrite,
}

impl ActionKind {
    pub const ALL: [Self; 12] = [
        Self::PassiveAnalysis,
        Self::DnsLookup,
        Self::TlsHandshake,
        Self::HttpRequest,
        Self::PortScan,
        Self::ServiceProbe,
        Self::ContentDiscovery,
        Self::VulnerabilityScan,
        Self::ExploitAttempt,
        Self::CredentialAttack,
        Self::DataExfiltration,
        Self::FileWrite,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PassiveAnalysis => "passive-analysis",
            Self::DnsLookup => "dns-lookup",
            Self::TlsHandshake => "tls-handshake",
            Self::HttpRequest => "http-request",
            Self::PortScan => "port-scan",
            Self::ServiceProbe => "service-probe",
            Self::ContentDiscovery => "content-discovery",
            Self::VulnerabilityScan => "vulnerability-scan",
            Self::ExploitAttempt => "exploit-attempt",
            Self::CredentialAttack => "credential-attack",
            Self::DataExfiltration => "data-exfiltration",
            Self::FileWrite => "file-write",
        }
    }

    /// `true` when the action emits packets towards the target.
    #[must_use]
    pub const fn is_target_facing(self) -> bool {
        !matches!(self, Self::PassiveAnalysis | Self::FileWrite)
    }

    /// `true` when the action can modify state or obtain privileged access.
    #[must_use]
    pub const fn is_high_impact(self) -> bool {
        matches!(
            self,
            Self::ExploitAttempt | Self::CredentialAttack | Self::DataExfiltration
        )
    }
}

impl fmt::Display for ActionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ActionKind {
    type Err = String;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let normalised = input.trim().to_ascii_lowercase().replace('_', "-");
        Self::ALL
            .iter()
            .copied()
            .find(|kind| kind.as_str() == normalised)
            .ok_or_else(|| {
                let valid = Self::ALL
                    .iter()
                    .map(|kind| kind.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("unknown action kind `{input}` (accepted values: {valid})")
            })
    }
}

/// HTTP verb of an [`Action::HttpRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    Head,
    Options,
    Post,
    Put,
    Patch,
    Delete,
    Trace,
}

impl HttpMethod {
    pub const ALL: [Self; 8] = [
        Self::Get,
        Self::Head,
        Self::Options,
        Self::Post,
        Self::Put,
        Self::Patch,
        Self::Delete,
        Self::Trace,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Trace => "TRACE",
        }
    }

    /// Safe methods cannot change target state (RFC 9110 §9.2.1).
    #[must_use]
    pub const fn is_safe(self) -> bool {
        matches!(self, Self::Get | Self::Head | Self::Options)
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HttpMethod {
    type Err = String;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let normalised = input.trim().to_ascii_uppercase();
        Self::ALL
            .iter()
            .copied()
            .find(|method| method.as_str() == normalised)
            .ok_or_else(|| format!("unknown HTTP method `{input}`"))
    }
}

/// How hard an agent pushes a technique.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "lowercase")]
pub enum Intensity {
    /// One probe, minimal footprint.
    Light,
    /// Standard rate, default.
    #[default]
    Normal,
    /// Maximum rate, may degrade the target.
    Aggressive,
}

impl fmt::Display for Intensity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Light => "light",
            Self::Normal => "normal",
            Self::Aggressive => "aggressive",
        };
        f.write_str(label)
    }
}

impl FromStr for Intensity {
    type Err = String;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        match input.trim().to_ascii_lowercase().as_str() {
            "light" => Ok(Self::Light),
            "normal" => Ok(Self::Normal),
            "aggressive" => Ok(Self::Aggressive),
            other => Err(format!(
                "unknown intensity `{other}` (accepted values: light, normal, aggressive)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }
}

/// A host is either a DNS name or a literal address.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    Domain(String),
    Ip(IpAddr),
}

impl Host {
    #[must_use]
    pub fn as_domain(&self) -> Option<&str> {
        match self {
            Self::Domain(domain) => Some(domain),
            Self::Ip(_) => None,
        }
    }

    #[must_use]
    pub const fn as_ip(&self) -> Option<IpAddr> {
        match self {
            Self::Ip(ip) => Some(*ip),
            Self::Domain(_) => None,
        }
    }

    #[must_use]
    pub fn is_ip(&self) -> bool {
        matches!(self, Self::Ip(_))
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(domain) => f.write_str(domain),
            Self::Ip(ip) => write!(f, "{ip}"),
        }
    }
}

/// Where an action is aimed.
///
/// Parsing is strict and deliberately narrow: no userinfo, no non-ASCII, no
/// exotic schemes. Anything ambiguous is rejected rather than normalised into
/// something the scope check might misread.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    pub host: Host,
    pub port: Option<u16>,
    pub path: Option<String>,
    pub scheme: Option<Scheme>,
}

impl Target {
    /// Parses `host`, `host:port`, `https://host/path`, `[::1]:8443`, …
    pub fn parse(input: &str) -> Result<Self, TargetError> {
        let raw = input.trim();
        if raw.is_empty() {
            return Err(TargetError::new(input, "empty target"));
        }
        if raw.len() > 2048 {
            return Err(TargetError::new(input, "target too long (> 2048 bytes)"));
        }
        if raw.chars().any(char::is_whitespace) {
            return Err(TargetError::new(input, "whitespace in target"));
        }
        if !raw.is_ascii() {
            return Err(TargetError::new(
                input,
                "non-ASCII characters: use punycode",
            ));
        }
        if raw.contains('@') {
            return Err(TargetError::new(
                input,
                "userinfo (`user@host`) is forbidden in a target",
            ));
        }

        let (scheme, remainder) = if let Some(rest) = raw.strip_prefix("https://") {
            (Some(Scheme::Https), rest)
        } else if let Some(rest) = raw.strip_prefix("http://") {
            (Some(Scheme::Http), rest)
        } else if raw.contains("://") {
            return Err(TargetError::new(
                input,
                "unsupported scheme (http and https only)",
            ));
        } else {
            (None, raw)
        };

        let mut authority = remainder;
        let mut path = None;
        if let Some(index) = remainder.find(['/', '?', '#']) {
            authority = &remainder[..index];
            path = Some(remainder[index..].to_owned());
        }

        if authority.is_empty() {
            return Err(TargetError::new(input, "missing host"));
        }

        let (host_part, port) = if let Some(inner) = authority.strip_prefix('[') {
            let end = inner
                .find(']')
                .ok_or_else(|| TargetError::new(input, "IPv6 address not closed by `]`"))?;
            let host = &inner[..end];
            let tail = &inner[end + 1..];
            let port = if tail.is_empty() {
                None
            } else if let Some(port) = tail.strip_prefix(':') {
                Some(parse_port(port, input)?)
            } else {
                return Err(TargetError::new(input, "invalid IPv6 syntax"));
            };
            (host, port)
        } else if let Some((host, port)) = authority.rsplit_once(':') {
            if authority.matches(':').count() == 1 {
                (host, Some(parse_port(port, input)?))
            } else {
                // Bare IPv6 literal without brackets.
                (authority, None)
            }
        } else {
            (authority, None)
        };

        let host = if let Ok(ip) = host_part.parse::<IpAddr>() {
            Host::Ip(ip)
        } else {
            Host::Domain(
                validate_domain(host_part).map_err(|reason| TargetError::new(input, reason))?,
            )
        };

        Ok(Self {
            host,
            port,
            path,
            scheme,
        })
    }

    /// Port the action will actually reach.
    ///
    /// Explicit port first, then the scheme default, then 443. Callers that
    /// need "any port" semantics (port scans) must use the RoE port list
    /// instead of this value.
    #[must_use]
    pub fn effective_port(&self) -> u16 {
        self.port
            .or_else(|| self.scheme.map(Scheme::default_port))
            .unwrap_or(443)
    }

    #[must_use]
    pub fn is_https(&self) -> bool {
        matches!(self.scheme, Some(Scheme::Https))
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(scheme) = self.scheme {
            write!(f, "{}://", scheme.as_str())?;
        }
        write!(f, "{}", self.host)?;
        if let Some(port) = self.port {
            write!(f, ":{port}")?;
        }
        if let Some(path) = &self.path {
            f.write_str(path)?;
        }
        Ok(())
    }
}

fn parse_port(raw: &str, input: &str) -> Result<u16, TargetError> {
    let port = raw
        .parse::<u16>()
        .map_err(|_| TargetError::new(input, format!("invalid port `{raw}`")))?;
    if port == 0 {
        return Err(TargetError::new(input, "port 0 is not a valid target"));
    }
    Ok(port)
}

/// One concrete action an agent wants to perform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    pub kind: ActionKind,
    pub target: Target,
    pub method: Option<HttpMethod>,
    pub intensity: Intensity,
    pub destructive: bool,
}

impl Action {
    #[must_use]
    pub fn new(kind: ActionKind, target: Target) -> Self {
        Self {
            kind,
            target,
            method: None,
            intensity: Intensity::Normal,
            destructive: false,
        }
    }

    #[must_use]
    pub fn with_method(mut self, method: HttpMethod) -> Self {
        self.method = Some(method);
        self
    }

    #[must_use]
    pub fn with_intensity(mut self, intensity: Intensity) -> Self {
        self.intensity = intensity;
        self
    }

    #[must_use]
    pub fn destructive(mut self) -> Self {
        self.destructive = true;
        self
    }

    /// Stable signature used by the loop detector.
    #[must_use]
    pub fn signature(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            self.kind.as_str(),
            self.target,
            self.method.map_or("-", HttpMethod::as_str),
            self.intensity,
            self.destructive
        )
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    #[test]
    fn parses_bare_host() {
        let target = Target::parse("example.com").expect("valide");
        assert_eq!(target.host, Host::Domain("example.com".to_owned()));
        assert_eq!(target.port, None);
        assert_eq!(target.effective_port(), 443);
        assert_eq!(target.path, None);
    }

    #[test]
    fn parses_url_with_scheme_port_and_path() {
        let target =
            Target::parse("https://api.example.com:8443/v1/health?full=1").expect("valide");
        assert_eq!(target.scheme, Some(Scheme::Https));
        assert_eq!(target.port, Some(8443));
        assert_eq!(target.effective_port(), 8443);
        assert_eq!(target.path.as_deref(), Some("/v1/health?full=1"));
        assert!(target.is_https());
    }

    #[test]
    fn scheme_sets_default_port() {
        assert_eq!(
            Target::parse("http://example.com")
                .unwrap()
                .effective_port(),
            80
        );
        assert_eq!(
            Target::parse("https://example.com")
                .unwrap()
                .effective_port(),
            443
        );
    }

    #[test]
    fn parses_ipv4_and_ipv6_literals() {
        let v4 = Target::parse("203.0.113.10:8080").expect("valide");
        assert_eq!(v4.host, Host::Ip("203.0.113.10".parse::<IpAddr>().unwrap()));
        assert_eq!(v4.port, Some(8080));

        let v6 = Target::parse("[2001:db8::1]:443").expect("valide");
        assert!(v6.host.is_ip());
        assert_eq!(v6.port, Some(443));

        let bare_v6 = Target::parse("2001:db8::1").expect("valide");
        assert!(bare_v6.host.is_ip());
        assert_eq!(bare_v6.port, None);
    }

    #[test]
    fn normalises_domain_case_and_trailing_dot() {
        let target = Target::parse("Example.COM.").expect("valide");
        assert_eq!(target.host.as_domain(), Some("example.com"));
    }

    #[test]
    fn rejects_ambiguous_targets() {
        for candidate in [
            "",
            "   ",
            "user:pass@example.com",
            "ftp://example.com",
            "example.com:0",
            "example.com:99999",
            "example.com:abc",
            "[2001:db8::1",
            "exa mple.com",
            "example.com/\u{00e9}",
        ] {
            assert!(Target::parse(candidate).is_err(), "{candidate:?}");
        }
    }

    #[test]
    fn action_signature_is_stable() {
        let action = Action::new(
            ActionKind::HttpRequest,
            Target::parse("https://example.com/login").unwrap(),
        )
        .with_method(HttpMethod::Post);
        assert_eq!(
            action.signature(),
            "http-request|https://example.com/login|POST|normal|false"
        );
    }

    #[test]
    fn action_kind_roundtrips_through_str() {
        for kind in ActionKind::ALL {
            assert_eq!(kind.as_str().parse::<ActionKind>().unwrap(), kind);
        }
        assert!("HTTP_REQUEST".parse::<ActionKind>().is_ok());
        assert!("rm-rf".parse::<ActionKind>().is_err());
    }

    #[test]
    fn safe_methods_are_classified() {
        assert!(HttpMethod::Get.is_safe());
        assert!(HttpMethod::Head.is_safe());
        assert!(HttpMethod::Options.is_safe());
        assert!(!HttpMethod::Post.is_safe());
        assert!(!HttpMethod::Delete.is_safe());
        assert!(!HttpMethod::Trace.is_safe());
    }
}
