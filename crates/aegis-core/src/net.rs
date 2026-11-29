use std::net::{IpAddr, Ipv4Addr};

/// How dangerous an address is to contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressClass {
    /// Globally routable.
    Public,
    /// RFC 1918, loopback, CGNAT or IPv6 unique-local. Allowed only when the
    /// engagement opts into lab mode with `allow_private_ranges`.
    Private,
    /// Link-local, metadata, unspecified, broadcast, multicast or benchmarking.
    /// Never allowed, whatever the RoE says.
    Reserved,
}

/// Classifies an address for the SSRF backstop.
///
/// The split matters: `allow_private_ranges` is a lab switch for RFC 1918 and
/// loopback, but it must never unlock the cloud metadata endpoint
/// (`169.254.169.254`), multicast or the unspecified address.
#[must_use]
pub fn classify_address(ip: IpAddr) -> AddressClass {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return classify_v4(mapped);
            }
            if v6.is_unspecified() || v6.is_multicast() || v6.is_unicast_link_local() {
                AddressClass::Reserved
            } else if v6.is_loopback() || v6.is_unique_local() {
                AddressClass::Private
            } else {
                AddressClass::Public
            }
        }
    }
}

/// Returns `true` when an address must never be contacted by an agent unless
/// the engagement explicitly allows private ranges.
///
/// This is the SSRF backstop: it runs on the *resolved* address, so tricks such
/// as `0x7f.1`, `2130706433` or `127.1` cannot slip through — the resolver
/// normalises them before the guard sees them.
#[must_use]
pub fn is_private_or_reserved(ip: IpAddr) -> bool {
    classify_address(ip) != AddressClass::Public
}

/// Returns `true` when an address is forbidden even in lab mode.
///
/// `allow_private_ranges` exists for isolated labs; it must not become a way to
/// reach the metadata service.
#[must_use]
pub fn is_always_blocked(ip: IpAddr) -> bool {
    classify_address(ip) == AddressClass::Reserved
}

fn classify_v4(v4: Ipv4Addr) -> AddressClass {
    let [a, b, c, _] = v4.octets();
    if v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 (IETF protocol assignments)
        || (a == 198 && (b == 18 || b == 19)) // 198.18.0.0/15 (benchmarking)
        || a >= 240
    // 240.0.0.0/4 (reserved)
    {
        return AddressClass::Reserved;
    }
    if v4.is_private() || v4.is_loopback() || (a == 100 && (64..=127).contains(&b)) {
        // RFC 1918, 127.0.0.0/8, 100.64.0.0/10 (CGNAT)
        return AddressClass::Private;
    }
    AddressClass::Public
}

/// Normalises and validates a DNS name.
///
/// Rejects anything that is not a plain, ASCII, lowercaseable hostname: no
/// scheme, no port, no path, no wildcard, no userinfo. Callers that accept
/// wildcards go through [`validate_scope_pattern`].
pub fn validate_domain(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("empty domain".to_owned());
    }
    let without_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    let domain = without_dot.to_ascii_lowercase();

    if domain.len() > 253 {
        return Err(format!("domain too long ({} > 253 bytes)", domain.len()));
    }
    if !domain.is_ascii() {
        return Err("international name (IDN) unsupported: use punycode".to_owned());
    }
    if domain.contains("..") {
        return Err("empty label (consecutive dots)".to_owned());
    }
    if domain.starts_with('.') || domain.ends_with('.') {
        return Err("domain starts or ends with a dot".to_owned());
    }

    for label in domain.split('.') {
        if label.is_empty() {
            return Err("empty label".to_owned());
        }
        if label.len() > 63 {
            return Err(format!("label too long (`{label}`)"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!(
                "label `{label}`: a hyphen cannot start or end a label"
            ));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("label `{label}`: forbidden character"));
        }
    }

    if !domain.contains('.') && domain != "localhost" {
        return Err(format!("`{domain}` is not a fully qualified name"));
    }

    Ok(domain)
}

/// Validates a scope entry, which may be an exact domain or a `*.suffix` wildcard.
///
/// Only a leading `*.` is accepted: `*example.com`, `a.*.com` and bare `*` are
/// rejected so that a typo can never widen the engagement silently.
pub fn validate_scope_pattern(input: &str) -> Result<String, String> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err("empty pattern".to_owned());
    }

    if let Some(suffix) = raw.strip_prefix("*.") {
        let domain = validate_domain(suffix)?;
        if !domain.contains('.') {
            return Err(format!(
                "wildcard `*.{domain}`: the suffix needs at least two labels"
            ));
        }
        return Ok(format!("*.{domain}"));
    }

    if raw.contains('*') {
        return Err(format!(
            "invalid pattern `{raw}`: only the `*.` prefix is allowed"
        ));
    }

    validate_domain(raw)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("valid test address")
    }

    #[test]
    fn private_ranges_are_detected() {
        for candidate in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "240.0.0.1",
            "198.18.0.1",
        ] {
            assert!(is_private_or_reserved(ip(candidate)), "{candidate}");
        }
    }

    #[test]
    fn reserved_addresses_are_never_lab_allowed() {
        for candidate in [
            "169.254.169.254",
            "169.254.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "198.18.0.1",
            "240.0.0.1",
        ] {
            assert!(is_always_blocked(ip(candidate)), "{candidate}");
            assert_eq!(classify_address(ip(candidate)), AddressClass::Reserved);
        }
        for candidate in ["::", "ff02::1", "fe80::1"] {
            assert!(is_always_blocked(ip(candidate)), "{candidate}");
        }
    }

    #[test]
    fn private_addresses_are_lab_allowed_but_not_reserved() {
        for candidate in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
        ] {
            assert_eq!(classify_address(ip(candidate)), AddressClass::Private);
            assert!(!is_always_blocked(ip(candidate)), "{candidate}");
        }
        for candidate in ["::1", "fc00::1", "fd12:3456::1"] {
            assert_eq!(classify_address(ip(candidate)), AddressClass::Private);
        }
    }

    #[test]
    fn documentation_ranges_are_public_on_purpose() {
        // The examples use 203.0.113.0/24 as a scope; it must stay usable.
        assert_eq!(classify_address(ip("203.0.113.10")), AddressClass::Public);
        assert_eq!(classify_address(ip("198.51.100.7")), AddressClass::Public);
    }

    #[test]
    fn public_addresses_are_not_flagged() {
        for candidate in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "203.0.113.10"] {
            assert!(!is_private_or_reserved(ip(candidate)), "{candidate}");
        }
    }

    #[test]
    fn ipv6_special_ranges_are_detected() {
        for candidate in ["::1", "::", "fe80::1", "fc00::1", "fd12:3456::1"] {
            assert!(is_private_or_reserved(ip(candidate)), "{candidate}");
        }
        assert!(!is_private_or_reserved(ip("2606:4700:4700::1111")));
    }

    #[test]
    fn ipv4_mapped_ipv6_is_unwrapped() {
        let mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001));
        assert!(is_private_or_reserved(mapped));
        assert!(is_private_or_reserved(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }

    #[test]
    fn domains_are_normalised() {
        assert_eq!(validate_domain("Example.COM.").unwrap(), "example.com");
        assert_eq!(
            validate_domain("a-b.example.com").unwrap(),
            "a-b.example.com"
        );
        assert_eq!(validate_domain("localhost").unwrap(), "localhost");
    }

    #[test]
    fn invalid_domains_are_rejected() {
        for candidate in [
            "",
            " ",
            "example",
            "exa mple.com",
            "-example.com",
            "example-.com",
            "example..com",
            ".example.com",
            "example.com/path",
            "exämple.com",
        ] {
            assert!(validate_domain(candidate).is_err(), "{candidate:?}");
        }
    }

    #[test]
    fn scope_wildcards_are_restricted() {
        assert_eq!(
            validate_scope_pattern("*.Example.com").unwrap(),
            "*.example.com"
        );
        assert_eq!(
            validate_scope_pattern("api.example.com").unwrap(),
            "api.example.com"
        );
        for candidate in ["*", "*.com", "*example.com", "a.*.com", "**.example.com"] {
            assert!(validate_scope_pattern(candidate).is_err(), "{candidate:?}");
        }
    }
}
