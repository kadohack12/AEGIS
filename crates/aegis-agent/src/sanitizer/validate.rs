//! The typed boundary: nothing enters the planner without passing here.
//!
//! Every rule is a whitelist. A fact that does not parse is dropped and the
//! reason is recorded in `rejected`; the planner never sees a value that Rust
//! could not prove well-formed.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::str::FromStr;

use aegis_core::HttpMethod;

use super::{EndpointFact, RawExtraction, SanitizedObservation, ServiceFact};

pub const MAX_HOSTS: usize = 64;
pub const MAX_SERVICES: usize = 128;
pub const MAX_ENDPOINTS: usize = 256;
pub const MAX_TECHNOLOGIES: usize = 32;
pub const MAX_ANOMALIES: usize = 16;
pub const MAX_SUMMARY_CHARS: usize = 512;
pub const MAX_PATH_CHARS: usize = 2048;

/// Validate a raw extraction into the fact set the planner consumes.
///
/// `rejected` is appended to, never cleared, so the caller can keep the
/// extraction failure that happened before validation.
#[must_use]
pub fn validate_extraction(
    raw: &RawExtraction,
    rejected: &mut Vec<String>,
) -> SanitizedObservation {
    let mut observation = SanitizedObservation {
        summary: clean_text(&raw.summary, MAX_SUMMARY_CHARS),
        ..SanitizedObservation::default()
    };

    let mut hosts = BTreeSet::new();
    for candidate in &raw.hosts {
        match normalise_host(candidate) {
            Ok(host) => {
                hosts.insert(host);
            }
            Err(reason) => rejected.push(format!("host `{candidate}`: {reason}")),
        }
    }
    observation.hosts = hosts.into_iter().take(MAX_HOSTS).collect();

    let mut seen_services = BTreeSet::new();
    for candidate in &raw.services {
        match validate_service(candidate) {
            Ok(fact) => {
                if seen_services.insert((fact.host.clone(), fact.port, fact.protocol.clone())) {
                    if observation.services.len() < MAX_SERVICES {
                        observation.services.push(fact);
                    } else {
                        rejected.push("service: over the cap, dropped".to_owned());
                    }
                }
            }
            Err(reason) => rejected.push(format!("service on `{}`: {reason}", candidate.host)),
        }
    }

    let mut seen_endpoints = BTreeSet::new();
    for candidate in &raw.endpoints {
        match validate_endpoint(candidate) {
            Ok(fact) => {
                let key = (
                    fact.host.clone(),
                    fact.port,
                    fact.method.clone(),
                    fact.path.clone(),
                );
                if seen_endpoints.insert(key) {
                    if observation.endpoints.len() < MAX_ENDPOINTS {
                        observation.endpoints.push(fact);
                    } else {
                        rejected.push("endpoint: over the cap, dropped".to_owned());
                    }
                }
            }
            Err(reason) => rejected.push(format!(
                "endpoint `{}` on `{}`: {reason}",
                candidate.path, candidate.host
            )),
        }
    }

    let mut technologies = BTreeSet::new();
    for candidate in &raw.technologies {
        match normalise_technology(candidate) {
            Some(value) => {
                technologies.insert(value);
            }
            None => rejected.push(format!("technology `{candidate}`: rejected")),
        }
    }
    observation.technologies = technologies.into_iter().take(MAX_TECHNOLOGIES).collect();

    for candidate in raw.anomalies.iter().take(MAX_ANOMALIES) {
        let cleaned = clean_text(candidate, MAX_SUMMARY_CHARS);
        if !cleaned.is_empty() {
            observation.anomalies.push(cleaned);
        }
    }

    observation
}

fn normalise_host(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("empty".to_owned());
    }
    if trimmed.len() > 253 {
        return Err("longer than 253 bytes".to_owned());
    }
    if let Ok(ip) = IpAddr::from_str(trimmed) {
        return Ok(ip.to_string());
    }
    aegis_core::validate_domain(trimmed)
}

fn validate_service(candidate: &super::RawService) -> Result<ServiceFact, String> {
    let host = normalise_host(&candidate.host)?;
    if candidate.port == 0 {
        return Err("port 0 is not a service".to_owned());
    }
    let protocol = if candidate.protocol.trim().is_empty() {
        "tcp".to_owned()
    } else {
        candidate.protocol.trim().to_ascii_lowercase()
    };
    if protocol != "tcp" && protocol != "udp" {
        return Err(format!("unknown protocol `{protocol}`"));
    }
    let service = candidate.service.as_deref().and_then(normalise_technology);
    Ok(ServiceFact {
        host,
        port: candidate.port,
        protocol,
        service,
    })
}

fn validate_endpoint(candidate: &super::RawEndpoint) -> Result<EndpointFact, String> {
    let host = normalise_host(&candidate.host)?;
    if let Some(port) = candidate.port {
        if port == 0 {
            return Err("port 0".to_owned());
        }
    }
    let method = if candidate.method.trim().is_empty() {
        HttpMethod::Get
    } else {
        HttpMethod::from_str(&candidate.method)?
    };
    let path = normalise_path(&candidate.path)?;
    if let Some(status) = candidate.status {
        if !(100..=599).contains(&status) {
            return Err(format!("status {status} is not a response code"));
        }
    }
    Ok(EndpointFact {
        host,
        port: candidate.port,
        method: method.as_str().to_owned(),
        path,
        status: candidate.status,
    })
}

fn normalise_path(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    if !trimmed.starts_with('/') {
        return Err("path must start with /".to_owned());
    }
    if trimmed.chars().count() > MAX_PATH_CHARS {
        return Err("path is too long".to_owned());
    }
    if trimmed.chars().any(char::is_whitespace) || trimmed.chars().any(char::is_control) {
        return Err("path contains whitespace or control characters".to_owned());
    }
    if trimmed.contains("..") {
        return Err("path contains a traversal segment".to_owned());
    }
    if trimmed.contains(['"', '<', '>', '`']) {
        return Err("path contains shell or markup metacharacters".to_owned());
    }
    Ok(trimmed.to_owned())
}

fn normalise_technology(input: &str) -> Option<String> {
    let trimmed = input.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.chars().count() > 64 {
        return None;
    }
    let allowed = trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-' | '+' | '/'));
    allowed.then_some(trimmed)
}

fn clean_text(input: &str, max_chars: usize) -> String {
    let collapsed = input.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(max_chars).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sanitizer::{RawEndpoint, RawService};

    fn service(host: &str, port: u16, protocol: &str) -> RawService {
        RawService {
            host: host.to_owned(),
            port,
            protocol: protocol.to_owned(),
            service: Some("http".to_owned()),
        }
    }

    fn endpoint(host: &str, method: &str, path: &str) -> RawEndpoint {
        RawEndpoint {
            host: host.to_owned(),
            port: Some(80),
            method: method.to_owned(),
            path: path.to_owned(),
            status: Some(200),
        }
    }

    #[test]
    fn well_formed_facts_survive_and_are_normalised() {
        let raw = RawExtraction {
            summary: "  a   b  ".to_owned(),
            hosts: vec![
                "ACME.TEST.".to_owned(),
                "127.0.0.1".to_owned(),
                "127.0.0.1".to_owned(),
            ],
            services: vec![service("acme.test", 80, "TCP")],
            endpoints: vec![endpoint("acme.test", "get", "/login?next=/")],
            technologies: vec!["Nginx".to_owned(), "nginx".to_owned()],
            anomalies: vec!["  directory   listing ".to_owned()],
        };
        let mut rejected = Vec::new();
        let observation = validate_extraction(&raw, &mut rejected);
        assert_eq!(observation.summary, "a b");
        assert_eq!(observation.hosts, vec!["127.0.0.1", "acme.test"]);
        assert_eq!(observation.services[0].protocol, "tcp");
        assert_eq!(observation.endpoints[0].method, "GET");
        assert_eq!(observation.endpoints[0].path, "/login?next=/");
        assert_eq!(observation.technologies, vec!["nginx"]);
        assert_eq!(observation.anomalies, vec!["directory listing"]);
        assert!(rejected.is_empty(), "{rejected:?}");
    }

    #[test]
    fn malformed_hosts_are_dropped_with_a_reason() {
        let raw = RawExtraction {
            hosts: vec![
                "acme.test:8080".to_owned(),
                "user@acme.test".to_owned(),
                "acmé.test".to_owned(),
                "http://acme.test".to_owned(),
                "".to_owned(),
            ],
            ..RawExtraction::default()
        };
        let mut rejected = Vec::new();
        let observation = validate_extraction(&raw, &mut rejected);
        assert!(observation.hosts.is_empty());
        assert_eq!(rejected.len(), 5);
    }

    #[test]
    fn impossible_ports_are_rejected() {
        let raw = RawExtraction {
            services: vec![
                service("acme.test", 0, "tcp"),
                service("acme.test", 80, "icmp"),
            ],
            endpoints: vec![endpoint("acme.test", "GET", "/")],
            ..RawExtraction::default()
        };
        let mut rejected = Vec::new();
        let observation = validate_extraction(&raw, &mut rejected);
        assert!(observation.services.is_empty());
        assert_eq!(observation.endpoints.len(), 1);
        assert_eq!(rejected.len(), 2);
    }

    #[test]
    fn unknown_methods_and_odd_paths_are_rejected() {
        let raw = RawExtraction {
            endpoints: vec![
                endpoint("acme.test", "FETCH", "/"),
                endpoint("acme.test", "GET", "index.html"),
                endpoint("acme.test", "GET", "/../../etc/passwd"),
                endpoint("acme.test", "GET", "/a b"),
                endpoint("acme.test", "GET", "/x\"><script>"),
            ],
            ..RawExtraction::default()
        };
        let mut rejected = Vec::new();
        let observation = validate_extraction(&raw, &mut rejected);
        assert!(observation.endpoints.is_empty());
        assert_eq!(rejected.len(), 5);
    }

    #[test]
    fn out_of_range_status_codes_are_rejected() {
        let mut candidate = endpoint("acme.test", "GET", "/");
        candidate.status = Some(999);
        let raw = RawExtraction {
            endpoints: vec![candidate],
            ..RawExtraction::default()
        };
        let mut rejected = Vec::new();
        assert!(validate_extraction(&raw, &mut rejected)
            .endpoints
            .is_empty());
        assert_eq!(rejected.len(), 1);
    }

    #[test]
    fn duplicates_collapse_and_caps_hold() {
        let raw = RawExtraction {
            hosts: (0..100).map(|index| format!("h{index}.test")).collect(),
            endpoints: (0..300)
                .map(|index| endpoint("acme.test", "GET", &format!("/p{index}")))
                .collect(),
            ..RawExtraction::default()
        };
        let mut rejected = Vec::new();
        let observation = validate_extraction(&raw, &mut rejected);
        assert_eq!(observation.hosts.len(), MAX_HOSTS);
        assert_eq!(observation.endpoints.len(), MAX_ENDPOINTS);
        assert!(rejected
            .iter()
            .any(|reason| reason.contains("over the cap")));
    }
}
