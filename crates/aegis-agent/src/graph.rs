//! The discovered target graph.
//!
//! Facts enter through [`TargetGraph::merge`], which only accepts facts anchored
//! to a host that the sanitizer already validated. A model cannot invent an
//! asset by mentioning it in an endpoint: unanchored facts are counted in
//! [`MergeStats::unanchored`] and dropped.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::sanitizer::SanitizedObservation;

/// One host and everything learned about it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Asset {
    pub host: String,
    pub services: BTreeMap<(u16, String), Service>,
    pub endpoints: BTreeMap<(String, String), Endpoint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    pub port: u16,
    pub protocol: String,
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub path: String,
    pub method: String,
    pub status: Option<u16>,
}

/// One host, flattened for the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AssetView {
    pub host: String,
    pub services: Vec<ServiceView>,
    pub endpoints: Vec<EndpointView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceView {
    pub port: u16,
    pub protocol: String,
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EndpointView {
    pub method: String,
    pub path: String,
    pub status: Option<u16>,
}

/// What a merge changed, for the audit trail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MergeStats {
    pub new_hosts: usize,
    pub new_services: usize,
    pub new_endpoints: usize,
    /// Facts dropped because their host was neither validated nor already known.
    pub unanchored: usize,
}

/// Hosts, services and endpoints discovered so far.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetGraph {
    assets: BTreeMap<String, Asset>,
}

impl TargetGraph {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a host known to be in scope before any observation.
    pub fn seed_host(&mut self, host: impl Into<String>) -> &mut Asset {
        let host = host.into();
        self.assets.entry(host.clone()).or_insert_with(|| Asset {
            host,
            services: BTreeMap::new(),
            endpoints: BTreeMap::new(),
        })
    }

    /// Fold one validated observation into the graph.
    pub fn merge(&mut self, observation: &SanitizedObservation) -> MergeStats {
        let mut stats = MergeStats::default();

        let mut allowed: BTreeSet<String> = self.assets.keys().cloned().collect();
        for host in &observation.hosts {
            if !allowed.contains(host) {
                stats.new_hosts += 1;
            }
            allowed.insert(host.clone());
            self.seed_host(host.clone());
        }

        for service in &observation.services {
            if !allowed.contains(&service.host) {
                stats.unanchored += 1;
                continue;
            }
            let asset = self.seed_host(service.host.clone());
            let key = (service.port, service.protocol.clone());
            if asset
                .services
                .insert(
                    key,
                    Service {
                        port: service.port,
                        protocol: service.protocol.clone(),
                        name: service.service.clone(),
                    },
                )
                .is_none()
            {
                stats.new_services += 1;
            }
        }

        for endpoint in &observation.endpoints {
            if !allowed.contains(&endpoint.host) {
                stats.unanchored += 1;
                continue;
            }
            let asset = self.seed_host(endpoint.host.clone());
            let key = (endpoint.path.clone(), endpoint.method.clone());
            if asset
                .endpoints
                .insert(
                    key,
                    Endpoint {
                        path: endpoint.path.clone(),
                        method: endpoint.method.clone(),
                        status: endpoint.status,
                    },
                )
                .is_none()
            {
                stats.new_endpoints += 1;
            }
        }

        stats
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.assets.is_empty()
    }

    #[must_use]
    pub fn host_count(&self) -> usize {
        self.assets.len()
    }

    #[must_use]
    pub fn service_count(&self) -> usize {
        self.assets.values().map(|asset| asset.services.len()).sum()
    }

    /// Flat view for the UI: hosts, their services and their endpoints, in a
    /// shape that serialises straight to JSON.
    #[must_use]
    pub fn view(&self) -> Vec<AssetView> {
        self.assets
            .values()
            .map(|asset| AssetView {
                host: asset.host.clone(),
                services: asset
                    .services
                    .values()
                    .map(|service| ServiceView {
                        port: service.port,
                        protocol: service.protocol.clone(),
                        name: service.name.clone(),
                    })
                    .collect(),
                endpoints: asset
                    .endpoints
                    .values()
                    .map(|endpoint| EndpointView {
                        method: endpoint.method.clone(),
                        path: endpoint.path.clone(),
                        status: endpoint.status,
                    })
                    .collect(),
            })
            .collect()
    }

    #[must_use]
    pub fn endpoint_count(&self) -> usize {
        self.assets
            .values()
            .map(|asset| asset.endpoints.len())
            .sum()
    }

    pub fn assets(&self) -> impl Iterator<Item = &Asset> {
        self.assets.values()
    }

    #[must_use]
    pub fn get(&self, host: &str) -> Option<&Asset> {
        self.assets.get(host)
    }

    /// Compact rendering used inside prompts. Bounded on purpose: a prompt is
    /// not a database dump.
    #[must_use]
    pub fn summary(&self) -> String {
        const MAX_ASSETS: usize = 20;
        const MAX_ITEMS: usize = 12;
        let mut lines = Vec::new();
        for asset in self.assets.values().take(MAX_ASSETS) {
            lines.push(format!("host {}", asset.host));
            for service in asset.services.values().take(MAX_ITEMS) {
                lines.push(format!(
                    "  service {}/{} {}",
                    service.port,
                    service.protocol,
                    service.name.as_deref().unwrap_or("unknown")
                ));
            }
            for endpoint in asset.endpoints.values().take(MAX_ITEMS) {
                lines.push(format!("  endpoint {} {}", endpoint.method, endpoint.path));
            }
        }
        if self.assets.len() > MAX_ASSETS {
            lines.push(format!("... {} more hosts", self.assets.len() - MAX_ASSETS));
        }
        lines.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sanitizer::{EndpointFact, ServiceFact};

    fn observation(hosts: &[&str], endpoints: &[(&str, &str, &str)]) -> SanitizedObservation {
        SanitizedObservation {
            hosts: hosts.iter().map(|host| (*host).to_owned()).collect(),
            services: hosts
                .first()
                .map(|host| ServiceFact {
                    host: (*host).to_owned(),
                    port: 443,
                    protocol: "tcp".to_owned(),
                    service: Some("https".to_owned()),
                })
                .into_iter()
                .collect(),
            endpoints: endpoints
                .iter()
                .map(|(host, method, path)| EndpointFact {
                    host: (*host).to_owned(),
                    port: Some(443),
                    method: (*method).to_owned(),
                    path: (*path).to_owned(),
                    status: Some(200),
                })
                .collect(),
            ..SanitizedObservation::default()
        }
    }

    #[test]
    fn merge_records_hosts_services_and_endpoints() {
        let mut graph = TargetGraph::new();
        let stats = graph.merge(&observation(
            &["acme.test"],
            &[
                ("acme.test", "GET", "/login"),
                ("acme.test", "POST", "/session"),
            ],
        ));
        assert_eq!(stats.new_hosts, 1);
        assert_eq!(stats.new_services, 1);
        assert_eq!(stats.new_endpoints, 2);
        assert_eq!(stats.unanchored, 0);
        assert_eq!(graph.endpoint_count(), 2);
        assert_eq!(graph.get("acme.test").expect("asset").services.len(), 1);
    }

    #[test]
    fn merging_twice_does_not_duplicate() {
        let mut graph = TargetGraph::new();
        let observed = observation(&["acme.test"], &[("acme.test", "GET", "/login")]);
        graph.merge(&observed);
        let stats = graph.merge(&observed);
        assert_eq!(stats.new_hosts, 0);
        assert_eq!(stats.new_services, 0);
        assert_eq!(stats.new_endpoints, 0);
        assert_eq!(graph.endpoint_count(), 1);
    }

    #[test]
    fn unanchored_facts_are_dropped() {
        let mut graph = TargetGraph::new();
        let stats = graph.merge(&observation(
            &["acme.test"],
            &[("attacker.example", "GET", "/steal")],
        ));
        assert_eq!(stats.unanchored, 1);
        assert_eq!(stats.new_endpoints, 0);
        assert!(graph.get("attacker.example").is_none());
    }

    #[test]
    fn seeded_hosts_anchor_later_facts() {
        let mut graph = TargetGraph::new();
        graph.seed_host("acme.test");
        let stats = graph.merge(&observation(&[], &[("acme.test", "GET", "/")]));
        assert_eq!(stats.new_endpoints, 1);
        assert_eq!(stats.unanchored, 0);
    }

    #[test]
    fn summary_is_bounded_and_readable() {
        let mut graph = TargetGraph::new();
        graph.merge(&observation(
            &["acme.test"],
            &[("acme.test", "GET", "/login")],
        ));
        let summary = graph.summary();
        assert!(summary.contains("host acme.test"));
        assert!(summary.contains("service 443/tcp https"));
        assert!(summary.contains("endpoint GET /login"));
    }
}
