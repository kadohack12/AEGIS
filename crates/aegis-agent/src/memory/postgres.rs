//! PostgreSQL + pgvector implementation.
//!
//! The DDL is the same file the Docker image applies on first start
//! (`docker/postgres/init/01-schema.sql`), included at compile time: code and
//! schema cannot drift, and a test can point the store at an empty database.
//!
//! Embeddings are optional end to end. When a finding has one, recall uses the
//! HNSW index (`<=>` cosine distance). When it does not — no embedding model
//! configured, or an Anthropic-only setup — recall falls back to pg_trgm
//! similarity on the title.

use std::sync::Mutex;

use postgres::{Client, NoTls, Row};

use super::{ActionRecord, FindingRecord, JobRecord, MemoryError, MemoryStore, Severity};
use crate::graph::TargetGraph;

const SCHEMA: &str = include_str!("../../../../docker/postgres/init/01-schema.sql");

const FINDING_COLUMNS: &str = "engagement, asset, kind, severity, title, description, \
     evidence, verified, embedding::text AS embedding";

/// A connection guarded by a mutex.
///
/// One connection is enough for a single mission, and it keeps the dependency
/// surface small. A pool can be added later without changing the trait.
pub struct PostgresStore {
    client: Mutex<Client>,
}

impl std::fmt::Debug for PostgresStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresStore").finish_non_exhaustive()
    }
}

impl PostgresStore {
    /// Connect and apply the schema (idempotent).
    pub fn connect(url: &str) -> Result<Self, MemoryError> {
        let mut client = Client::connect(url, NoTls).map_err(backend)?;
        client.batch_execute(SCHEMA).map_err(backend)?;
        Ok(Self {
            client: Mutex::new(client),
        })
    }

    /// Remove every row belonging to an engagement. Used by tests and by the
    /// CLI when an operator asks to forget a mission.
    pub fn purge(&self, engagement: &str) {
        let mut client = self.lock();
        let statements = [
            "DELETE FROM target_endpoints WHERE service_id IN (
                 SELECT id FROM target_services WHERE asset_id IN (
                     SELECT id FROM target_assets WHERE engagement = $1))",
            "DELETE FROM target_services WHERE asset_id IN (
                 SELECT id FROM target_assets WHERE engagement = $1)",
            "DELETE FROM target_assets WHERE engagement = $1",
            "DELETE FROM findings WHERE engagement = $1",
            "DELETE FROM actions WHERE engagement = $1",
            "DELETE FROM jobs WHERE engagement = $1",
        ];
        for statement in statements {
            let _ = client.execute(statement, &[&engagement]);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Client> {
        self.client.lock().expect("postgres mutex poisoned")
    }
}

impl MemoryStore for PostgresStore {
    fn save_graph(&self, engagement: &str, graph: &TargetGraph) -> Result<(), MemoryError> {
        let mut client = self.lock();
        let mut transaction = client.transaction().map_err(backend)?;

        transaction
            .execute(
                "DELETE FROM target_endpoints WHERE service_id IN (
                     SELECT id FROM target_services WHERE asset_id IN (
                         SELECT id FROM target_assets WHERE engagement = $1))",
                &[&engagement],
            )
            .map_err(backend)?;
        transaction
            .execute(
                "DELETE FROM target_services WHERE asset_id IN (
                     SELECT id FROM target_assets WHERE engagement = $1)",
                &[&engagement],
            )
            .map_err(backend)?;
        transaction
            .execute(
                "DELETE FROM target_assets WHERE engagement = $1",
                &[&engagement],
            )
            .map_err(backend)?;

        for asset in graph.assets() {
            let row = transaction
                .query_one(
                    "INSERT INTO target_assets (engagement, host) VALUES ($1, $2) RETURNING id",
                    &[&engagement, &asset.host],
                )
                .map_err(backend)?;
            let asset_id: i64 = row.get(0);

            for service in asset.services.values() {
                let row = transaction
                    .query_one(
                        "INSERT INTO target_services (asset_id, port, protocol, service_name)
                         VALUES ($1, $2, $3, $4) RETURNING id",
                        &[
                            &asset_id,
                            &i32::from(service.port),
                            &service.protocol,
                            &service.name,
                        ],
                    )
                    .map_err(backend)?;
                let service_id: i64 = row.get(0);

                for endpoint in asset.endpoints.values() {
                    transaction
                        .execute(
                            "INSERT INTO target_endpoints
                                (service_id, path, method, status_code)
                             VALUES ($1, $2, $3, $4)",
                            &[
                                &service_id,
                                &endpoint.path,
                                &endpoint.method,
                                &endpoint.status.map(i32::from),
                            ],
                        )
                        .map_err(backend)?;
                }
            }
        }

        transaction.commit().map_err(backend)
    }

    fn save_finding(&self, finding: &FindingRecord) -> Result<i64, MemoryError> {
        let mut client = self.lock();
        let embedding = finding.embedding.as_deref().map(vector_literal);
        let row = client
            .query_one(
                "INSERT INTO findings
                    (engagement, asset, kind, severity, title, description,
                     evidence, verified, embedding)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::text::vector)
                 RETURNING id",
                &[
                    &finding.engagement,
                    &finding.asset,
                    &finding.kind,
                    &finding.severity.as_str(),
                    &finding.title,
                    &finding.description,
                    &finding.evidence,
                    &finding.verified,
                    &embedding,
                ],
            )
            .map_err(backend)?;
        Ok(row.get(0))
    }

    fn recall(
        &self,
        engagement: &str,
        query: &str,
        embedding: Option<&[f32]>,
        limit: usize,
    ) -> Result<Vec<FindingRecord>, MemoryError> {
        let mut client = self.lock();
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);

        if let Some(embedding) = embedding {
            let literal = vector_literal(embedding);
            let rows = client
                .query(
                    &format!(
                        "SELECT {FINDING_COLUMNS} FROM findings
                         WHERE engagement = $1 AND embedding IS NOT NULL
                         ORDER BY embedding <=> $2::text::vector
                         LIMIT $3"
                    ),
                    &[&engagement, &literal, &limit],
                )
                .map_err(backend)?;
            if !rows.is_empty() {
                return Ok(rows.iter().map(row_to_finding).collect());
            }
        }

        let rows = client
            .query(
                &format!(
                    "SELECT {FINDING_COLUMNS} FROM findings
                     WHERE engagement = $1
                     ORDER BY similarity(title, $2) DESC
                     LIMIT $3"
                ),
                &[&engagement, &query, &limit],
            )
            .map_err(backend)?;
        Ok(rows.iter().map(row_to_finding).collect())
    }

    fn save_action(&self, record: &ActionRecord) -> Result<(), MemoryError> {
        let mut client = self.lock();
        client
            .execute(
                "INSERT INTO actions
                    (engagement, agent, kind, target, tier, verdict, scope_code)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
                &[
                    &record.engagement,
                    &record.agent,
                    &record.kind,
                    &record.target,
                    &i16::from(record.tier),
                    &record.verdict,
                    &record.scope_code,
                ],
            )
            .map_err(backend)?;
        Ok(())
    }

    fn create_job(&self, job: &JobRecord) -> Result<i64, MemoryError> {
        let mut client = self.lock();
        let row = client
            .query_one(
                "INSERT INTO jobs (engagement, agent_role, status, current_action)
                 VALUES ($1, $2, $3, $4) RETURNING id",
                &[
                    &job.engagement,
                    &job.agent_role,
                    &job.status,
                    &job.current_action,
                ],
            )
            .map_err(backend)?;
        Ok(row.get(0))
    }

    fn update_job(
        &self,
        id: i64,
        status: &str,
        current_action: Option<&serde_json::Value>,
    ) -> Result<(), MemoryError> {
        let mut client = self.lock();
        let updated = client
            .execute(
                "UPDATE jobs SET status = $2, current_action = COALESCE($3, current_action),
                     updated_at = now()
                 WHERE id = $1",
                &[&id, &status, &current_action],
            )
            .map_err(backend)?;
        if updated == 0 {
            return Err(MemoryError::Invalid(format!("no job {id}")));
        }
        Ok(())
    }
}

fn backend(error: postgres::Error) -> MemoryError {
    MemoryError::Backend(error.to_string())
}

fn vector_literal(values: &[f32]) -> String {
    let mut literal = String::with_capacity(values.len() * 8 + 2);
    literal.push('[');
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            literal.push(',');
        }
        literal.push_str(&format!("{value}"));
    }
    literal.push(']');
    literal
}

fn parse_vector(raw: &str) -> Vec<f32> {
    raw.trim_matches(['[', ']'])
        .split(',')
        .filter(|part| !part.trim().is_empty())
        .filter_map(|part| part.trim().parse().ok())
        .collect()
}

fn row_to_finding(row: &Row) -> FindingRecord {
    let severity: String = row.get(3);
    let embedding: Option<String> = row.get(8);
    FindingRecord {
        engagement: row.get(0),
        asset: row.get(1),
        kind: row.get(2),
        severity: Severity::parse(&severity).unwrap_or(Severity::Info),
        title: row.get(4),
        description: row.get(5),
        evidence: row.get(6),
        verified: row.get(7),
        embedding: embedding.map(|raw| parse_vector(&raw)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::{FindingRecord, MemoryStore, Severity};

    /// Runs only when `AEGIS_TEST_DATABASE_URL` points at a pgvector database.
    /// CI provides one as a service container; locally, start the `memory`
    /// service from `docker-compose.yml` and export the URL.
    #[test]
    fn roundtrip_against_a_real_database() {
        let Ok(url) = std::env::var("AEGIS_TEST_DATABASE_URL") else {
            eprintln!("AEGIS_TEST_DATABASE_URL is unset: postgres test skipped");
            return;
        };
        let store = PostgresStore::connect(&url).expect("connect");
        let engagement = format!("aegis-test-{}", std::process::id());
        store.purge(&engagement);

        let mut graph = TargetGraph::new();
        graph.seed_host("acme.test");
        let observed = crate::sanitizer::SanitizedObservation {
            hosts: vec!["acme.test".to_owned()],
            services: vec![crate::sanitizer::ServiceFact {
                host: "acme.test".to_owned(),
                port: 443,
                protocol: "tcp".to_owned(),
                service: Some("https".to_owned()),
            }],
            endpoints: vec![crate::sanitizer::EndpointFact {
                host: "acme.test".to_owned(),
                port: Some(443),
                method: "GET".to_owned(),
                path: "/login".to_owned(),
                status: Some(200),
            }],
            ..crate::sanitizer::SanitizedObservation::default()
        };
        graph.merge(&observed);
        store.save_graph(&engagement, &graph).expect("save graph");

        let mut embedding = vec![0.0_f32; 768];
        embedding[0] = 1.0;
        let with_vector = FindingRecord {
            engagement: engagement.clone(),
            asset: "acme.test".to_owned(),
            kind: "exposure".to_owned(),
            severity: Severity::High,
            title: "directory listing exposed".to_owned(),
            description: "index page lists files".to_owned(),
            evidence: serde_json::json!({"verified": false}),
            verified: false,
            embedding: Some(embedding.clone()),
        };
        let without_vector = FindingRecord {
            embedding: None,
            title: "missing security headers".to_owned(),
            severity: Severity::Low,
            ..with_vector.clone()
        };
        assert!(store.save_finding(&with_vector).expect("save") > 0);
        store.save_finding(&without_vector).expect("save");

        let by_vector = store
            .recall(&engagement, "irrelevant", Some(&embedding), 5)
            .expect("recall by vector");
        assert_eq!(by_vector[0].title, "directory listing exposed");
        assert_eq!(by_vector[0].severity, Severity::High);
        assert!(by_vector[0].embedding.is_some());

        let by_text = store
            .recall(&engagement, "missing security headers", None, 5)
            .expect("recall by text");
        assert_eq!(by_text[0].title, "missing security headers");

        let job_id = store
            .create_job(&JobRecord {
                engagement: engagement.clone(),
                agent_role: "recon".to_owned(),
                status: "pending".to_owned(),
                current_action: None,
            })
            .expect("create job");
        store
            .update_job(job_id, "completed", None)
            .expect("update job");
        store
            .save_action(&ActionRecord {
                engagement: engagement.clone(),
                agent: "recon".to_owned(),
                kind: "http-request".to_owned(),
                target: "https://acme.test/login".to_owned(),
                tier: 1,
                verdict: "allow".to_owned(),
                scope_code: "in_scope".to_owned(),
            })
            .expect("save action");

        store.purge(&engagement);
    }
}
