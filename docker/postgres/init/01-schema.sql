-- AEGIS memory schema (v0.3).
-- Applied automatically by the pgvector image on first container initialization.

CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- Jobs: tracking active missions and agent tasks.
CREATE TABLE IF NOT EXISTS jobs (
    id              BIGSERIAL PRIMARY KEY,
    engagement      TEXT        NOT NULL,
    agent_role      TEXT        NOT NULL, -- 'recon', 'audit', 'verifier'
    status          TEXT        NOT NULL, -- 'pending', 'running', 'paused_hitl', 'completed', 'failed'
    current_action  JSONB,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS jobs_engagement_status_idx
    ON jobs (engagement, status, created_at DESC);

-- Target assets: discovered root assets (domains, hostnames, IP addresses).
CREATE TABLE IF NOT EXISTS target_assets (
    id              BIGSERIAL PRIMARY KEY,
    engagement      TEXT        NOT NULL,
    host            TEXT        NOT NULL,
    ip_addresses    JSONB       NOT NULL DEFAULT '[]'::jsonb,
    status          TEXT        NOT NULL DEFAULT 'discovered',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT target_assets_eng_host_unique UNIQUE (engagement, host)
);

CREATE INDEX IF NOT EXISTS target_assets_engagement_idx
    ON target_assets (engagement, created_at DESC);

-- Target services: discovered open ports and services per asset.
CREATE TABLE IF NOT EXISTS target_services (
    id              BIGSERIAL PRIMARY KEY,
    asset_id        BIGINT      NOT NULL REFERENCES target_assets(id) ON DELETE CASCADE,
    port            INTEGER     NOT NULL,
    protocol        TEXT        NOT NULL DEFAULT 'tcp',
    service_name    TEXT,
    banner          TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT target_services_asset_port_proto_unique UNIQUE (asset_id, port, protocol)
);

CREATE INDEX IF NOT EXISTS target_services_asset_idx
    ON target_services (asset_id);

-- Target endpoints: discovered paths, routes, and methods per service.
CREATE TABLE IF NOT EXISTS target_endpoints (
    id              BIGSERIAL PRIMARY KEY,
    service_id      BIGINT      NOT NULL REFERENCES target_services(id) ON DELETE CASCADE,
    path            TEXT        NOT NULL,
    method          TEXT        NOT NULL DEFAULT 'GET',
    status_code     INTEGER,
    technologies    JSONB       NOT NULL DEFAULT '[]'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT target_endpoints_svc_path_method_unique UNIQUE (service_id, path, method)
);

CREATE INDEX IF NOT EXISTS target_endpoints_service_idx
    ON target_endpoints (service_id);

-- Findings: verified security observations backed by reproducible evidence.
-- embedding is nullable: when no embedding model is configured, pg_trgm trigram
-- search provides text similarity fallback without requiring vector generation.
CREATE TABLE IF NOT EXISTS findings (
    id              BIGSERIAL PRIMARY KEY,
    engagement      TEXT        NOT NULL,
    asset           TEXT        NOT NULL,
    kind            TEXT        NOT NULL,
    severity        TEXT        NOT NULL, -- 'info', 'low', 'medium', 'high', 'critical'
    title           TEXT        NOT NULL,
    description     TEXT        NOT NULL DEFAULT '',
    evidence        JSONB       NOT NULL DEFAULT '{}'::jsonb,
    verified        BOOLEAN     NOT NULL DEFAULT false,
    embedding       vector(768),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS findings_engagement_idx
    ON findings (engagement, created_at DESC);
CREATE INDEX IF NOT EXISTS findings_asset_idx
    ON findings (engagement, asset);
CREATE INDEX IF NOT EXISTS findings_title_trgm_idx
    ON findings USING gin (title gin_trgm_ops);
CREATE INDEX IF NOT EXISTS findings_embedding_idx
    ON findings USING hnsw (embedding vector_cosine_ops);

-- Actions: the deterministic audit trail mirror. One row per guard decision.
CREATE TABLE IF NOT EXISTS actions (
    id          BIGSERIAL PRIMARY KEY,
    engagement  TEXT        NOT NULL,
    agent       TEXT        NOT NULL,
    kind        TEXT        NOT NULL,
    target      TEXT        NOT NULL,
    tier        SMALLINT    NOT NULL,
    verdict     TEXT        NOT NULL,
    scope_code  TEXT        NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS actions_engagement_idx
    ON actions (engagement, created_at DESC);
