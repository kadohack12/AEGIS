-- AEGIS memory schema (v0.2 preview).
-- Applied automatically by the pgvector image on first start.

CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- Findings: what the engagement discovered, with the evidence that supports it.
CREATE TABLE IF NOT EXISTS findings (
    id          BIGSERIAL PRIMARY KEY,
    engagement  TEXT        NOT NULL,
    asset       TEXT        NOT NULL,
    kind        TEXT        NOT NULL,
    severity    TEXT        NOT NULL,
    title       TEXT        NOT NULL,
    evidence    JSONB       NOT NULL DEFAULT '{}'::jsonb,
    embedding   vector(768),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS findings_engagement_idx
    ON findings (engagement, created_at DESC);
CREATE INDEX IF NOT EXISTS findings_asset_idx
    ON findings (engagement, asset);
CREATE INDEX IF NOT EXISTS findings_title_trgm_idx
    ON findings USING gin (title gin_trgm_ops);
CREATE INDEX IF NOT EXISTS findings_embedding_idx
    ON findings USING hnsw (embedding vector_cosine_ops);

-- Actions: the deterministic audit trail. One row per guard decision.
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
