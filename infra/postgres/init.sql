-- PhantomMesh PostgreSQL Schema
-- Phase 1: Core deception platform tables
-- Later schema changes are applied by the API at startup (apps/api/repositories/migrate.go);
-- they are also folded in here so fresh databases start complete. Both paths are idempotent.

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- ─────────────────────────────────────────────────────────────────────────────
-- HONEYPOTS
-- Core table for all deployed deceptive service instances.
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS honeypots (
    id               UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name             VARCHAR(128)     NOT NULL,
    type             VARCHAR(64)      NOT NULL,  -- cowrie, opencanary, fake_admin, custom_api
    protocol         VARCHAR(32)      NOT NULL,  -- ssh, http, https, ftp, telnet
    status           VARCHAR(32)      NOT NULL DEFAULT 'pending',
    container_id     VARCHAR(128)     NOT NULL DEFAULT '',
    container_name   VARCHAR(128)     NOT NULL DEFAULT '',
    image_name       VARCHAR(256)     NOT NULL DEFAULT '',
    bind_address     VARCHAR(64)      NOT NULL DEFAULT '0.0.0.0',
    external_port    INTEGER          NOT NULL,
    internal_port    INTEGER          NOT NULL,
    config           JSONB            NOT NULL DEFAULT '{}',
    tags             JSONB            NOT NULL DEFAULT '[]',
    description      TEXT             NOT NULL DEFAULT '',
    interaction_count BIGINT          NOT NULL DEFAULT 0,
    session_count    BIGINT           NOT NULL DEFAULT 0,
    last_interaction TIMESTAMPTZ,
    deployed_at      TIMESTAMPTZ,
    created_at       TIMESTAMPTZ      NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ      NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_honeypots_status ON honeypots(status);
CREATE INDEX IF NOT EXISTS idx_honeypots_type ON honeypots(type);
CREATE INDEX IF NOT EXISTS idx_honeypots_created_at ON honeypots(created_at DESC);

-- ─────────────────────────────────────────────────────────────────────────────
-- SESSIONS
-- Attacker interaction sessions — one per IP+honeypot combination.
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS sessions (
    id               UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    honeypot_id      UUID             NOT NULL REFERENCES honeypots(id) ON DELETE CASCADE,
    attacker_ip      VARCHAR(64)      NOT NULL,
    attacker_port    INTEGER          NOT NULL DEFAULT 0,
    protocol         VARCHAR(32)      NOT NULL,
    status           VARCHAR(32)      NOT NULL DEFAULT 'active',
    username         VARCHAR(256)     NOT NULL DEFAULT '',
    password         VARCHAR(512)     NOT NULL DEFAULT '',
    client_version   VARCHAR(256)     NOT NULL DEFAULT '',
    user_agent       TEXT             NOT NULL DEFAULT '',
    geo_country      VARCHAR(128)     NOT NULL DEFAULT '',
    geo_city         VARCHAR(128)     NOT NULL DEFAULT '',
    asn              VARCHAR(64)      NOT NULL DEFAULT '',
    asn_org          VARCHAR(256)     NOT NULL DEFAULT '',
    threat_score     INTEGER          NOT NULL DEFAULT 0,
    fingerprint      VARCHAR(128)     NOT NULL DEFAULT '',
    sophistication   VARCHAR(64)      NOT NULL DEFAULT '',
    behavioral_summary TEXT           NOT NULL DEFAULT '',
    tags             JSONB            NOT NULL DEFAULT '[]',
    event_count      BIGINT           NOT NULL DEFAULT 0,
    started_at       TIMESTAMPTZ      NOT NULL DEFAULT NOW(),
    last_activity_at TIMESTAMPTZ      NOT NULL DEFAULT NOW(),
    closed_at        TIMESTAMPTZ,
    duration_seconds BIGINT
);

CREATE INDEX IF NOT EXISTS idx_sessions_honeypot_id ON sessions(honeypot_id);
CREATE INDEX IF NOT EXISTS idx_sessions_attacker_ip ON sessions(attacker_ip);
CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions(status);
CREATE INDEX IF NOT EXISTS idx_sessions_started_at ON sessions(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_threat_score ON sessions(threat_score DESC);

-- ─────────────────────────────────────────────────────────────────────────────
-- TELEMETRY EVENTS
-- Normalized event records from all honeypot sources.
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS telemetry_events (
    id               UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    session_id       UUID             REFERENCES sessions(id) ON DELETE SET NULL,
    honeypot_id      UUID             NOT NULL REFERENCES honeypots(id) ON DELETE CASCADE,
    source           VARCHAR(64)      NOT NULL,  -- cowrie, opencanary, custom_api, fake_admin
    event_type       VARCHAR(64)      NOT NULL,  -- connection, authentication, command, etc.
    severity         VARCHAR(32)      NOT NULL DEFAULT 'info',
    attacker_ip      VARCHAR(64)      NOT NULL DEFAULT '',
    protocol         VARCHAR(32)      NOT NULL DEFAULT '',
    payload          JSONB            NOT NULL DEFAULT '{}',
    command          TEXT             NOT NULL DEFAULT '',
    username         VARCHAR(256)     NOT NULL DEFAULT '',
    password         VARCHAR(512)     NOT NULL DEFAULT '',
    file_path        TEXT             NOT NULL DEFAULT '',
    http_method      VARCHAR(16)      NOT NULL DEFAULT '',
    http_path        TEXT             NOT NULL DEFAULT '',
    user_agent       TEXT             NOT NULL DEFAULT '',
    mitre_tactic     VARCHAR(128)     NOT NULL DEFAULT '',
    mitre_technique  VARCHAR(64)      NOT NULL DEFAULT '',
    auth_success     BOOLEAN,
    raw              TEXT             NOT NULL DEFAULT '',
    timestamp        TIMESTAMPTZ      NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_events_session_id ON telemetry_events(session_id);
CREATE INDEX IF NOT EXISTS idx_events_honeypot_id ON telemetry_events(honeypot_id);
CREATE INDEX IF NOT EXISTS idx_events_event_type ON telemetry_events(event_type);
CREATE INDEX IF NOT EXISTS idx_events_severity ON telemetry_events(severity);
CREATE INDEX IF NOT EXISTS idx_events_attacker_ip ON telemetry_events(attacker_ip);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON telemetry_events(timestamp DESC);
-- BRIN index for time-range queries on large event tables.
CREATE INDEX IF NOT EXISTS idx_events_timestamp_brin ON telemetry_events USING BRIN(timestamp);

-- ─────────────────────────────────────────────────────────────────────────────
-- ALERTS
-- Threat intelligence alerts derived from event patterns.
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS alerts (
    id               UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    session_id       UUID             REFERENCES sessions(id) ON DELETE SET NULL,
    honeypot_id      UUID             NOT NULL REFERENCES honeypots(id) ON DELETE CASCADE,
    title            VARCHAR(256)     NOT NULL,
    description      TEXT             NOT NULL DEFAULT '',
    severity         VARCHAR(32)      NOT NULL DEFAULT 'medium',
    event_ids        UUID[]           NOT NULL DEFAULT '{}',
    mitre_tactic     VARCHAR(128)     NOT NULL DEFAULT '',
    mitre_technique  VARCHAR(64)      NOT NULL DEFAULT '',
    is_resolved      BOOLEAN          NOT NULL DEFAULT FALSE,
    created_at       TIMESTAMPTZ      NOT NULL DEFAULT NOW(),
    resolved_at      TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_alerts_honeypot_id ON alerts(honeypot_id);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_is_resolved ON alerts(is_resolved);
CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts(created_at DESC);

-- ─────────────────────────────────────────────────────────────────────────────
-- ATTACKER FINGERPRINTS
-- Derived behavioral fingerprints for attacker profiles.
-- ─────────────────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS attacker_fingerprints (
    id               UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    session_id       UUID             NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    attacker_ip      VARCHAR(64)      NOT NULL DEFAULT '',
    fingerprint      VARCHAR(128)     NOT NULL DEFAULT '',
    sophistication   VARCHAR(64)      NOT NULL DEFAULT '',
    threat_score     INTEGER          NOT NULL DEFAULT 0,
    os_guess         VARCHAR(128)     NOT NULL DEFAULT '',
    tool_guess       VARCHAR(128)     NOT NULL DEFAULT '',
    ttps             TEXT[]           NOT NULL DEFAULT '{}',
    capabilities     TEXT[]           NOT NULL DEFAULT '{}',
    is_automated     BOOLEAN          NOT NULL DEFAULT FALSE,
    is_known_actor   BOOLEAN          NOT NULL DEFAULT FALSE,
    actor_cluster    VARCHAR(128)     NOT NULL DEFAULT '',
    risk_level       VARCHAR(32)      NOT NULL DEFAULT 'low',
    computed_at      TIMESTAMPTZ      NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_fingerprints_session_id ON attacker_fingerprints(session_id);
