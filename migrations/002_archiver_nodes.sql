-- AmberIndex Multi-Node Archiver Registry & Pull-Based mTLS Task Queue (002)
-- Supports heterogeneous Archiver nodes (LTO-9 tape, Blu-ray WORM, Cold HDD, Offsite NAS)
-- authenticating to the Core Control Plane via Mutual TLS (mTLS) client certificates.

CREATE TABLE IF NOT EXISTS archiver_nodes (
    node_id           TEXT PRIMARY KEY,              -- Matches mTLS client cert CN (e.g. 'archiver-tape-01')
    display_name      TEXT NOT NULL,
    hostname          TEXT NOT NULL DEFAULT '',
    capabilities      TEXT[] NOT NULL DEFAULT '{}',  -- e.g. ARRAY['tape_ltfs','hdd_offline','restore']
    geo_zone          TEXT NOT NULL DEFAULT 'home',
    cert_fingerprint  TEXT,                          -- SHA-256 hex of pinned peer leaf certificate
    cert_subject      TEXT,
    status            TEXT NOT NULL DEFAULT 'online',-- 'online' | 'draining' | 'offline' | 'revoked'
    version           TEXT NOT NULL DEFAULT '',
    meta              JSONB NOT NULL DEFAULT '{}',
    last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_archiver_nodes_status
    ON archiver_nodes (status, last_heartbeat_at DESC);

CREATE TABLE IF NOT EXISTS node_tasks (
    id                  BIGSERIAL PRIMARY KEY,
    task_type           TEXT NOT NULL,               -- 'tape_flush' | 'optical_plan' | 'optical_build' | 'optical_verify' | 'remote_sync' | 'hdd_flush' | 'watermark_evict' | 'restore'
    required_capability TEXT NOT NULL,               -- Capability tag an archiver node must advertise
    target_node_id      TEXT REFERENCES archiver_nodes(node_id), -- Optional explicit node pin; NULL = any matching node
    claimed_by_node_id  TEXT REFERENCES archiver_nodes(node_id),
    payload             JSONB NOT NULL DEFAULT '{}',
    status              TEXT NOT NULL DEFAULT 'pending', -- 'pending' | 'running' | 'done' | 'failed' | 'cancelled'
    result              JSONB,
    error               TEXT,
    attempts            INT NOT NULL DEFAULT 0,
    max_attempts        INT NOT NULL DEFAULT 3,
    locked_until        TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_node_tasks_runnable
    ON node_tasks (required_capability, status, id ASC)
    WHERE status IN ('pending', 'running');
CREATE INDEX IF NOT EXISTS idx_node_tasks_target
    ON node_tasks (target_node_id)
    WHERE target_node_id IS NOT NULL;

INSERT INTO schema_migrations (version)
VALUES ('002_archiver_nodes.sql')
ON CONFLICT (version) DO NOTHING;
