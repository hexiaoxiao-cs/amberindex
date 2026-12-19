-- AmberIndex Initial Schema (PostgreSQL 17 + pgvector)
-- Single Source of Truth (SoT) for content-addressed files, physical locations,
-- O(1) tar container offsets, online proxy artifacts, enrichments, embeddings,
-- asset lineage, SKIP LOCKED job DAG, and dual-copy staging batches.

CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- 0. Migration bookkeeping (enables idempotent execution across Docker initdb and Python runner)
CREATE TABLE IF NOT EXISTS schema_migrations (
    version         TEXT PRIMARY KEY,
    applied_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 1. Registered physical/logical storage volumes
CREATE TABLE IF NOT EXISTS volumes (
    volume_id       TEXT PRIMARY KEY,              -- e.g., 'NAS-HOT', 'STAGING', 'ARC-001A', 'ARC-001B', 'BAC-001'
    pair_id         TEXT,                          -- e.g., 'ARC-001' links A and B copies
    driver          TEXT NOT NULL CHECK (driver IN ('posix', 'ltfs', 'bacula')),
    tier            TEXT NOT NULL CHECK (tier IN ('hot', 'staging', 'cold')),
    status          TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('online', 'open', 'sealed', 'offline', 'retired')),
    capacity_bytes  BIGINT,                        -- Native capacity (e.g., 18000000000000 for LTO-9)
    used_bytes      BIGINT NOT NULL DEFAULT 0,
    encryption_kad  TEXT,                          -- stenc Key-Associated Data descriptor
    meta            JSONB NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. Content-addressed file entities (Global File-ID = SHA-256)
CREATE TABLE IF NOT EXISTS objects (
    sha256          TEXT PRIMARY KEY,
    size_bytes      BIGINT NOT NULL,
    mime_type       TEXT NOT NULL,
    privacy_tier    SMALLINT NOT NULL DEFAULT 1 CHECK (privacy_tier IN (0, 1, 2)),
                                                   -- 0=Hard Blacklist, 1=Default Metadata Only, 2=AI Allowed
    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 3. 1:N physical location ledger (supports loose files AND O(1) tar container offsets)
CREATE TABLE IF NOT EXISTS locations (
    id              BIGSERIAL PRIMARY KEY,
    sha256          TEXT NOT NULL REFERENCES objects(sha256),
    volume_id       TEXT NOT NULL REFERENCES volumes(volume_id),
    container_path  TEXT NOT NULL DEFAULT '',      -- Empty for loose files; e.g., 'batches/202612/proj.tar'
    rel_path        TEXT NOT NULL,                 -- Relative path on volume or inside tar container
    data_offset     BIGINT,                        -- Exact byte offset inside container (tarinfo.offset_data)
    data_size       BIGINT,                        -- Exact byte length inside container
    codec           TEXT NOT NULL DEFAULT 'none',  -- 'none' (rely on LTO hardware SLDC)
    mtime           TIMESTAMPTZ,
    batch_id        TEXT,                          -- Staging batch identifier for dual-copy verification
    verified_at     TIMESTAMPTZ,                   -- Set ONLY after post-write readback/hash verification
    state           TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'evicted', 'deleted')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (volume_id, container_path, rel_path)
);
CREATE INDEX IF NOT EXISTS idx_locations_sha256_active ON locations (sha256) WHERE state = 'active';
CREATE INDEX IF NOT EXISTS idx_locations_vol_offset ON locations (volume_id, container_path, data_offset);
CREATE INDEX IF NOT EXISTS idx_locations_batch ON locations (batch_id) WHERE batch_id IS NOT NULL;

-- 4. Fast incremental scanner cache (avoids re-hashing unchanged NAS-HOT files)
CREATE TABLE IF NOT EXISTS stat_cache (
    volume_id       TEXT NOT NULL REFERENCES volumes(volume_id),
    rel_path        TEXT NOT NULL,
    inode           BIGINT NOT NULL,
    size_bytes      BIGINT NOT NULL,
    mtime_ns        BIGINT NOT NULL,
    sha256          TEXT NOT NULL REFERENCES objects(sha256),
    last_seen_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (volume_id, rel_path)
);

-- 5. Online lightweight proxy artifacts (persist on NAS even after originals move to tape)
CREATE TABLE IF NOT EXISTS artifacts (
    sha256          TEXT NOT NULL REFERENCES objects(sha256),
    artifact_type   TEXT NOT NULL,                 -- 'thumb_webp' | 'vlm_proxy_1024' | 'storyboard_3x3' | 'audio_mono'
    rel_path        TEXT NOT NULL,                 -- Content-addressed: '{sha256[:2]}/{sha256}/{type}.ext'
    size_bytes      BIGINT NOT NULL,
    meta            JSONB NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (sha256, artifact_type)
);

-- 6. Versioned plugin enrichments (Plug-and-Play metadata & AI understanding store)
CREATE TABLE IF NOT EXISTS enrichments (
    sha256          TEXT NOT NULL REFERENCES objects(sha256),
    plugin_name     TEXT NOT NULL,                 -- 'exiftool' | 'tika' | 'qwen4_understand'
    plugin_version  INT NOT NULL,
    model_id        TEXT,                          -- e.g., 'qwen4-vl-local'
    prompt_hash     TEXT,                          -- Short SHA-256 of prompt template
    token_usage     JSONB,                         -- {"prompt_tokens": ..., "completion_tokens": ...}
    payload         JSONB NOT NULL,                -- Structured extraction JSON
    extracted_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (sha256, plugin_name, plugin_version)
);

-- 7. Semantic embeddings for hybrid search (stored in SoT, projected to Meilisearch)
CREATE TABLE IF NOT EXISTS object_embeddings (
    sha256          TEXT NOT NULL REFERENCES objects(sha256),
    model_id        TEXT NOT NULL,
    embedding       halfvec(1536) NOT NULL,        -- Adjust dimension to match local embedding model
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (sha256, model_id)
);

-- 8. Asset lineage table (Phase 2 ready: Immich online AV1 <-> original raw video on LTO-9)
CREATE TABLE IF NOT EXISTS object_relations (
    source_sha256   TEXT NOT NULL REFERENCES objects(sha256), -- Original lossless/raw asset on tape
    derived_sha256  TEXT NOT NULL REFERENCES objects(sha256), -- Online AV1 transcode / proxy asset
    relation_type   TEXT NOT NULL,                            -- 'av1_transcode' | 'immich_derived'
    params          JSONB NOT NULL DEFAULT '{}',              -- Encoder flags, CRF, immich_asset_id
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (source_sha256, derived_sha256, relation_type)
);

-- 9. PostgreSQL-native DAG job queue (no Redis/RabbitMQ needed; uses FOR UPDATE SKIP LOCKED)
CREATE TABLE IF NOT EXISTS jobs (
    id              BIGSERIAL PRIMARY KEY,
    sha256          TEXT NOT NULL REFERENCES objects(sha256),
    stage           SMALLINT NOT NULL CHECK (stage IN (1, 2, 3)), -- 1=Deterministic Local, 2=Async AI, 3=Projector
    plugin_name     TEXT NOT NULL,
    priority        INT NOT NULL DEFAULT 0,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'done', 'failed', 'skipped')),
    attempts        INT NOT NULL DEFAULT 0,
    max_attempts    INT NOT NULL DEFAULT 3,
    locked_until    TIMESTAMPTZ,
    last_error      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (sha256, plugin_name)
);
CREATE INDEX IF NOT EXISTS idx_jobs_runnable ON jobs (stage, priority DESC, id ASC) WHERE status = 'pending';

-- 10. Staging batch tracker (enforces dual-copy lock before eviction)
CREATE TABLE IF NOT EXISTS staging_batches (
    batch_id        TEXT PRIMARY KEY,              -- e.g., 'BATCH-20261219-001'
    pair_id         TEXT NOT NULL,                 -- Target tape pair, e.g., 'ARC-001'
    stage1_done     BOOLEAN NOT NULL DEFAULT FALSE,
    copy_a_volume   TEXT REFERENCES volumes(volume_id),
    copy_a_verified TIMESTAMPTZ,
    copy_b_volume   TEXT REFERENCES volumes(volume_id),
    copy_b_verified TIMESTAMPTZ,
    evicted_at      TIMESTAMPTZ,
    total_bytes     BIGINT NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO schema_migrations (version)
VALUES ('001_initial_schema.sql')
ON CONFLICT (version) DO NOTHING;
