-- AmberIndex Hardening Migration (003):
-- 1. Expand `volumes.driver` CHECK constraint to all supported multi-media drivers.
-- 2. Add `jobs.dirty` flag to eliminate Stage 3 projector lost updates while a batch runs.
-- 3. Add production indexes for 1M+ file queues, lineage lookups, and active volume counts.

ALTER TABLE volumes DROP CONSTRAINT IF EXISTS volumes_driver_check;
ALTER TABLE volumes
    ADD CONSTRAINT volumes_driver_check
    CHECK (
        driver IN (
            'posix', 'ltfs', 'bacula', 'bareos', 'disk', 'optical', 'remote_nas', 's3'
        )
    );

ALTER TABLE jobs
    ADD COLUMN IF NOT EXISTS dirty BOOLEAN NOT NULL DEFAULT FALSE;

-- Replace pending-only partial index with runnable (pending + running) partial index
-- so `WHERE stage = $1 AND status IN ('pending', 'running') AND ...` uses an index scan.
DROP INDEX IF EXISTS idx_jobs_runnable;
CREATE INDEX IF NOT EXISTS idx_jobs_runnable_v2
    ON jobs (stage, priority DESC, id ASC)
    WHERE status IN ('pending', 'running');

CREATE INDEX IF NOT EXISTS idx_jobs_stage_status
    ON jobs (stage, status);

CREATE INDEX IF NOT EXISTS idx_object_relations_derived
    ON object_relations (derived_sha256);

CREATE INDEX IF NOT EXISTS idx_locations_volume_active
    ON locations (volume_id)
    WHERE state = 'active';

INSERT INTO schema_migrations (version)
VALUES ('003_hardening_constraints_and_indexes.sql')
ON CONFLICT (version) DO NOTHING;
