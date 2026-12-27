-- 004: Add unconditional B-tree indexes on FK columns referencing objects(sha256)
--
-- PostgreSQL foreign-key DELETE checks cannot use partial indexes (such as
-- `idx_locations_sha256_active WHERE state = 'active'`) and previously triggered
-- O(N^2) sequential scans on `stat_cache` and `locations` during bulk object cleanup.

CREATE INDEX IF NOT EXISTS idx_stat_cache_sha256
    ON stat_cache (sha256);

CREATE INDEX IF NOT EXISTS idx_locations_sha256
    ON locations (sha256);
