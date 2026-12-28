"""PostgreSQL 17 + pgvector Single-Source-of-Truth CatalogStore implementation."""

from __future__ import annotations

import uuid
from collections.abc import Iterator, Sequence
from datetime import datetime
from typing import Any

from psycopg.types.json import Jsonb

from amberindex.catalog.postgres_nodes import PostgresNodesMixin
from amberindex.catalog.protocol import UpsertObjectResult, _utcnow
from amberindex.db import (
    Database,
    PrivacyUpdateResult,
    apply_object_privacy_tier,
    claim_next_job,
    complete_job,
    enqueue_job,
    fail_job,
    reap_expired_jobs,
    register_volume,
)
from amberindex.policy import PrivacyTier


def _strip_nul(value: Any) -> Any:
    """Recursively remove NUL bytes (`\\x00`) rejected by PostgreSQL text/jsonb columns."""
    if isinstance(value, str):
        return value.replace("\x00", "") if "\x00" in value else value
    if isinstance(value, dict):
        return {_strip_nul(k): _strip_nul(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_strip_nul(v) for v in value]
    if isinstance(value, tuple):
        return tuple(_strip_nul(v) for v in value)
    return value


class PostgresCatalogStore(PostgresNodesMixin):
    """Production PostgreSQL implementation of `CatalogStore`."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def register_volume(
        self,
        *,
        volume_id: str,
        driver: str,
        tier: str,
        status: str = "open",
        pair_id: str | None = None,
        capacity_bytes: int | None = None,
        encryption_kad: str | None = None,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self.db.transaction() as conn:
            return register_volume(
                conn,
                volume_id=volume_id,
                driver=driver,
                tier=tier,
                status=status,
                pair_id=pair_id,
                capacity_bytes=capacity_bytes,
                encryption_kad=encryption_kad,
                meta=meta,
            )

    def get_volume(self, volume_id: str) -> dict[str, Any] | None:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM volumes WHERE volume_id = %s", (volume_id,))
            return cur.fetchone()

    def list_volumes(
        self, *, tier: str | None = None, pair_id: str | None = None
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if tier is not None:
            clauses.append("tier = %s")
            params.append(tier)
        if pair_id is not None:
            clauses.append("pair_id = %s")
            params.append(pair_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(f"SELECT * FROM volumes {where} ORDER BY volume_id ASC", params)
            return list(cur.fetchall())

    def update_volume_status(self, volume_id: str, status: str) -> None:
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                "UPDATE volumes SET status = %s, updated_at = now() WHERE volume_id = %s",
                (status, volume_id),
            )

    def update_volume_used_bytes(self, volume_id: str, used_bytes: int) -> None:
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                "UPDATE volumes SET used_bytes = %s, updated_at = now() WHERE volume_id = %s",
                (used_bytes, volume_id),
            )

    def upsert_object(
        self,
        *,
        sha256: str,
        size_bytes: int,
        mime_type: str,
        privacy_tier: int | PrivacyTier,
        purge_existing_tier0: bool = False,
    ) -> UpsertObjectResult:
        tier = PrivacyTier(privacy_tier)
        with self.db.transaction() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO objects (sha256, size_bytes, mime_type, privacy_tier)
                    VALUES (%s, %s, %s, %s)
                    ON CONFLICT (sha256) DO NOTHING
                    RETURNING sha256
                    """,
                    (sha256, size_bytes, mime_type, int(tier)),
                )
                inserted = cur.fetchone() is not None

            if inserted:
                return UpsertObjectResult(
                    sha256=sha256,
                    is_new=True,
                    previous_tier=tier,
                    effective_tier=tier,
                    downgraded_to_tier0=False,
                )

            priv: PrivacyUpdateResult = apply_object_privacy_tier(
                conn,
                sha256=sha256,
                candidate_tier=tier,
                purge_existing_tier0=purge_existing_tier0,
            )
            return UpsertObjectResult(
                sha256=sha256,
                is_new=False,
                previous_tier=priv.previous_tier,
                effective_tier=priv.effective_tier,
                downgraded_to_tier0=priv.downgraded_to_tier0,
                purged_artifact_paths=priv.purged_artifact_paths,
            )

    def get_object(self, sha256: str) -> dict[str, Any] | None:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM objects WHERE sha256 = %s", (sha256,))
            return cur.fetchone()

    def list_objects(self) -> list[dict[str, Any]]:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM objects ORDER BY first_seen_at ASC, sha256 ASC")
            return list(cur.fetchall())

    def get_catalog_stats(self) -> dict[str, Any]:
        """Aggregate object counts and deduplicated bytes in SQL without loading all rows."""
        tier_counts = {"tier0": 0, "tier1": 0, "tier2": 0}
        total_objects = 0
        total_bytes = 0
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    privacy_tier,
                    COUNT(*) AS cnt,
                    COALESCE(SUM(size_bytes), 0) AS total_bytes
                FROM objects
                GROUP BY privacy_tier
                """
            )
            for row in cur.fetchall():
                cnt = int(row["cnt"] or 0)
                total_objects += cnt
                total_bytes += int(row["total_bytes"] or 0)
                t = int(row["privacy_tier"])
                if t == 0:
                    tier_counts["tier0"] = cnt
                elif t == 1:
                    tier_counts["tier1"] = cnt
                else:
                    tier_counts["tier2"] += cnt
        return {
            "total_objects": total_objects,
            "total_unique_bytes": total_bytes,
            "privacy_tiers": tier_counts,
        }

    def get_stat_cache(self, volume_id: str, rel_path: str) -> dict[str, Any] | None:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM stat_cache WHERE volume_id = %s AND rel_path = %s",
                (volume_id, rel_path),
            )
            return cur.fetchone()

    def upsert_stat_cache(
        self,
        *,
        volume_id: str,
        rel_path: str,
        inode: int,
        size_bytes: int,
        mtime_ns: int,
        sha256: str,
    ) -> None:
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO stat_cache (volume_id, rel_path, inode, size_bytes, mtime_ns, sha256)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (volume_id, rel_path) DO UPDATE SET
                    inode = EXCLUDED.inode,
                    size_bytes = EXCLUDED.size_bytes,
                    mtime_ns = EXCLUDED.mtime_ns,
                    sha256 = EXCLUDED.sha256,
                    last_seen_at = now()
                """,
                (volume_id, rel_path, inode, size_bytes, mtime_ns, sha256),
            )

    def delete_stat_cache(self, volume_id: str, rel_path: str) -> None:
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                "DELETE FROM stat_cache WHERE volume_id = %s AND rel_path = %s",
                (volume_id, rel_path),
            )

    def list_stat_cache_paths(self, volume_id: str) -> set[str]:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT rel_path FROM stat_cache WHERE volume_id = %s", (volume_id,))
            return {str(r["rel_path"]) for r in cur.fetchall()}

    def upsert_location(
        self,
        *,
        sha256: str,
        volume_id: str,
        rel_path: str,
        container_path: str = "",
        data_offset: int | None = None,
        data_size: int | None = None,
        codec: str = "none",
        mtime: datetime | None = None,
        batch_id: str | None = None,
        verified_at: datetime | None = None,
        state: str = "active",
    ) -> dict[str, Any]:
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO locations (
                    sha256, volume_id, container_path, rel_path,
                    data_offset, data_size, codec, mtime, batch_id, verified_at, state
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (volume_id, container_path, rel_path) DO UPDATE SET
                    sha256 = EXCLUDED.sha256,
                    data_offset = COALESCE(EXCLUDED.data_offset, locations.data_offset),
                    data_size = COALESCE(EXCLUDED.data_size, locations.data_size),
                    codec = EXCLUDED.codec,
                    mtime = COALESCE(EXCLUDED.mtime, locations.mtime),
                    batch_id = COALESCE(EXCLUDED.batch_id, locations.batch_id),
                    verified_at = COALESCE(EXCLUDED.verified_at, locations.verified_at),
                    state = EXCLUDED.state,
                    updated_at = now()
                RETURNING *
                """,
                (
                    sha256,
                    volume_id,
                    container_path,
                    rel_path,
                    data_offset,
                    data_size,
                    codec,
                    mtime,
                    batch_id,
                    verified_at,
                    state,
                ),
            )
            row = cur.fetchone()
            assert row is not None
            return row

    def list_locations_for_sha256(
        self, sha256: str, *, active_only: bool = False
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM locations WHERE sha256 = %s"
        if active_only:
            sql += " AND state = 'active'"
        sql += (
            " ORDER BY volume_id ASC, container_path ASC, "
            "data_offset ASC NULLS FIRST, rel_path ASC"
        )
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(sql, (sha256,))
            return list(cur.fetchall())

    def list_locations_for_volume(
        self, volume_id: str, *, active_only: bool = True
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM locations WHERE volume_id = %s"
        if active_only:
            sql += " AND state = 'active'"
        sql += " ORDER BY container_path ASC, data_offset ASC NULLS FIRST, rel_path ASC"
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(sql, (volume_id,))
            return list(cur.fetchall())

    def list_locations_for_batch(
        self, batch_id: str, *, volume_id: str | None = None, active_only: bool = False
    ) -> list[dict[str, Any]]:
        clauses = ["batch_id = %s"]
        params: list[Any] = [batch_id]
        if volume_id is not None:
            clauses.append("volume_id = %s")
            params.append(volume_id)
        if active_only:
            clauses.append("state = 'active'")
        sql = (
            f"SELECT * FROM locations WHERE {' AND '.join(clauses)} "
            "ORDER BY container_path ASC, data_offset ASC NULLS FIRST, rel_path ASC"
        )
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(sql, params)
            return list(cur.fetchall())

    def mark_location_state(
        self,
        *,
        volume_id: str,
        rel_path: str,
        state: str,
        container_path: str = "",
    ) -> None:
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE locations
                SET state = %s, updated_at = now()
                WHERE volume_id = %s AND container_path = %s AND rel_path = %s
                """,
                (state, volume_id, container_path, rel_path),
            )

    def mark_staging_batch_evicted_locations(self, batch_id: str) -> int:
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE locations l
                SET state = 'evicted', updated_at = now()
                FROM volumes v
                WHERE l.volume_id = v.volume_id
                  AND v.tier = 'staging'
                  AND l.batch_id = %s
                  AND l.state = 'active'
                """,
                (batch_id,),
            )
            return cur.rowcount

    def upsert_artifact(
        self,
        *,
        sha256: str,
        artifact_type: str,
        rel_path: str,
        size_bytes: int,
        meta: dict[str, Any] | None = None,
    ) -> None:
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO artifacts (sha256, artifact_type, rel_path, size_bytes, meta)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (sha256, artifact_type) DO UPDATE SET
                    rel_path = EXCLUDED.rel_path,
                    size_bytes = EXCLUDED.size_bytes,
                    meta = EXCLUDED.meta,
                    created_at = now()
                """,
                (sha256, artifact_type, rel_path, size_bytes, Jsonb(_strip_nul(meta or {}))),
            )

    def list_artifacts(self, sha256: str) -> list[dict[str, Any]]:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM artifacts WHERE sha256 = %s ORDER BY artifact_type ASC", (sha256,)
            )
            return list(cur.fetchall())

    def upsert_enrichment(
        self,
        *,
        sha256: str,
        plugin_name: str,
        plugin_version: int,
        payload: dict[str, Any],
        model_id: str | None = None,
        prompt_hash: str | None = None,
        token_usage: dict[str, Any] | None = None,
    ) -> None:
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO enrichments (
                    sha256, plugin_name, plugin_version,
                    model_id, prompt_hash, token_usage, payload
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (sha256, plugin_name, plugin_version) DO UPDATE SET
                    model_id = EXCLUDED.model_id,
                    prompt_hash = EXCLUDED.prompt_hash,
                    token_usage = EXCLUDED.token_usage,
                    payload = EXCLUDED.payload,
                    extracted_at = now()
                """,
                (
                    sha256,
                    plugin_name,
                    plugin_version,
                    model_id,
                    prompt_hash,
                    Jsonb(token_usage) if token_usage is not None else None,
                    Jsonb(_strip_nul(payload)),
                ),
            )

    def list_enrichments(self, sha256: str) -> list[dict[str, Any]]:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT * FROM enrichments
                WHERE sha256 = %s
                ORDER BY plugin_name ASC, plugin_version DESC
                """,
                (sha256,),
            )
            return list(cur.fetchall())

    def upsert_embedding(
        self,
        *,
        sha256: str,
        model_id: str,
        embedding: Sequence[float],
    ) -> None:
        vec_literal = "[" + ",".join(f"{float(v):.6f}" for v in embedding) + "]"
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO object_embeddings (sha256, model_id, embedding)
                VALUES (%s, %s, %s::halfvec)
                ON CONFLICT (sha256, model_id) DO UPDATE SET
                    embedding = EXCLUDED.embedding,
                    created_at = now()
                """,
                (sha256, model_id, vec_literal),
            )

    def list_embeddings(self, sha256: str) -> list[dict[str, Any]]:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT sha256, model_id, embedding::real[] AS embedding, created_at
                FROM object_embeddings
                WHERE sha256 = %s
                ORDER BY created_at DESC
                """,
                (sha256,),
            )
            return list(cur.fetchall())

    def upsert_relation(
        self,
        *,
        source_sha256: str,
        derived_sha256: str,
        relation_type: str,
        params: dict[str, Any] | None = None,
    ) -> None:
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO object_relations (source_sha256, derived_sha256, relation_type, params)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (source_sha256, derived_sha256, relation_type) DO UPDATE SET
                    params = EXCLUDED.params
                """,
                (source_sha256, derived_sha256, relation_type, Jsonb(params or {})),
            )

    def list_relations(self, sha256: str) -> list[dict[str, Any]]:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT * FROM object_relations
                WHERE source_sha256 = %s OR derived_sha256 = %s
                ORDER BY created_at ASC
                """,
                (sha256, sha256),
            )
            return list(cur.fetchall())

    def enqueue_job(
        self,
        *,
        sha256: str,
        stage: int,
        plugin_name: str,
        priority: int = 0,
        max_attempts: int = 3,
    ) -> int | None:
        with self.db.transaction() as conn:
            return enqueue_job(
                conn,
                sha256=sha256,
                stage=stage,
                plugin_name=plugin_name,
                priority=priority,
                max_attempts=max_attempts,
            )

    def claim_next_job(
        self,
        *,
        stage: int,
        plugin_names: Sequence[str] | None = None,
        lock_timeout_seconds: int = 300,
    ) -> dict[str, Any] | None:
        with self.db.transaction() as conn:
            return claim_next_job(
                conn,
                stage=stage,
                plugin_names=plugin_names,
                lock_timeout_seconds=lock_timeout_seconds,
            )

    def complete_job(self, job_id: int, *, status: str = "done") -> None:
        with self.db.transaction() as conn:
            complete_job(conn, job_id, status=status)

    def fail_job(self, job_id: int, error_message: str) -> str:
        with self.db.transaction() as conn:
            return fail_job(conn, job_id, error_message)

    def list_jobs(
        self, *, sha256: str | None = None, stage: int | None = None
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if sha256 is not None:
            clauses.append("sha256 = %s")
            params.append(sha256)
        if stage is not None:
            clauses.append("stage = %s")
            params.append(stage)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(f"SELECT * FROM jobs {where} ORDER BY id ASC", params)
            return list(cur.fetchall())

    def count_jobs_by_stage_and_status(self) -> dict[tuple[int, str], int]:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT stage, status, COUNT(*) AS cnt FROM jobs GROUP BY stage, status"
            )
            return {(int(r["stage"]), str(r["status"])): int(r["cnt"]) for r in cur.fetchall()}

    def count_jobs_by_plugin_and_status(self) -> list[dict[str, Any]]:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    stage,
                    plugin_name,
                    COUNT(*) FILTER (WHERE status = 'pending') AS pending,
                    COUNT(*) FILTER (WHERE status = 'running') AS running,
                    COUNT(*) FILTER (WHERE status = 'done') AS done,
                    COUNT(*) FILTER (WHERE status = 'skipped') AS skipped,
                    COUNT(*) FILTER (WHERE status = 'failed') AS failed,
                    COUNT(*) AS total,
                    MAX(updated_at) AS latest_update
                FROM jobs
                GROUP BY stage, plugin_name
                ORDER BY stage ASC, plugin_name ASC
                """
            )
            return [
                {
                    "stage": int(r["stage"]),
                    "plugin_name": str(r["plugin_name"]),
                    "pending": int(r["pending"]),
                    "running": int(r["running"]),
                    "done": int(r["done"]),
                    "skipped": int(r["skipped"]),
                    "failed": int(r["failed"]),
                    "total": int(r["total"]),
                    "latest_update": r["latest_update"],
                }
                for r in cur.fetchall()
            ]

    def list_jobs_detailed(
        self,
        *,
        stage: int | None = None,
        plugin_name: str | None = None,
        status: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if stage is not None:
            clauses.append("j.stage = %s")
            params.append(int(stage))
        if plugin_name is not None:
            clauses.append("j.plugin_name = %s")
            params.append(plugin_name)
        if status is not None:
            clauses.append("j.status = %s")
            params.append(status)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.extend([max(1, min(int(limit), 500)), max(0, int(offset))])
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                f"""
                SELECT
                    j.id,
                    j.sha256,
                    j.stage,
                    j.plugin_name,
                    j.status,
                    j.attempts,
                    j.max_attempts,
                    j.last_error,
                    j.locked_until,
                    j.dirty,
                    j.created_at,
                    j.updated_at,
                    o.mime_type,
                    o.size_bytes,
                    o.privacy_tier,
                    loc.rel_path,
                    loc.volume_id
                FROM jobs j
                JOIN objects o ON o.sha256 = j.sha256
                LEFT JOIN LATERAL (
                    SELECT l.rel_path, l.volume_id
                    FROM locations l
                    WHERE l.sha256 = j.sha256 AND l.state = 'active'
                    ORDER BY l.updated_at DESC, l.id ASC
                    LIMIT 1
                ) loc ON TRUE
                {where}
                ORDER BY j.updated_at DESC, j.id DESC
                LIMIT %s OFFSET %s
                """,
                params,
            )
            return list(cur.fetchall())

    def list_recent_enrichments(
        self,
        *,
        plugin_name: str | None = None,
        limit: int = 24,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if plugin_name is not None:
            clauses.append("e.plugin_name = %s")
            params.append(plugin_name)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(int(limit), 100)))
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                f"""
                SELECT
                    e.sha256,
                    e.plugin_name,
                    e.plugin_version,
                    e.model_id,
                    e.payload,
                    e.extracted_at,
                    o.mime_type,
                    o.size_bytes,
                    o.privacy_tier,
                    loc.rel_path,
                    loc.volume_id,
                    art.artifact_type AS thumb_artifact
                FROM enrichments e
                JOIN objects o ON o.sha256 = e.sha256
                LEFT JOIN LATERAL (
                    SELECT l.rel_path, l.volume_id
                    FROM locations l
                    WHERE l.sha256 = e.sha256 AND l.state = 'active'
                    ORDER BY l.updated_at DESC, l.id ASC
                    LIMIT 1
                ) loc ON TRUE
                LEFT JOIN LATERAL (
                    SELECT a.artifact_type
                    FROM artifacts a
                    WHERE a.sha256 = e.sha256
                      AND a.artifact_type IN ('thumb_webp', 'storyboard_3x3', 'vlm_proxy_1024')
                    ORDER BY CASE a.artifact_type
                        WHEN 'thumb_webp' THEN 1
                        WHEN 'storyboard_3x3' THEN 2
                        ELSE 3
                    END
                    LIMIT 1
                ) art ON TRUE
                {where}
                ORDER BY e.extracted_at DESC
                LIMIT %s
                """,
                params,
            )
            return list(cur.fetchall())

    def retry_failed_jobs(
        self,
        *,
        job_id: int | None = None,
        stage: int | None = None,
        plugin_name: str | None = None,
    ) -> int:
        clauses = ["status = 'failed'"]
        params: list[Any] = []
        if job_id is not None:
            clauses.append("id = %s")
            params.append(int(job_id))
        if stage is not None:
            clauses.append("stage = %s")
            params.append(int(stage))
        if plugin_name is not None:
            clauses.append("plugin_name = %s")
            params.append(plugin_name)
        where = " AND ".join(clauses)
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                f"""
                UPDATE jobs
                SET status = 'pending',
                    attempts = 0,
                    locked_until = NULL,
                    last_error = NULL,
                    updated_at = now()
                WHERE {where}
                """,
                params,
            )
            return int(cur.rowcount or 0)

    def has_incomplete_stage1_jobs_for_sha256(self, sha256: str) -> bool:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT EXISTS(
                    SELECT 1 FROM jobs
                    WHERE sha256 = %s AND stage = 1 AND status IN ('pending', 'running')
                ) AS pending
                """,
                (sha256,),
            )
            row = cur.fetchone()
            return bool(row and row["pending"])

    def has_incomplete_stage1_jobs_for_batch(self, batch_id: str) -> bool:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT EXISTS(
                    SELECT 1
                    FROM jobs j
                    JOIN locations l ON l.sha256 = j.sha256
                    WHERE l.batch_id = %s
                      AND j.stage = 1
                      AND j.status IN ('pending', 'running')
                ) AS pending
                """,
                (batch_id,),
            )
            row = cur.fetchone()
            return bool(row and row["pending"])

    def create_staging_batch(
        self,
        *,
        batch_id: str,
        pair_id: str,
        total_bytes: int = 0,
        stage1_done: bool = False,
    ) -> dict[str, Any]:
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO staging_batches (batch_id, pair_id, total_bytes, stage1_done)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (batch_id) DO UPDATE SET
                    total_bytes = EXCLUDED.total_bytes,
                    stage1_done = EXCLUDED.stage1_done
                RETURNING *
                """,
                (batch_id, pair_id, total_bytes, stage1_done),
            )
            row = cur.fetchone()
            assert row is not None
            return row

    def get_staging_batch(self, batch_id: str) -> dict[str, Any] | None:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM staging_batches WHERE batch_id = %s", (batch_id,))
            return cur.fetchone()

    def list_staging_batches(
        self,
        *,
        pair_id: str | None = None,
        unevicted_only: bool = False,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if pair_id is not None:
            clauses.append("pair_id = %s")
            params.append(pair_id)
        if unevicted_only:
            clauses.append("evicted_at IS NULL")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                f"SELECT * FROM staging_batches {where} ORDER BY created_at ASC, batch_id ASC",
                params,
            )
            return list(cur.fetchall())

    def mark_batch_stage1_done(self, batch_id: str, done: bool = True) -> None:
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                "UPDATE staging_batches SET stage1_done = %s WHERE batch_id = %s",
                (done, batch_id),
            )

    def record_batch_copy_verified(
        self,
        *,
        batch_id: str,
        copy_slot: str,
        volume_id: str,
        verified_at: datetime | None = None,
    ) -> None:
        slot = copy_slot.upper()
        ts = verified_at or _utcnow()
        if slot == "A":
            col_vol, col_ts = "copy_a_volume", "copy_a_verified"
        elif slot == "B":
            col_vol, col_ts = "copy_b_volume", "copy_b_verified"
        else:
            raise ValueError(f"copy_slot must be 'A' or 'B', got {copy_slot!r}")

        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                f"UPDATE staging_batches SET {col_vol} = %s, {col_ts} = %s WHERE batch_id = %s",
                (volume_id, ts, batch_id),
            )

    def count_under_replicated_files_in_batch(self, batch_id: str) -> int:
        """Count distinct files in `batch_id` with fewer than 2 verified active cold copies."""
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                WITH batch_objects AS (
                    SELECT DISTINCT sha256
                    FROM locations
                    WHERE batch_id = %s
                ),
                verified_cold_counts AS (
                    SELECT l.sha256, COUNT(DISTINCT l.volume_id) AS cold_copies
                    FROM locations l
                    JOIN volumes v ON v.volume_id = l.volume_id
                    WHERE l.sha256 IN (SELECT sha256 FROM batch_objects)
                      AND l.state = 'active'
                      AND l.verified_at IS NOT NULL
                      AND v.tier = 'cold'
                      AND v.driver NOT IN ('bareos', 'bacula')
                    GROUP BY l.sha256
                )
                SELECT COUNT(*) AS under_replicated
                FROM batch_objects bo
                LEFT JOIN verified_cold_counts vc ON vc.sha256 = bo.sha256
                WHERE COALESCE(vc.cold_copies, 0) < 2
                """,
                (batch_id,),
            )
            row = cur.fetchone()
            assert row is not None
            return int(row["under_replicated"])

    def mark_batch_evicted(
        self, batch_id: str, evicted_at: datetime | None = None
    ) -> None:
        ts = evicted_at or _utcnow()
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                "UPDATE staging_batches SET evicted_at = %s WHERE batch_id = %s",
                (ts, batch_id),
            )

    def export_volume_catalog_slice(self, volume_id: str) -> dict[str, list[dict[str, Any]]]:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT * FROM locations
                WHERE volume_id = %s AND state = 'active'
                ORDER BY container_path ASC, data_offset ASC NULLS FIRST, rel_path ASC
                """,
                (volume_id,),
            )
            locations = list(cur.fetchall())
            sha_list = sorted({str(loc["sha256"]) for loc in locations})
            if not sha_list:
                return {"objects": [], "locations": [], "enrichments": [], "object_relations": []}

            cur.execute(
                "SELECT * FROM objects WHERE sha256 = ANY(%s) ORDER BY sha256 ASC",
                (sha_list,),
            )
            objects = list(cur.fetchall())

            # Enforce Invariant 5: never export enrichments for Tier 0 objects
            cur.execute(
                """
                SELECT e.*
                FROM enrichments e
                JOIN objects o ON o.sha256 = e.sha256
                WHERE e.sha256 = ANY(%s) AND o.privacy_tier > 0
                ORDER BY e.sha256 ASC, e.plugin_name ASC, e.plugin_version DESC
                """,
                (sha_list,),
            )
            enrichments = list(cur.fetchall())

            cur.execute(
                """
                SELECT * FROM object_relations
                WHERE source_sha256 = ANY(%s) OR derived_sha256 = ANY(%s)
                ORDER BY source_sha256 ASC, derived_sha256 ASC
                """,
                (sha_list, sha_list),
            )
            relations = list(cur.fetchall())

        return {
            "objects": objects,
            "locations": locations,
            "enrichments": enrichments,
            "object_relations": relations,
        }

    # --- High-Performance Bulk & Aggregate Queries ---
    def get_stat_cache_map(self, volume_id: str) -> dict[str, dict[str, Any]]:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT volume_id, rel_path, inode, size_bytes, mtime_ns, sha256, last_seen_at
                FROM stat_cache
                WHERE volume_id = %s
                """,
                (volume_id,),
            )
            return {str(r["rel_path"]): dict(r) for r in cur.fetchall()}

    def get_volume_file_counts(self) -> dict[str, int]:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT volume_id, COUNT(*) AS cnt
                FROM locations
                WHERE state = 'active'
                GROUP BY volume_id
                """
            )
            return {str(r["volume_id"]): int(r["cnt"]) for r in cur.fetchall()}

    def get_volume_cold_coverage(self, volume_id: str) -> tuple[int, int, int, int]:
        """Single-query SQL aggregation for `(total_tracked, dual, single, hot_only)`."""
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                WITH vol_shas AS (
                    SELECT DISTINCT sha256
                    FROM locations
                    WHERE volume_id = %s AND state = 'active'
                ),
                cold_counts AS (
                    SELECT l.sha256, COUNT(DISTINCT l.volume_id) AS cold_copies
                    FROM locations l
                    JOIN volumes v ON v.volume_id = l.volume_id
                    WHERE l.sha256 IN (SELECT sha256 FROM vol_shas)
                      AND l.state = 'active'
                      AND l.verified_at IS NOT NULL
                      AND v.tier = 'cold'
                      AND v.driver NOT IN ('bareos', 'bacula')
                    GROUP BY l.sha256
                )
                SELECT
                    COUNT(*) AS total_tracked,
                    COUNT(*) FILTER (WHERE COALESCE(c.cold_copies, 0) >= 2) AS dual_verified,
                    COUNT(*) FILTER (WHERE COALESCE(c.cold_copies, 0) = 1) AS single_verified,
                    COUNT(*) FILTER (WHERE COALESCE(c.cold_copies, 0) = 0) AS hot_only
                FROM vol_shas vs
                LEFT JOIN cold_counts c ON c.sha256 = vs.sha256
                """,
                (volume_id,),
            )
            row = cur.fetchone()
            if not row:
                return (0, 0, 0, 0)
            return (
                int(row["total_tracked"] or 0),
                int(row["dual_verified"] or 0),
                int(row["single_verified"] or 0),
                int(row["hot_only"] or 0),
            )

    def get_objects_bulk(self, sha256s: Sequence[str]) -> dict[str, dict[str, Any]]:
        unique = list({str(s) for s in sha256s})
        if not unique:
            return {}
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM objects WHERE sha256 = ANY(%s)", (unique,))
            return {str(r["sha256"]): dict(r) for r in cur.fetchall()}

    def list_locations_for_sha256s(
        self, sha256s: Sequence[str], *, active_only: bool = True
    ) -> dict[str, list[dict[str, Any]]]:
        unique = list({str(s) for s in sha256s})
        if not unique:
            return {}
        sql = "SELECT * FROM locations WHERE sha256 = ANY(%s)"
        if active_only:
            sql += " AND state = 'active'"
        sql += (
            " ORDER BY sha256 ASC, volume_id ASC, container_path ASC, "
            "data_offset ASC NULLS FIRST, rel_path ASC"
        )
        grouped: dict[str, list[dict[str, Any]]] = {s: [] for s in unique}
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(sql, (unique,))
            for r in cur.fetchall():
                grouped[str(r["sha256"])].append(dict(r))
        return grouped

    def list_artifacts_for_sha256s(
        self, sha256s: Sequence[str]
    ) -> dict[str, list[dict[str, Any]]]:
        unique = list({str(s) for s in sha256s})
        if not unique:
            return {}
        grouped: dict[str, list[dict[str, Any]]] = {s: [] for s in unique}
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM artifacts WHERE sha256 = ANY(%s) ORDER BY artifact_type ASC",
                (unique,),
            )
            for r in cur.fetchall():
                grouped[str(r["sha256"])].append(dict(r))
        return grouped

    def list_enrichments_for_sha256s(
        self, sha256s: Sequence[str]
    ) -> dict[str, list[dict[str, Any]]]:
        unique = list({str(s) for s in sha256s})
        if not unique:
            return {}
        grouped: dict[str, list[dict[str, Any]]] = {s: [] for s in unique}
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT * FROM enrichments
                WHERE sha256 = ANY(%s)
                ORDER BY sha256 ASC, plugin_name ASC, plugin_version DESC
                """,
                (unique,),
            )
            for r in cur.fetchall():
                grouped[str(r["sha256"])].append(dict(r))
        return grouped

    def list_embeddings_for_sha256s(
        self, sha256s: Sequence[str]
    ) -> dict[str, list[dict[str, Any]]]:
        unique = list({str(s) for s in sha256s})
        if not unique:
            return {}
        grouped: dict[str, list[dict[str, Any]]] = {s: [] for s in unique}
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT sha256, model_id, embedding::real[] AS embedding, created_at
                FROM object_embeddings
                WHERE sha256 = ANY(%s)
                ORDER BY sha256 ASC, created_at DESC
                """,
                (unique,),
            )
            for r in cur.fetchall():
                grouped[str(r["sha256"])].append(dict(r))
        return grouped

    def list_relations_for_sha256s(
        self, sha256s: Sequence[str]
    ) -> dict[str, list[dict[str, Any]]]:
        unique = list({str(s) for s in sha256s})
        if not unique:
            return {}
        wanted = set(unique)
        grouped: dict[str, list[dict[str, Any]]] = {s: [] for s in unique}
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT * FROM object_relations
                WHERE source_sha256 = ANY(%s) OR derived_sha256 = ANY(%s)
                ORDER BY created_at ASC
                """,
                (unique, unique),
            )
            for r in cur.fetchall():
                row = dict(r)
                src = str(row["source_sha256"])
                drv = str(row["derived_sha256"])
                if src in wanted:
                    grouped[src].append(row)
                if drv in wanted and drv != src:
                    grouped[drv].append(row)
        return grouped

    def get_stat_cache_with_objects(self, volume_id: str) -> dict[str, dict[str, Any]]:
        """Single JOIN preload of `stat_cache` + `objects` metadata & derived-data presence."""
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    sc.rel_path,
                    sc.inode,
                    sc.size_bytes,
                    sc.mtime_ns,
                    sc.sha256,
                    o.mime_type,
                    o.privacy_tier,
                    (
                        EXISTS (SELECT 1 FROM artifacts a WHERE a.sha256 = sc.sha256)
                        OR EXISTS (SELECT 1 FROM enrichments e WHERE e.sha256 = sc.sha256)
                        OR EXISTS (SELECT 1 FROM object_embeddings emb WHERE emb.sha256 = sc.sha256)
                    ) AS has_derived_data
                FROM stat_cache sc
                LEFT JOIN objects o ON o.sha256 = sc.sha256
                WHERE sc.volume_id = %s
                """,
                (volume_id,),
            )
            return {str(r["rel_path"]): dict(r) for r in cur.fetchall()}

    def list_objects_after(
        self, after_sha256: str | None = None, *, limit: int = 500
    ) -> list[dict[str, Any]]:
        with self.db.connection() as conn, conn.cursor() as cur:
            if after_sha256 is None:
                cur.execute(
                    "SELECT * FROM objects ORDER BY sha256 ASC LIMIT %s",
                    (limit,),
                )
            else:
                cur.execute(
                    "SELECT * FROM objects WHERE sha256 > %s ORDER BY sha256 ASC LIMIT %s",
                    (after_sha256, limit),
                )
            return [dict(r) for r in cur.fetchall()]

    def claim_jobs_batch(
        self,
        *,
        stage: int,
        plugin_names: Sequence[str] | None = None,
        limit: int = 250,
        lock_timeout_seconds: int = 300,
    ) -> list[dict[str, Any]]:
        """Atomically reap expired locks and claim up to `limit` jobs via `SKIP LOCKED`."""
        plugin_filter = list(plugin_names) if plugin_names else None
        with self.db.transaction() as conn:
            reap_expired_jobs(conn, stage=stage, plugin_names=plugin_names)
            with conn.cursor() as cur:
                cur.execute(
                    """
                    WITH candidates AS (
                        SELECT id
                        FROM jobs
                        WHERE stage = %(stage)s
                          AND status IN ('pending', 'running')
                          AND (
                              status = 'pending'
                              OR (
                                  status = 'running'
                                  AND locked_until IS NOT NULL
                                  AND locked_until < now()
                                  AND attempts < max_attempts
                              )
                          )
                          AND (
                              %(plugin_names)s::text[] IS NULL
                              OR plugin_name = ANY(%(plugin_names)s::text[])
                          )
                        ORDER BY priority DESC, id ASC
                        FOR UPDATE SKIP LOCKED
                        LIMIT %(limit)s
                    )
                    UPDATE jobs AS j
                    SET status = 'running',
                        dirty = FALSE,
                        attempts = j.attempts + 1,
                        locked_until = now() + make_interval(secs => %(lock_timeout)s),
                        updated_at = now()
                    FROM candidates AS c
                    WHERE j.id = c.id
                    RETURNING j.*
                    """,
                    {
                        "stage": stage,
                        "plugin_names": plugin_filter,
                        "limit": max(1, int(limit)),
                        "lock_timeout": lock_timeout_seconds,
                    },
                )
                return [dict(r) for r in cur.fetchall()]

    def complete_jobs_batch(
        self, job_ids: Sequence[int], *, status: str = "done"
    ) -> None:
        if status not in {"done", "skipped"}:
            raise ValueError(
                f"complete_jobs_batch status must be 'done' or 'skipped', got {status!r}"
            )
        ids = [int(i) for i in job_ids]
        if not ids:
            return
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE jobs
                SET status = CASE WHEN dirty THEN 'pending' ELSE %s END,
                    dirty = FALSE,
                    attempts = CASE WHEN dirty THEN 0 ELSE attempts END,
                    locked_until = NULL,
                    last_error = NULL,
                    updated_at = now()
                WHERE id = ANY(%s)
                """,
                (status, ids),
            )

    def enqueue_jobs_batch(
        self, entries: Sequence[tuple[str, int, str]]
    ) -> int:
        """Idempotently enqueue many `(sha256, stage, plugin_name)` jobs in deterministic order."""
        if not entries:
            return 0
        deduped = sorted(set((str(s), int(stg), str(p)) for s, stg, p in entries))
        stage3 = [(s, stg, p) for s, stg, p in deduped if stg == 3]
        other = [(s, stg, p) for s, stg, p in deduped if stg != 3]
        count = 0
        with self.db.transaction() as conn, conn.cursor() as cur:
            if other:
                cur.execute(
                    """
                    INSERT INTO jobs (sha256, stage, plugin_name)
                    SELECT * FROM UNNEST(%s::text[], %s::smallint[], %s::text[])
                    ON CONFLICT (sha256, plugin_name) DO NOTHING
                    """,
                    (
                        [x[0] for x in other],
                        [x[1] for x in other],
                        [x[2] for x in other],
                    ),
                )
                count += max(0, int(cur.rowcount or 0))
            if stage3:
                cur.execute(
                    """
                    INSERT INTO jobs (sha256, stage, plugin_name)
                    SELECT * FROM UNNEST(%s::text[], %s::smallint[], %s::text[])
                    ON CONFLICT (sha256, plugin_name) DO UPDATE SET
                        status = CASE
                            WHEN jobs.status = 'running'
                                 AND (jobs.locked_until IS NULL OR jobs.locked_until >= now())
                                THEN 'running'
                            ELSE 'pending'
                        END,
                        dirty = CASE
                            WHEN jobs.status = 'running'
                                 AND (jobs.locked_until IS NULL OR jobs.locked_until >= now())
                                THEN TRUE
                            ELSE FALSE
                        END,
                        attempts = CASE
                            WHEN jobs.status = 'running'
                                 AND (jobs.locked_until IS NULL OR jobs.locked_until >= now())
                                THEN jobs.attempts
                            ELSE 0
                        END,
                        locked_until = CASE
                            WHEN jobs.status = 'running'
                                 AND (jobs.locked_until IS NULL OR jobs.locked_until >= now())
                                THEN jobs.locked_until
                            ELSE NULL
                        END,
                        last_error = NULL,
                        updated_at = now()
                    WHERE jobs.stage = 3
                    """,
                    (
                        [x[0] for x in stage3],
                        [x[1] for x in stage3],
                        [x[2] for x in stage3],
                    ),
                )
                count += max(0, int(cur.rowcount or 0))
        return count

    def commit_job_result(
        self,
        *,
        job_id: int,
        sha256: str,
        plugin_name: str,
        plugin_version: int,
        min_allowed_tier: int,
        allow_tier0: bool = False,
        artifacts: Sequence[dict[str, Any]] = (),
        payload: dict[str, Any] | None = None,
        model_id: str | None = None,
        prompt_hash: str | None = None,
        token_usage: dict[str, Any] | None = None,
        embedding: Sequence[float] | None = None,
        embedding_model_id: str | None = None,
    ) -> tuple[bool, PrivacyTier | None]:
        """Atomically lock `objects` (`FOR SHARE`), re-verify privacy tier, persist & complete.

        Serializes against concurrent `apply_object_privacy_tier(..., FOR UPDATE)` so a mid-flight
        Tier 0 downgrade can NEVER allow stale Stage 1/2 derived data to be persisted.
        """
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT privacy_tier FROM objects WHERE sha256 = %s FOR SHARE",
                (sha256,),
            )
            row = cur.fetchone()
            if row is None:
                complete_job(conn, job_id, status="skipped")
                return False, None

            current_tier = PrivacyTier(int(row["privacy_tier"]))
            allowed = (
                allow_tier0
                if current_tier == PrivacyTier.TIER0_BLACKLIST
                else int(current_tier) >= int(min_allowed_tier)
            )
            if not allowed:
                complete_job(conn, job_id, status="skipped")
                return False, current_tier

            for art in artifacts:
                cur.execute(
                    """
                    INSERT INTO artifacts (sha256, artifact_type, rel_path, size_bytes, meta)
                    VALUES (%s, %s, %s, %s, %s)
                    ON CONFLICT (sha256, artifact_type) DO UPDATE SET
                        rel_path = EXCLUDED.rel_path,
                        size_bytes = EXCLUDED.size_bytes,
                        meta = EXCLUDED.meta,
                        created_at = now()
                    """,
                    (
                        sha256,
                        str(art["artifact_type"]),
                        str(art["rel_path"]),
                        int(art["size_bytes"]),
                        Jsonb(_strip_nul(dict(art.get("meta") or {}))),
                    ),
                )

            if payload or model_id:
                cur.execute(
                    """
                    INSERT INTO enrichments (
                        sha256, plugin_name, plugin_version,
                        model_id, prompt_hash, token_usage, payload
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (sha256, plugin_name, plugin_version) DO UPDATE SET
                        model_id = EXCLUDED.model_id,
                        prompt_hash = EXCLUDED.prompt_hash,
                        token_usage = EXCLUDED.token_usage,
                        payload = EXCLUDED.payload,
                        extracted_at = now()
                    """,
                    (
                        sha256,
                        plugin_name,
                        int(plugin_version),
                        model_id,
                        prompt_hash,
                        Jsonb(token_usage) if token_usage is not None else None,
                        Jsonb(_strip_nul(dict(payload or {}))),
                    ),
                )

            if embedding is not None and embedding_model_id:
                vec_literal = "[" + ",".join(f"{float(v):.6f}" for v in embedding) + "]"
                cur.execute(
                    """
                    INSERT INTO object_embeddings (sha256, model_id, embedding)
                    VALUES (%s, %s, %s::halfvec)
                    ON CONFLICT (sha256, model_id) DO UPDATE SET
                        embedding = EXCLUDED.embedding,
                        created_at = now()
                    """,
                    (sha256, embedding_model_id, vec_literal),
                )

            complete_job(conn, job_id, status="done")
            return True, current_tier

    def list_active_object_locations_for_compliance(self) -> list[dict[str, Any]]:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    l.sha256,
                    o.size_bytes,
                    o.privacy_tier,
                    l.rel_path,
                    l.volume_id,
                    l.verified_at,
                    v.driver,
                    v.tier,
                    v.meta AS vol_meta
                FROM locations l
                JOIN objects o ON o.sha256 = l.sha256
                JOIN volumes v ON v.volume_id = l.volume_id
                WHERE l.state = 'active'
                ORDER BY l.sha256 ASC, l.volume_id ASC
                """
            )
            return [dict(r) for r in cur.fetchall()]

    def iter_active_object_locations_for_compliance(self) -> Iterator[dict[str, Any]]:
        """Stream active object locations via a server-side cursor (O(1) RAM at 1M+ files)."""
        cursor_name = f"amber_comp_{uuid.uuid4().hex[:12]}"
        with self.db.transaction() as conn, conn.cursor(name=cursor_name) as cur:
            cur.itersize = 2000
            cur.execute(
                """
                SELECT
                    l.sha256,
                    o.size_bytes,
                    o.privacy_tier,
                    l.rel_path,
                    l.volume_id,
                    l.verified_at
                FROM locations l
                JOIN objects o ON o.sha256 = l.sha256
                WHERE l.state = 'active'
                ORDER BY l.sha256 ASC, l.volume_id ASC
                """
            )
            for row in cur:
                yield dict(row)

    def has_active_staging_locations_for_batch(self, batch_id: str) -> bool:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT EXISTS (
                    SELECT 1
                    FROM locations
                    WHERE batch_id = %s
                      AND volume_id = 'STAGING'
                      AND state = 'active'
                ) AS present
                """,
                (batch_id,),
            )
            row = cur.fetchone()
            return bool(row and row["present"])

    def get_volume_summary_stats(self, volume_id: str) -> tuple[int, int]:
        """Return `(active_file_count, active_total_bytes)` for `volume_id` in one SQL query."""
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    COUNT(*) AS file_count,
                    COALESCE(SUM(o.size_bytes), 0) AS total_bytes
                FROM locations l
                JOIN objects o ON o.sha256 = l.sha256
                WHERE l.volume_id = %s
                  AND l.state = 'active'
                """,
                (volume_id,),
            )
            row = cur.fetchone()
            if not row:
                return (0, 0)
            return (int(row["file_count"] or 0), int(row["total_bytes"] or 0))

    def find_objects_by_rel_path_and_size(
        self, pairs: Sequence[tuple[str, int]]
    ) -> dict[tuple[str, int], str]:
        """Targeted lookup `(rel_path, size_bytes) -> sha256` on non-Bareos active locations."""
        unique = sorted({(str(p), int(sz)) for p, sz in pairs if p})
        if not unique:
            return {}
        out: dict[tuple[str, int], str] = {}
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                """
                WITH req(rel_path, size_bytes) AS (
                    SELECT * FROM UNNEST(%s::text[], %s::bigint[])
                )
                SELECT l.rel_path, o.size_bytes, l.sha256
                FROM req r
                JOIN locations l
                  ON l.rel_path = r.rel_path
                 AND l.state = 'active'
                JOIN objects o
                  ON o.sha256 = l.sha256
                 AND o.size_bytes = r.size_bytes
                JOIN volumes v
                  ON v.volume_id = l.volume_id
                 AND v.driver NOT IN ('bareos', 'bacula')
                """,
                ([p for p, _ in unique], [sz for _, sz in unique]),
            )
            for r in cur.fetchall():
                out[(str(r["rel_path"]), int(r["size_bytes"]))] = str(r["sha256"])
        return out

    def list_active_locations_matching_patterns(
        self,
        volume_id: str,
        *,
        prefixes: Sequence[str] = (),
        suffixes: Sequence[str] = (),
    ) -> list[dict[str, Any]]:
        """Fetch active locations on `volume_id` matching any prefix or case-insensitive suffix."""
        clauses: list[str] = []
        params: list[Any] = [volume_id]
        for pref in prefixes:
            clauses.append("rel_path LIKE %s")
            params.append(f"{pref}%")
        for sfx in suffixes:
            clauses.append("LOWER(rel_path) LIKE %s")
            params.append(f"%{sfx.lower()}")
        if not clauses:
            return []
        where_pat = " OR ".join(clauses)
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                f"""
                SELECT * FROM locations
                WHERE volume_id = %s
                  AND state = 'active'
                  AND ({where_pat})
                """,
                params,
            )
            return [dict(r) for r in cur.fetchall()]


