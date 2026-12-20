"""Catalog repository abstraction backed by PostgreSQL (SoT) or InMemory (for offline tests).

PostgreSQL is the Single Source of Truth (Invariant 1). `PostgresCatalogStore` executes real SQL
against `migrations/001_initial_schema.sql`, while `InMemoryCatalogStore` mirrors the exact same
data model and invariants so all business logic and state machines can be thoroughly tested without
a running database instance.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from psycopg.types.json import Jsonb

from amberindex.db import (
    Database,
    PrivacyUpdateResult,
    apply_object_privacy_tier,
    claim_next_job,
    complete_job,
    enqueue_job,
    fail_job,
    register_volume,
)
from amberindex.policy import PrivacyTier


def _utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True, slots=True)
class UpsertObjectResult:
    sha256: str
    is_new: bool
    previous_tier: PrivacyTier
    effective_tier: PrivacyTier
    downgraded_to_tier0: bool
    purged_artifact_paths: tuple[str, ...] = ()


class CatalogStore(Protocol):
    """Repository protocol shared across scanner, packer, workers, projector, tape-agent & CLI."""

    # --- Volumes ---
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
    ) -> dict[str, Any]: ...

    def get_volume(self, volume_id: str) -> dict[str, Any] | None: ...

    def list_volumes(
        self, *, tier: str | None = None, pair_id: str | None = None
    ) -> list[dict[str, Any]]: ...

    def update_volume_status(self, volume_id: str, status: str) -> None: ...

    def update_volume_used_bytes(self, volume_id: str, used_bytes: int) -> None: ...

    # --- Objects & Privacy ---
    def upsert_object(
        self,
        *,
        sha256: str,
        size_bytes: int,
        mime_type: str,
        privacy_tier: int | PrivacyTier,
        purge_existing_tier0: bool = False,
    ) -> UpsertObjectResult: ...

    def get_object(self, sha256: str) -> dict[str, Any] | None: ...

    def list_objects(self) -> list[dict[str, Any]]: ...

    def get_catalog_stats(self) -> dict[str, Any]: ...

    # --- Stat Cache ---
    def get_stat_cache(self, volume_id: str, rel_path: str) -> dict[str, Any] | None: ...

    def upsert_stat_cache(
        self,
        *,
        volume_id: str,
        rel_path: str,
        inode: int,
        size_bytes: int,
        mtime_ns: int,
        sha256: str,
    ) -> None: ...

    def delete_stat_cache(self, volume_id: str, rel_path: str) -> None: ...

    def list_stat_cache_paths(self, volume_id: str) -> set[str]: ...

    # --- Locations ---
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
    ) -> dict[str, Any]: ...

    def list_locations_for_sha256(
        self, sha256: str, *, active_only: bool = False
    ) -> list[dict[str, Any]]: ...

    def list_locations_for_volume(
        self, volume_id: str, *, active_only: bool = True
    ) -> list[dict[str, Any]]: ...

    def list_locations_for_batch(
        self, batch_id: str, *, volume_id: str | None = None, active_only: bool = False
    ) -> list[dict[str, Any]]: ...

    def mark_location_state(
        self,
        *,
        volume_id: str,
        rel_path: str,
        state: str,
        container_path: str = "",
    ) -> None: ...

    def mark_staging_batch_evicted_locations(self, batch_id: str) -> int: ...

    # --- Artifacts ---
    def upsert_artifact(
        self,
        *,
        sha256: str,
        artifact_type: str,
        rel_path: str,
        size_bytes: int,
        meta: dict[str, Any] | None = None,
    ) -> None: ...

    def list_artifacts(self, sha256: str) -> list[dict[str, Any]]: ...

    # --- Enrichments ---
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
    ) -> None: ...

    def list_enrichments(self, sha256: str) -> list[dict[str, Any]]: ...

    # --- Embeddings ---
    def upsert_embedding(
        self,
        *,
        sha256: str,
        model_id: str,
        embedding: Sequence[float],
    ) -> None: ...

    def list_embeddings(self, sha256: str) -> list[dict[str, Any]]: ...

    # --- Object Relations ---
    def upsert_relation(
        self,
        *,
        source_sha256: str,
        derived_sha256: str,
        relation_type: str,
        params: dict[str, Any] | None = None,
    ) -> None: ...

    def list_relations(self, sha256: str) -> list[dict[str, Any]]: ...

    # --- Jobs ---
    def enqueue_job(
        self,
        *,
        sha256: str,
        stage: int,
        plugin_name: str,
        priority: int = 0,
        max_attempts: int = 3,
    ) -> int | None: ...

    def claim_next_job(
        self,
        *,
        stage: int,
        plugin_names: Sequence[str] | None = None,
        lock_timeout_seconds: int = 300,
    ) -> dict[str, Any] | None: ...

    def complete_job(self, job_id: int, *, status: str = "done") -> None: ...

    def fail_job(self, job_id: int, error_message: str) -> str: ...

    def list_jobs(
        self, *, sha256: str | None = None, stage: int | None = None
    ) -> list[dict[str, Any]]: ...

    def count_jobs_by_stage_and_status(self) -> dict[tuple[int, str], int]: ...

    def has_incomplete_stage1_jobs_for_sha256(self, sha256: str) -> bool: ...

    def has_incomplete_stage1_jobs_for_batch(self, batch_id: str) -> bool: ...

    # --- Staging Batches & Dual-Copy Lock ---
    def create_staging_batch(
        self,
        *,
        batch_id: str,
        pair_id: str,
        total_bytes: int = 0,
        stage1_done: bool = False,
    ) -> dict[str, Any]: ...

    def get_staging_batch(self, batch_id: str) -> dict[str, Any] | None: ...

    def list_staging_batches(
        self,
        *,
        pair_id: str | None = None,
        unevicted_only: bool = False,
    ) -> list[dict[str, Any]]: ...

    def mark_batch_stage1_done(self, batch_id: str, done: bool = True) -> None: ...

    def record_batch_copy_verified(
        self,
        *,
        batch_id: str,
        copy_slot: str,
        volume_id: str,
        verified_at: datetime | None = None,
    ) -> None: ...

    def count_under_replicated_files_in_batch(self, batch_id: str) -> int: ...

    def mark_batch_evicted(
        self, batch_id: str, evicted_at: datetime | None = None
    ) -> None: ...

    # --- Manifest Export Slice ---
    def export_volume_catalog_slice(self, volume_id: str) -> dict[str, list[dict[str, Any]]]: ...


class PostgresCatalogStore:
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
                (sha256, artifact_type, rel_path, size_bytes, Jsonb(meta or {})),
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
                    Jsonb(payload),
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


class InMemoryCatalogStore:
    """In-memory `CatalogStore` enforcing identical PostgreSQL schema & AmberIndex invariants."""

    def __init__(self) -> None:
        self.volumes: dict[str, dict[str, Any]] = {}
        self.objects: dict[str, dict[str, Any]] = {}
        self.locations: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.stat_cache: dict[tuple[str, str], dict[str, Any]] = {}
        self.artifacts: dict[tuple[str, str], dict[str, Any]] = {}
        self.enrichments: dict[tuple[str, str, int], dict[str, Any]] = {}
        self.embeddings: dict[tuple[str, str], dict[str, Any]] = {}
        self.relations: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.jobs: dict[int, dict[str, Any]] = {}
        self._job_keys: dict[tuple[str, str], int] = {}
        self.staging_batches: dict[str, dict[str, Any]] = {}
        self._loc_seq = 0
        self._job_seq = 0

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
        if driver not in {"posix", "ltfs", "bacula"}:
            raise ValueError(f"Invalid driver: {driver}")
        if tier not in {"hot", "staging", "cold"}:
            raise ValueError(f"Invalid tier: {tier}")
        if status not in {"online", "open", "sealed", "offline", "retired"}:
            raise ValueError(f"Invalid status: {status}")

        now = _utcnow()
        existing = self.volumes.get(volume_id)
        if existing is None:
            row = {
                "volume_id": volume_id,
                "pair_id": pair_id,
                "driver": driver,
                "tier": tier,
                "status": status,
                "capacity_bytes": capacity_bytes,
                "used_bytes": 0,
                "encryption_kad": encryption_kad,
                "meta": dict(meta or {}),
                "created_at": now,
                "updated_at": now,
            }
            self.volumes[volume_id] = row
            return dict(row)

        if pair_id is not None:
            existing["pair_id"] = pair_id
        existing["status"] = status
        if capacity_bytes is not None:
            existing["capacity_bytes"] = capacity_bytes
        if encryption_kad is not None:
            existing["encryption_kad"] = encryption_kad
        if meta:
            existing["meta"] = {**existing["meta"], **meta}
        existing["updated_at"] = now
        return dict(existing)

    def get_volume(self, volume_id: str) -> dict[str, Any] | None:
        row = self.volumes.get(volume_id)
        return dict(row) if row is not None else None

    def list_volumes(
        self, *, tier: str | None = None, pair_id: str | None = None
    ) -> list[dict[str, Any]]:
        rows = [
            dict(v)
            for v in self.volumes.values()
            if (tier is None or v["tier"] == tier) and (pair_id is None or v["pair_id"] == pair_id)
        ]
        return sorted(rows, key=lambda r: r["volume_id"])

    def update_volume_status(self, volume_id: str, status: str) -> None:
        if volume_id not in self.volumes:
            raise KeyError(f"Volume not found: {volume_id}")
        self.volumes[volume_id]["status"] = status
        self.volumes[volume_id]["updated_at"] = _utcnow()

    def update_volume_used_bytes(self, volume_id: str, used_bytes: int) -> None:
        if volume_id not in self.volumes:
            raise KeyError(f"Volume not found: {volume_id}")
        self.volumes[volume_id]["used_bytes"] = used_bytes
        self.volumes[volume_id]["updated_at"] = _utcnow()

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
        existing = self.objects.get(sha256)
        if existing is None:
            self.objects[sha256] = {
                "sha256": sha256,
                "size_bytes": size_bytes,
                "mime_type": mime_type,
                "privacy_tier": int(tier),
                "first_seen_at": _utcnow(),
            }
            return UpsertObjectResult(
                sha256=sha256,
                is_new=True,
                previous_tier=tier,
                effective_tier=tier,
                downgraded_to_tier0=False,
            )

        previous_tier = PrivacyTier(existing["privacy_tier"])
        effective_tier = PrivacyTier(min(int(previous_tier), int(tier)))
        existing["privacy_tier"] = int(effective_tier)

        did_downgrade = (
            effective_tier == PrivacyTier.TIER0_BLACKLIST
            and previous_tier != PrivacyTier.TIER0_BLACKLIST
        )
        should_purge = did_downgrade or (
            purge_existing_tier0 and effective_tier == PrivacyTier.TIER0_BLACKLIST
        )

        purged_paths: list[str] = []
        if should_purge:
            for key in [k for k in self.artifacts if k[0] == sha256]:
                purged_paths.append(str(self.artifacts.pop(key)["rel_path"]))
            for key in [k for k in self.enrichments if k[0] == sha256]:
                self.enrichments.pop(key)
            for key in [k for k in self.embeddings if k[0] == sha256]:
                self.embeddings.pop(key)
            for job in self.jobs.values():
                if (
                    job["sha256"] == sha256
                    and job["stage"] in (1, 2)
                    and job["status"] in ("pending", "running")
                ):
                    job["status"] = "skipped"
                    job["locked_until"] = None
                    job["updated_at"] = _utcnow()

        return UpsertObjectResult(
            sha256=sha256,
            is_new=False,
            previous_tier=previous_tier,
            effective_tier=effective_tier,
            downgraded_to_tier0=did_downgrade,
            purged_artifact_paths=tuple(purged_paths),
        )

    def get_object(self, sha256: str) -> dict[str, Any] | None:
        row = self.objects.get(sha256)
        return dict(row) if row is not None else None

    def list_objects(self) -> list[dict[str, Any]]:
        return sorted(
            (dict(o) for o in self.objects.values()),
            key=lambda o: (o["first_seen_at"], o["sha256"]),
        )

    def get_catalog_stats(self) -> dict[str, Any]:
        tier_counts = {"tier0": 0, "tier1": 0, "tier2": 0}
        total_bytes = 0
        for obj in self.objects.values():
            total_bytes += int(obj["size_bytes"])
            t = int(obj["privacy_tier"])
            if t == 0:
                tier_counts["tier0"] += 1
            elif t == 1:
                tier_counts["tier1"] += 1
            else:
                tier_counts["tier2"] += 1
        return {
            "total_objects": len(self.objects),
            "total_unique_bytes": total_bytes,
            "privacy_tiers": tier_counts,
        }

    def get_stat_cache(self, volume_id: str, rel_path: str) -> dict[str, Any] | None:
        row = self.stat_cache.get((volume_id, rel_path))
        return dict(row) if row is not None else None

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
        self.stat_cache[(volume_id, rel_path)] = {
            "volume_id": volume_id,
            "rel_path": rel_path,
            "inode": inode,
            "size_bytes": size_bytes,
            "mtime_ns": mtime_ns,
            "sha256": sha256,
            "last_seen_at": _utcnow(),
        }

    def delete_stat_cache(self, volume_id: str, rel_path: str) -> None:
        self.stat_cache.pop((volume_id, rel_path), None)

    def list_stat_cache_paths(self, volume_id: str) -> set[str]:
        return {rp for (vol, rp) in self.stat_cache if vol == volume_id}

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
        if sha256 not in self.objects:
            raise KeyError(f"Foreign key violation: object {sha256} does not exist")
        if volume_id not in self.volumes:
            raise KeyError(f"Foreign key violation: volume {volume_id} does not exist")

        key = (volume_id, container_path, rel_path)
        now = _utcnow()
        existing = self.locations.get(key)
        if existing is None:
            self._loc_seq += 1
            row = {
                "id": self._loc_seq,
                "sha256": sha256,
                "volume_id": volume_id,
                "container_path": container_path,
                "rel_path": rel_path,
                "data_offset": data_offset,
                "data_size": data_size,
                "codec": codec,
                "mtime": mtime,
                "batch_id": batch_id,
                "verified_at": verified_at,
                "state": state,
                "created_at": now,
                "updated_at": now,
            }
            self.locations[key] = row
            return dict(row)

        existing["sha256"] = sha256
        if data_offset is not None:
            existing["data_offset"] = data_offset
        if data_size is not None:
            existing["data_size"] = data_size
        existing["codec"] = codec
        if mtime is not None:
            existing["mtime"] = mtime
        if batch_id is not None:
            existing["batch_id"] = batch_id
        if verified_at is not None:
            existing["verified_at"] = verified_at
        existing["state"] = state
        existing["updated_at"] = now
        return dict(existing)

    def _loc_sort_key(self, loc: dict[str, Any]) -> tuple[Any, ...]:
        offset = loc["data_offset"]
        return (
            loc["volume_id"],
            loc["container_path"],
            -1 if offset is None else offset,
            loc["rel_path"],
        )

    def list_locations_for_sha256(
        self, sha256: str, *, active_only: bool = False
    ) -> list[dict[str, Any]]:
        rows = [
            dict(loc)
            for loc in self.locations.values()
            if loc["sha256"] == sha256 and (not active_only or loc["state"] == "active")
        ]
        return sorted(rows, key=self._loc_sort_key)

    def list_locations_for_volume(
        self, volume_id: str, *, active_only: bool = True
    ) -> list[dict[str, Any]]:
        rows = [
            dict(loc)
            for loc in self.locations.values()
            if loc["volume_id"] == volume_id and (not active_only or loc["state"] == "active")
        ]
        return sorted(rows, key=self._loc_sort_key)

    def list_locations_for_batch(
        self, batch_id: str, *, volume_id: str | None = None, active_only: bool = False
    ) -> list[dict[str, Any]]:
        rows = [
            dict(loc)
            for loc in self.locations.values()
            if loc["batch_id"] == batch_id
            and (volume_id is None or loc["volume_id"] == volume_id)
            and (not active_only or loc["state"] == "active")
        ]
        return sorted(rows, key=self._loc_sort_key)

    def mark_location_state(
        self,
        *,
        volume_id: str,
        rel_path: str,
        state: str,
        container_path: str = "",
    ) -> None:
        loc = self.locations.get((volume_id, container_path, rel_path))
        if loc is not None:
            loc["state"] = state
            loc["updated_at"] = _utcnow()

    def mark_staging_batch_evicted_locations(self, batch_id: str) -> int:
        count = 0
        for loc in self.locations.values():
            vol = self.volumes.get(loc["volume_id"])
            if (
                vol is not None
                and vol["tier"] == "staging"
                and loc["batch_id"] == batch_id
                and loc["state"] == "active"
            ):
                loc["state"] = "evicted"
                loc["updated_at"] = _utcnow()
                count += 1
        return count

    def upsert_artifact(
        self,
        *,
        sha256: str,
        artifact_type: str,
        rel_path: str,
        size_bytes: int,
        meta: dict[str, Any] | None = None,
    ) -> None:
        self.artifacts[(sha256, artifact_type)] = {
            "sha256": sha256,
            "artifact_type": artifact_type,
            "rel_path": rel_path,
            "size_bytes": size_bytes,
            "meta": dict(meta or {}),
            "created_at": _utcnow(),
        }

    def list_artifacts(self, sha256: str) -> list[dict[str, Any]]:
        return sorted(
            (dict(a) for (s, _), a in self.artifacts.items() if s == sha256),
            key=lambda a: a["artifact_type"],
        )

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
        self.enrichments[(sha256, plugin_name, plugin_version)] = {
            "sha256": sha256,
            "plugin_name": plugin_name,
            "plugin_version": plugin_version,
            "model_id": model_id,
            "prompt_hash": prompt_hash,
            "token_usage": dict(token_usage) if token_usage is not None else None,
            "payload": dict(payload),
            "extracted_at": _utcnow(),
        }

    def list_enrichments(self, sha256: str) -> list[dict[str, Any]]:
        return sorted(
            (dict(e) for (s, _, _), e in self.enrichments.items() if s == sha256),
            key=lambda e: (e["plugin_name"], -int(e["plugin_version"])),
        )

    def upsert_embedding(
        self,
        *,
        sha256: str,
        model_id: str,
        embedding: Sequence[float],
    ) -> None:
        self.embeddings[(sha256, model_id)] = {
            "sha256": sha256,
            "model_id": model_id,
            "embedding": [float(x) for x in embedding],
            "created_at": _utcnow(),
        }

    def list_embeddings(self, sha256: str) -> list[dict[str, Any]]:
        return sorted(
            (dict(e) for (s, _), e in self.embeddings.items() if s == sha256),
            key=lambda e: e["created_at"],
            reverse=True,
        )

    def upsert_relation(
        self,
        *,
        source_sha256: str,
        derived_sha256: str,
        relation_type: str,
        params: dict[str, Any] | None = None,
    ) -> None:
        self.relations[(source_sha256, derived_sha256, relation_type)] = {
            "source_sha256": source_sha256,
            "derived_sha256": derived_sha256,
            "relation_type": relation_type,
            "params": dict(params or {}),
            "created_at": _utcnow(),
        }

    def list_relations(self, sha256: str) -> list[dict[str, Any]]:
        return sorted(
            (
                dict(r)
                for r in self.relations.values()
                if r["source_sha256"] == sha256 or r["derived_sha256"] == sha256
            ),
            key=lambda r: r["created_at"],
        )

    def enqueue_job(
        self,
        *,
        sha256: str,
        stage: int,
        plugin_name: str,
        priority: int = 0,
        max_attempts: int = 3,
    ) -> int | None:
        key = (sha256, plugin_name)
        if key in self._job_keys:
            existing = self.jobs[self._job_keys[key]]
            if stage == 3 and existing["stage"] == 3 and existing["status"] != "running":
                existing["status"] = "pending"
                existing["attempts"] = 0
                existing["locked_until"] = None
                existing["last_error"] = None
                existing["updated_at"] = _utcnow()
                return int(existing["id"])
            return None
        self._job_seq += 1
        now = _utcnow()
        self.jobs[self._job_seq] = {
            "id": self._job_seq,
            "sha256": sha256,
            "stage": stage,
            "plugin_name": plugin_name,
            "priority": priority,
            "status": "pending",
            "attempts": 0,
            "max_attempts": max_attempts,
            "locked_until": None,
            "last_error": None,
            "created_at": now,
            "updated_at": now,
        }
        self._job_keys[key] = self._job_seq
        return self._job_seq

    def claim_next_job(
        self,
        *,
        stage: int,
        plugin_names: Sequence[str] | None = None,
        lock_timeout_seconds: int = 300,
    ) -> dict[str, Any] | None:
        now = _utcnow()
        allowed = set(plugin_names) if plugin_names else None
        candidates = [
            j
            for j in self.jobs.values()
            if j["stage"] == stage
            and (
                j["status"] == "pending"
                or (
                    j["status"] == "running"
                    and j["locked_until"] is not None
                    and j["locked_until"] < now
                    and j["attempts"] < j["max_attempts"]
                )
            )
            and (allowed is None or j["plugin_name"] in allowed)
        ]
        if not candidates:
            return None
        chosen = sorted(candidates, key=lambda j: (-j["priority"], j["id"]))[0]
        chosen["status"] = "running"
        chosen["attempts"] += 1
        chosen["locked_until"] = now + timedelta(seconds=lock_timeout_seconds)
        chosen["updated_at"] = now
        return dict(chosen)

    def complete_job(self, job_id: int, *, status: str = "done") -> None:
        if status not in {"done", "skipped"}:
            raise ValueError(f"Invalid completion status: {status}")
        job = self.jobs[job_id]
        job["status"] = status
        job["locked_until"] = None
        job["last_error"] = None
        job["updated_at"] = _utcnow()

    def fail_job(self, job_id: int, error_message: str) -> str:
        job = self.jobs[job_id]
        job["status"] = "pending" if job["attempts"] < job["max_attempts"] else "failed"
        job["locked_until"] = None
        job["last_error"] = error_message[:4000]
        job["updated_at"] = _utcnow()
        return str(job["status"])

    def list_jobs(
        self, *, sha256: str | None = None, stage: int | None = None
    ) -> list[dict[str, Any]]:
        rows = [
            dict(j)
            for j in self.jobs.values()
            if (sha256 is None or j["sha256"] == sha256)
            and (stage is None or j["stage"] == stage)
        ]
        return sorted(rows, key=lambda j: j["id"])

    def count_jobs_by_stage_and_status(self) -> dict[tuple[int, str], int]:
        counts: dict[tuple[int, str], int] = {}
        for j in self.jobs.values():
            key = (int(j["stage"]), str(j["status"]))
            counts[key] = counts.get(key, 0) + 1
        return counts

    def has_incomplete_stage1_jobs_for_sha256(self, sha256: str) -> bool:
        return any(
            j["sha256"] == sha256 and j["stage"] == 1 and j["status"] in ("pending", "running")
            for j in self.jobs.values()
        )

    def has_incomplete_stage1_jobs_for_batch(self, batch_id: str) -> bool:
        batch_shas = {
            loc["sha256"] for loc in self.locations.values() if loc["batch_id"] == batch_id
        }
        return any(
            j["sha256"] in batch_shas
            and j["stage"] == 1
            and j["status"] in ("pending", "running")
            for j in self.jobs.values()
        )

    def create_staging_batch(
        self,
        *,
        batch_id: str,
        pair_id: str,
        total_bytes: int = 0,
        stage1_done: bool = False,
    ) -> dict[str, Any]:
        existing = self.staging_batches.get(batch_id)
        if existing is None:
            row = {
                "batch_id": batch_id,
                "pair_id": pair_id,
                "stage1_done": stage1_done,
                "copy_a_volume": None,
                "copy_a_verified": None,
                "copy_b_volume": None,
                "copy_b_verified": None,
                "evicted_at": None,
                "total_bytes": total_bytes,
                "created_at": _utcnow(),
            }
            self.staging_batches[batch_id] = row
            return dict(row)
        existing["total_bytes"] = total_bytes
        existing["stage1_done"] = stage1_done
        return dict(existing)

    def get_staging_batch(self, batch_id: str) -> dict[str, Any] | None:
        row = self.staging_batches.get(batch_id)
        return dict(row) if row is not None else None

    def list_staging_batches(
        self,
        *,
        pair_id: str | None = None,
        unevicted_only: bool = False,
    ) -> list[dict[str, Any]]:
        rows = [
            dict(b)
            for b in self.staging_batches.values()
            if (pair_id is None or b["pair_id"] == pair_id)
            and (not unevicted_only or b["evicted_at"] is None)
        ]
        return sorted(rows, key=lambda b: (b["created_at"], b["batch_id"]))

    def mark_batch_stage1_done(self, batch_id: str, done: bool = True) -> None:
        self.staging_batches[batch_id]["stage1_done"] = done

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
        batch = self.staging_batches[batch_id]
        if slot == "A":
            batch["copy_a_volume"] = volume_id
            batch["copy_a_verified"] = ts
        elif slot == "B":
            batch["copy_b_volume"] = volume_id
            batch["copy_b_verified"] = ts
        else:
            raise ValueError(f"copy_slot must be 'A' or 'B', got {copy_slot!r}")

    def count_under_replicated_files_in_batch(self, batch_id: str) -> int:
        batch_shas = {
            loc["sha256"] for loc in self.locations.values() if loc["batch_id"] == batch_id
        }
        under = 0
        for sha in batch_shas:
            cold_vols: set[str] = set()
            for loc in self.locations.values():
                if (
                    loc["sha256"] == sha
                    and loc["state"] == "active"
                    and loc["verified_at"] is not None
                ):
                    vol = self.volumes.get(loc["volume_id"])
                    if vol is not None and vol["tier"] == "cold":
                        cold_vols.add(loc["volume_id"])
            if len(cold_vols) < 2:
                under += 1
        return under

    def mark_batch_evicted(
        self, batch_id: str, evicted_at: datetime | None = None
    ) -> None:
        self.staging_batches[batch_id]["evicted_at"] = evicted_at or _utcnow()

    def export_volume_catalog_slice(self, volume_id: str) -> dict[str, list[dict[str, Any]]]:
        locs = self.list_locations_for_volume(volume_id, active_only=True)
        sha_set = {str(loc["sha256"]) for loc in locs}
        if not sha_set:
            return {"objects": [], "locations": [], "enrichments": [], "object_relations": []}

        objs = sorted(
            (dict(self.objects[s]) for s in sha_set if s in self.objects),
            key=lambda o: o["sha256"],
        )
        enrs = sorted(
            (
                dict(e)
                for (s, _, _), e in self.enrichments.items()
                if s in sha_set and int(self.objects[s]["privacy_tier"]) > 0
            ),
            key=lambda e: (e["sha256"], e["plugin_name"], -int(e["plugin_version"])),
        )
        rels = sorted(
            (
                dict(r)
                for r in self.relations.values()
                if r["source_sha256"] in sha_set or r["derived_sha256"] in sha_set
            ),
            key=lambda r: (r["source_sha256"], r["derived_sha256"]),
        )
        return {
            "objects": objs,
            "locations": locs,
            "enrichments": enrs,
            "object_relations": rels,
        }
