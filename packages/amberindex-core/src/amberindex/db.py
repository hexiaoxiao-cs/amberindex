"""PostgreSQL connection pool, migration runner, SKIP LOCKED job helpers, and SoT utilities."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psycopg
from psycopg.conninfo import make_conninfo
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

from amberindex.config import DatabaseConfig
from amberindex.policy import PrivacyTier


@dataclass(frozen=True, slots=True)
class PrivacyUpdateResult:
    """Outcome of applying a candidate privacy tier to an existing object in PostgreSQL."""

    sha256: str
    previous_tier: PrivacyTier
    effective_tier: PrivacyTier
    downgraded_to_tier0: bool
    purged_artifact_paths: tuple[str, ...] = ()


def default_migrations_dir() -> Path:
    """Locate the `migrations/` directory across workspace, repo, or installed layouts."""
    here = Path(__file__).resolve()
    candidates = [
        *(parent / "migrations" for parent in here.parents[:6]),
        Path.cwd() / "migrations",
        Path("/opt/amberindex/migrations"),
    ]
    for candidate in candidates:
        if candidate.is_dir() and any(candidate.glob("*.sql")):
            return candidate
    return here.parents[4] / "migrations" if len(here.parents) > 4 else Path.cwd() / "migrations"


class Database:
    """Thin wrapper around `psycopg_pool.ConnectionPool` for AmberIndex PostgreSQL SoT."""

    def __init__(
        self,
        dsn: str,
        *,
        min_size: int = 2,
        max_size: int = 10,
        open_pool: bool = True,
    ) -> None:
        self.dsn = dsn
        self._pool = ConnectionPool(
            conninfo=dsn,
            min_size=min_size,
            max_size=max_size,
            kwargs={"row_factory": dict_row},
            open=open_pool,
        )

    @classmethod
    def from_config(cls, config: DatabaseConfig, *, open_pool: bool = True) -> Database:
        conninfo = config.dsn
        ssl_kwargs: dict[str, str] = {}
        if config.ssl_mode:
            ssl_kwargs["sslmode"] = config.ssl_mode
        if config.ssl_root_cert is not None:
            ssl_kwargs["sslrootcert"] = str(config.ssl_root_cert)
        if config.ssl_cert is not None:
            ssl_kwargs["sslcert"] = str(config.ssl_cert)
        if config.ssl_key is not None:
            if config.ssl_key.exists():
                mode = config.ssl_key.stat().st_mode & 0o777
                if mode & 0o077:
                    raise PermissionError(
                        f"database.ssl_key {config.ssl_key} has overly broad permissions "
                        f"({oct(mode)}); run `chmod 0600`."
                    )
            ssl_kwargs["sslkey"] = str(config.ssl_key)
        if ssl_kwargs:
            conninfo = make_conninfo(conninfo, **ssl_kwargs)
        return cls(
            dsn=conninfo,
            min_size=config.pool_min_size,
            max_size=config.pool_max_size,
            open_pool=open_pool,
        )

    def open(self) -> None:
        self._pool.open(wait=True)

    def close(self) -> None:
        self._pool.close()

    def __enter__(self) -> Database:
        self.open()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    @contextmanager
    def connection(self) -> Iterator[psycopg.Connection[dict[str, Any]]]:
        with self._pool.connection() as conn:
            yield conn

    @contextmanager
    def transaction(self) -> Iterator[psycopg.Connection[dict[str, Any]]]:
        with self._pool.connection() as conn, conn.transaction():
            yield conn

    def health_check(self) -> bool:
        with self.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT 1 AS ok")
            row = cur.fetchone()
            return bool(row and row["ok"] == 1)

    def apply_migrations(self, migrations_dir: str | Path | None = None) -> list[str]:
        """Apply all unapplied numbered `*.sql` migrations idempotently."""
        mig_path = Path(migrations_dir) if migrations_dir is not None else default_migrations_dir()
        if not mig_path.is_dir():
            raise FileNotFoundError(f"Migrations directory not found: {mig_path}")

        sql_files = sorted(mig_path.glob("*.sql"))
        applied_now: list[str] = []

        with self.connection() as conn:
            with conn.transaction(), conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                        version     TEXT PRIMARY KEY,
                        applied_at  TIMESTAMPTZ NOT NULL DEFAULT now()
                    )
                    """
                )
                cur.execute("SELECT version FROM schema_migrations")
                already_applied = {row["version"] for row in cur.fetchall()}

            for sql_file in sql_files:
                if sql_file.name in already_applied:
                    continue
                sql_text = sql_file.read_text(encoding="utf-8")
                with conn.transaction(), conn.cursor() as cur:
                    cur.execute(sql_text)
                    cur.execute(
                        """
                        INSERT INTO schema_migrations (version)
                        VALUES (%s)
                        ON CONFLICT (version) DO NOTHING
                        """,
                        (sql_file.name,),
                    )
                applied_now.append(sql_file.name)

        return applied_now


def register_volume(
    conn: psycopg.Connection[dict[str, Any]],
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
    """Idempotently register or update a storage volume in `volumes`."""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO volumes (
                volume_id, pair_id, driver, tier, status,
                capacity_bytes, encryption_kad, meta
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (volume_id) DO UPDATE SET
                pair_id = COALESCE(EXCLUDED.pair_id, volumes.pair_id),
                status = EXCLUDED.status,
                capacity_bytes = COALESCE(EXCLUDED.capacity_bytes, volumes.capacity_bytes),
                encryption_kad = COALESCE(EXCLUDED.encryption_kad, volumes.encryption_kad),
                meta = volumes.meta || EXCLUDED.meta,
                updated_at = now()
            RETURNING *
            """,
            (
                volume_id,
                pair_id,
                driver,
                tier,
                status,
                capacity_bytes,
                encryption_kad,
                Jsonb(meta or {}),
            ),
        )
        row = cur.fetchone()
        assert row is not None
        return row


def enqueue_job(
    conn: psycopg.Connection[dict[str, Any]],
    *,
    sha256: str,
    stage: int,
    plugin_name: str,
    priority: int = 0,
    max_attempts: int = 3,
) -> int | None:
    """Enqueue a DAG job idempotently.

    - Stage 1 & 2 jobs are strictly deduplicated (`DO NOTHING` on conflict) so moves/renames
      never re-trigger deterministic or AI extractors.
    - Stage 3 (`projector`) jobs reset finished rows back to `pending` so Meilisearch always
      reflects newly completed enrichments, embeddings, or location changes.
    """
    with conn.cursor() as cur:
        if stage == 3:
            cur.execute(
                """
                INSERT INTO jobs (sha256, stage, plugin_name, priority, max_attempts)
                VALUES (%s, %s, %s, %s, %s)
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
                RETURNING id
                """,
                (sha256, stage, plugin_name, priority, max_attempts),
            )
        else:
            cur.execute(
                """
                INSERT INTO jobs (sha256, stage, plugin_name, priority, max_attempts)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (sha256, plugin_name) DO NOTHING
                RETURNING id
                """,
                (sha256, stage, plugin_name, priority, max_attempts),
            )
        row = cur.fetchone()
        return int(row["id"]) if row is not None else None


def reap_expired_jobs(
    conn: psycopg.Connection[dict[str, Any]],
    *,
    stage: int,
    plugin_names: Sequence[str] | None = None,
) -> int:
    """Reap expired `running` jobs whose `attempts >= max_attempts` so locks never deadlock."""
    plugin_filter = list(plugin_names) if plugin_names else None
    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE jobs
            SET status = CASE WHEN dirty THEN 'pending' ELSE 'failed' END,
                dirty = FALSE,
                attempts = CASE WHEN dirty THEN 0 ELSE attempts END,
                locked_until = NULL,
                last_error = COALESCE(last_error, 'Worker lease expired after max_attempts'),
                updated_at = now()
            WHERE stage = %(stage)s
              AND status IN ('pending', 'running')
              AND status = 'running'
              AND locked_until IS NOT NULL
              AND locked_until < now()
              AND attempts >= max_attempts
              AND (
                  %(plugin_names)s::text[] IS NULL
                  OR plugin_name = ANY(%(plugin_names)s::text[])
              )
            """,
            {"stage": stage, "plugin_names": plugin_filter},
        )
        return int(cur.rowcount or 0)


def claim_next_job(
    conn: psycopg.Connection[dict[str, Any]],
    *,
    stage: int,
    plugin_names: Sequence[str] | None = None,
    lock_timeout_seconds: int = 300,
) -> dict[str, Any] | None:
    """Atomically claim the next runnable job for `stage` using `FOR UPDATE SKIP LOCKED`.

    Reaps expired max-attempt locks to `failed` (or `pending` if dirty) and reclaims
    expired `running` locks whose `attempts < max_attempts` automatically.
    """
    reap_expired_jobs(conn, stage=stage, plugin_names=plugin_names)
    plugin_filter = list(plugin_names) if plugin_names else None
    with conn.cursor() as cur:
        cur.execute(
            """
            WITH candidate AS (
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
                LIMIT 1
            )
            UPDATE jobs AS j
            SET status = 'running',
                dirty = FALSE,
                attempts = j.attempts + 1,
                locked_until = now() + make_interval(secs => %(lock_timeout)s),
                updated_at = now()
            FROM candidate AS c
            WHERE j.id = c.id
            RETURNING j.*
            """,
            {
                "stage": stage,
                "plugin_names": plugin_filter,
                "lock_timeout": lock_timeout_seconds,
            },
        )
        return cur.fetchone()


def complete_job(
    conn: psycopg.Connection[dict[str, Any]],
    job_id: int,
    *,
    status: str = "done",
) -> None:
    """Mark a claimed job completed (`done` or `skipped`), or requeue if marked `dirty`."""
    if status not in {"done", "skipped"}:
        raise ValueError(f"complete_job status must be 'done' or 'skipped', got {status!r}")
    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE jobs
            SET status = CASE WHEN dirty THEN 'pending' ELSE %s END,
                dirty = FALSE,
                attempts = CASE WHEN dirty THEN 0 ELSE attempts END,
                locked_until = NULL,
                last_error = NULL,
                updated_at = now()
            WHERE id = %s
            """,
            (status, job_id),
        )


def fail_job(
    conn: psycopg.Connection[dict[str, Any]],
    job_id: int,
    error_message: str,
) -> str:
    """Record a job failure; requeues as `pending` if attempts remain or `dirty`, else `failed`."""
    with conn.cursor() as cur:
        cur.execute(
            """
            UPDATE jobs
            SET status = CASE
                    WHEN dirty OR attempts < max_attempts THEN 'pending'
                    ELSE 'failed'
                END,
                dirty = FALSE,
                attempts = CASE WHEN dirty THEN 0 ELSE attempts END,
                locked_until = NULL,
                last_error = %s,
                updated_at = now()
            WHERE id = %s
            RETURNING status
            """,
            (error_message[:4000], job_id),
        )
        row = cur.fetchone()
        if row is None:
            raise KeyError(f"Job id={job_id} not found.")
        return str(row["status"])


def apply_object_privacy_tier(
    conn: psycopg.Connection[dict[str, Any]],
    *,
    sha256: str,
    candidate_tier: int | PrivacyTier,
    purge_existing_tier0: bool = False,
) -> PrivacyUpdateResult:
    """Apply `min(existing_tier, candidate_tier)` to an object in PostgreSQL.

    When an object transitions down from Tier 1/2 to Tier 0 (or when `purge_existing_tier0=True`
    under strict local lockdown), immediately purges all rows in `artifacts`, `enrichments`, and
    `object_embeddings`, and marks pending/running Stage 1 & Stage 2 jobs as `skipped`.
    Re-scanning an already-Tier-0 object when `purge_existing_tier0=False` preserves local
    enrichments/artifacts created under `privacy.allow_sensitive_on_local=True`.
    """
    target_tier = PrivacyTier(candidate_tier)
    with conn.cursor() as cur:
        cur.execute(
            "SELECT privacy_tier FROM objects WHERE sha256 = %s FOR UPDATE",
            (sha256,),
        )
        row = cur.fetchone()
        if row is None:
            raise KeyError(f"Object sha256={sha256} not found.")

        previous_tier = PrivacyTier(row["privacy_tier"])
        effective_tier = PrivacyTier(min(int(previous_tier), int(target_tier)))

        if effective_tier != previous_tier:
            cur.execute(
                "UPDATE objects SET privacy_tier = %s WHERE sha256 = %s",
                (int(effective_tier), sha256),
            )

        purged_paths: list[str] = []
        did_downgrade = (
            effective_tier == PrivacyTier.TIER0_BLACKLIST
            and previous_tier != PrivacyTier.TIER0_BLACKLIST
        )
        should_purge = did_downgrade or (
            purge_existing_tier0 and effective_tier == PrivacyTier.TIER0_BLACKLIST
        )

        if should_purge:
            cur.execute(
                "DELETE FROM artifacts WHERE sha256 = %s RETURNING rel_path",
                (sha256,),
            )
            purged_paths = [str(r["rel_path"]) for r in cur.fetchall()]
            cur.execute("DELETE FROM enrichments WHERE sha256 = %s", (sha256,))
            cur.execute("DELETE FROM object_embeddings WHERE sha256 = %s", (sha256,))
            cur.execute(
                """
                UPDATE jobs
                SET status = 'skipped',
                    locked_until = NULL,
                    updated_at = now()
                WHERE sha256 = %s
                  AND stage IN (1, 2)
                  AND status IN ('pending', 'running')
                """,
                (sha256,),
            )

    return PrivacyUpdateResult(
        sha256=sha256,
        previous_tier=previous_tier,
        effective_tier=effective_tier,
        downgraded_to_tier0=did_downgrade,
        purged_artifact_paths=tuple(purged_paths),
    )
