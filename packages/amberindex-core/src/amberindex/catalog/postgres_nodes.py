"""PostgreSQL mixin implementing the Multi-Node Archiver Fleet registry & pull-based task queue."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from psycopg.types.json import Jsonb

from amberindex.db import Database


class PostgresNodesMixin:
    """Domain mixin for `archiver_nodes` and `node_tasks` (`FOR UPDATE SKIP LOCKED`)."""

    db: Database

    def upsert_archiver_node(
        self,
        *,
        node_id: str,
        display_name: str,
        hostname: str = "",
        capabilities: Sequence[str] = (),
        geo_zone: str = "home",
        cert_fingerprint: str | None = None,
        cert_subject: str | None = None,
        version: str = "",
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        caps = sorted({str(c).strip() for c in capabilities if str(c).strip()})
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO archiver_nodes (
                    node_id, display_name, hostname, capabilities, geo_zone,
                    cert_fingerprint, cert_subject, status, version, meta, last_heartbeat_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, 'online', %s, %s, now())
                ON CONFLICT (node_id) DO UPDATE SET
                    display_name = CASE
                        WHEN EXCLUDED.display_name <> '' THEN EXCLUDED.display_name
                        ELSE archiver_nodes.display_name
                    END,
                    hostname = CASE
                        WHEN EXCLUDED.hostname <> '' THEN EXCLUDED.hostname
                        ELSE archiver_nodes.hostname
                    END,
                    capabilities = EXCLUDED.capabilities,
                    geo_zone = EXCLUDED.geo_zone,
                    cert_fingerprint = COALESCE(
                        archiver_nodes.cert_fingerprint, EXCLUDED.cert_fingerprint
                    ),
                    cert_subject = COALESCE(EXCLUDED.cert_subject, archiver_nodes.cert_subject),
                    status = CASE
                        WHEN archiver_nodes.status = 'offline' THEN 'online'
                        ELSE archiver_nodes.status
                    END,
                    version = CASE
                        WHEN EXCLUDED.version <> '' THEN EXCLUDED.version
                        ELSE archiver_nodes.version
                    END,
                    meta = archiver_nodes.meta || EXCLUDED.meta,
                    last_heartbeat_at = now(),
                    updated_at = now()
                RETURNING *
                """,
                (
                    node_id,
                    display_name or node_id,
                    hostname,
                    caps,
                    geo_zone or "home",
                    cert_fingerprint,
                    cert_subject,
                    version,
                    Jsonb(meta or {}),
                ),
            )
            row = cur.fetchone()
            assert row is not None
            return dict(row)

    def get_archiver_node(self, node_id: str) -> dict[str, Any] | None:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM archiver_nodes WHERE node_id = %s", (node_id,))
            row = cur.fetchone()
            return dict(row) if row is not None else None

    def list_archiver_nodes(self) -> list[dict[str, Any]]:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM archiver_nodes ORDER BY node_id ASC")
            return [dict(r) for r in cur.fetchall()]

    def set_archiver_node_status(self, node_id: str, status: str) -> dict[str, Any]:
        if status not in {"online", "draining", "offline", "revoked"}:
            raise ValueError(f"Invalid archiver node status: {status!r}")
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE archiver_nodes
                SET status = %s, updated_at = now()
                WHERE node_id = %s
                RETURNING *
                """,
                (status, node_id),
            )
            row = cur.fetchone()
            if row is None:
                raise KeyError(f"Archiver node not found: {node_id!r}")
            return dict(row)

    def unpin_archiver_node_cert(self, node_id: str) -> dict[str, Any]:
        """Clear a node's pinned certificate fingerprint so a renewed CA-signed cert can bind."""
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE archiver_nodes
                SET cert_fingerprint = NULL,
                    cert_subject = NULL,
                    updated_at = now()
                WHERE node_id = %s
                RETURNING *
                """,
                (node_id,),
            )
            row = cur.fetchone()
            if row is None:
                raise KeyError(f"Archiver node not found: {node_id!r}")
            return dict(row)

    def enqueue_node_task(
        self,
        *,
        task_type: str,
        required_capability: str,
        payload: dict[str, Any] | None = None,
        target_node_id: str | None = None,
        max_attempts: int = 3,
    ) -> dict[str, Any]:
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO node_tasks (
                    task_type, required_capability, target_node_id, payload, max_attempts
                )
                VALUES (%s, %s, %s, %s, %s)
                RETURNING *
                """,
                (
                    task_type,
                    required_capability,
                    target_node_id,
                    Jsonb(payload or {}),
                    max_attempts,
                ),
            )
            row = cur.fetchone()
            assert row is not None
            return dict(row)

    def get_node_task(self, task_id: int) -> dict[str, Any] | None:
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT * FROM node_tasks WHERE id = %s", (task_id,))
            row = cur.fetchone()
            return dict(row) if row is not None else None

    def list_node_tasks(
        self,
        *,
        status: str | None = None,
        node_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = %s")
            params.append(status)
        if node_id is not None:
            clauses.append("(target_node_id = %s OR claimed_by_node_id = %s)")
            params.extend([node_id, node_id])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self.db.connection() as conn, conn.cursor() as cur:
            cur.execute(
                f"SELECT * FROM node_tasks {where} ORDER BY id DESC LIMIT %s",
                params,
            )
            return [dict(r) for r in cur.fetchall()]

    def claim_next_node_task(
        self,
        *,
        node_id: str,
        capabilities: Sequence[str],
        lock_timeout_seconds: int = 1800,
    ) -> dict[str, Any] | None:
        caps = [str(c) for c in capabilities if str(c)]
        if not caps:
            return None
        with self.db.transaction() as conn, conn.cursor() as cur:
            # Reap expired max-attempt running tasks so crashed nodes never leave permanent locks
            cur.execute(
                """
                UPDATE node_tasks
                SET status = 'failed',
                    claimed_by_node_id = NULL,
                    locked_until = NULL,
                    error = COALESCE(error, 'Archiver node lease expired after max_attempts'),
                    updated_at = now()
                WHERE required_capability = ANY(%(caps)s::text[])
                  AND status IN ('pending', 'running')
                  AND status = 'running'
                  AND locked_until IS NOT NULL
                  AND locked_until < now()
                  AND attempts >= max_attempts
                """,
                {"caps": caps},
            )
            cur.execute(
                """
                WITH candidate AS (
                    SELECT id
                    FROM node_tasks
                    WHERE required_capability = ANY(%(caps)s::text[])
                      AND status IN ('pending', 'running')
                      AND (target_node_id IS NULL OR target_node_id = %(node_id)s)
                      AND (
                          status = 'pending'
                          OR (
                              status = 'running'
                              AND locked_until IS NOT NULL
                              AND locked_until < now()
                              AND attempts < max_attempts
                          )
                      )
                    ORDER BY id ASC
                    FOR UPDATE SKIP LOCKED
                    LIMIT 1
                )
                UPDATE node_tasks AS t
                SET status = 'running',
                    claimed_by_node_id = %(node_id)s,
                    attempts = t.attempts + 1,
                    locked_until = now() + make_interval(secs => %(lock_timeout)s),
                    updated_at = now()
                FROM candidate AS c
                WHERE t.id = c.id
                RETURNING t.*
                """,
                {
                    "caps": caps,
                    "node_id": node_id,
                    "lock_timeout": lock_timeout_seconds,
                },
            )
            row = cur.fetchone()
            return dict(row) if row is not None else None

    def extend_node_task_lease(
        self,
        task_id: int,
        *,
        node_id: str,
        lock_timeout_seconds: int = 1800,
    ) -> bool:
        """Renew `locked_until` for an active long-running task owned by `node_id`."""
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE node_tasks
                SET locked_until = now() + make_interval(secs => %s),
                    updated_at = now()
                WHERE id = %s
                  AND claimed_by_node_id = %s
                  AND status = 'running'
                """,
                (lock_timeout_seconds, task_id, node_id),
            )
            return bool(cur.rowcount)

    def complete_node_task(
        self,
        task_id: int,
        *,
        node_id: str,
        result: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT status, claimed_by_node_id FROM node_tasks WHERE id = %s FOR UPDATE",
                (task_id,),
            )
            owner = cur.fetchone()
            if owner is None:
                raise KeyError(f"Node task not found: {task_id}")
            if owner["status"] != "running":
                raise RuntimeError(
                    f"Task {task_id} is in status {owner['status']!r}, expected 'running'."
                )
            if owner["claimed_by_node_id"] != node_id:
                raise PermissionError(
                    f"Task {task_id} is owned by {owner['claimed_by_node_id']!r}, not {node_id!r}."
                )
            cur.execute(
                """
                UPDATE node_tasks
                SET status = 'done',
                    result = %s,
                    error = NULL,
                    locked_until = NULL,
                    updated_at = now()
                WHERE id = %s
                RETURNING *
                """,
                (Jsonb(result or {}), task_id),
            )
            row = cur.fetchone()
            assert row is not None
            return dict(row)

    def fail_node_task(
        self,
        task_id: int,
        *,
        node_id: str,
        error_message: str,
    ) -> dict[str, Any]:
        with self.db.transaction() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT status, claimed_by_node_id FROM node_tasks WHERE id = %s FOR UPDATE",
                (task_id,),
            )
            owner = cur.fetchone()
            if owner is None:
                raise KeyError(f"Node task not found: {task_id}")
            if owner["status"] != "running":
                raise RuntimeError(
                    f"Task {task_id} is in status {owner['status']!r}, expected 'running'."
                )
            if owner["claimed_by_node_id"] != node_id:
                raise PermissionError(
                    f"Task {task_id} is owned by {owner['claimed_by_node_id']!r}, not {node_id!r}."
                )
            cur.execute(
                """
                UPDATE node_tasks
                SET status = CASE WHEN attempts < max_attempts THEN 'pending' ELSE 'failed' END,
                    claimed_by_node_id = CASE
                        WHEN attempts < max_attempts THEN NULL
                        ELSE claimed_by_node_id
                    END,
                    error = %s,
                    locked_until = NULL,
                    updated_at = now()
                WHERE id = %s
                RETURNING *
                """,
                (error_message[:4000], task_id),
            )
            row = cur.fetchone()
            assert row is not None
            return dict(row)
