"""In-memory mixin implementing the Multi-Node Archiver Fleet registry & task queue."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta
from typing import Any

from amberindex.catalog.protocol import _utcnow


class InMemoryNodesMixin:
    """In-memory domain mixin mirroring `archiver_nodes` and `node_tasks` semantics."""

    archiver_nodes: dict[str, dict[str, Any]]
    node_tasks: dict[int, dict[str, Any]]
    _node_task_seq: int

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
        now = _utcnow()
        caps = sorted({str(c).strip() for c in capabilities if str(c).strip()})
        existing = self.archiver_nodes.get(node_id)
        if existing is None:
            row = {
                "node_id": node_id,
                "display_name": display_name or node_id,
                "hostname": hostname,
                "capabilities": caps,
                "geo_zone": geo_zone or "home",
                "cert_fingerprint": cert_fingerprint,
                "cert_subject": cert_subject,
                "status": "online",
                "version": version,
                "meta": dict(meta or {}),
                "last_heartbeat_at": now,
                "created_at": now,
                "updated_at": now,
            }
            self.archiver_nodes[node_id] = row
            return dict(row)

        existing["display_name"] = display_name or existing["display_name"]
        existing["hostname"] = hostname or existing["hostname"]
        existing["capabilities"] = caps
        existing["geo_zone"] = geo_zone or existing["geo_zone"]
        if cert_fingerprint is not None and not existing.get("cert_fingerprint"):
            existing["cert_fingerprint"] = cert_fingerprint
        if cert_subject is not None:
            existing["cert_subject"] = cert_subject
        if version:
            existing["version"] = version
        if meta:
            existing["meta"] = {**existing["meta"], **meta}
        if existing["status"] == "offline":
            existing["status"] = "online"
        existing["last_heartbeat_at"] = now
        existing["updated_at"] = now
        return dict(existing)

    def get_archiver_node(self, node_id: str) -> dict[str, Any] | None:
        row = self.archiver_nodes.get(node_id)
        return dict(row) if row is not None else None

    def list_archiver_nodes(self) -> list[dict[str, Any]]:
        return [dict(self.archiver_nodes[k]) for k in sorted(self.archiver_nodes.keys())]

    def set_archiver_node_status(self, node_id: str, status: str) -> dict[str, Any]:
        if status not in {"online", "draining", "offline", "revoked"}:
            raise ValueError(f"Invalid archiver node status: {status!r}")
        row = self.archiver_nodes.get(node_id)
        if row is None:
            raise KeyError(f"Archiver node not found: {node_id!r}")
        row["status"] = status
        row["updated_at"] = _utcnow()
        return dict(row)

    def unpin_archiver_node_cert(self, node_id: str) -> dict[str, Any]:
        row = self.archiver_nodes.get(node_id)
        if row is None:
            raise KeyError(f"Archiver node not found: {node_id!r}")
        row["cert_fingerprint"] = None
        row["cert_subject"] = None
        row["updated_at"] = _utcnow()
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
        self._node_task_seq += 1
        now = _utcnow()
        row = {
            "id": self._node_task_seq,
            "task_type": task_type,
            "required_capability": required_capability,
            "target_node_id": target_node_id,
            "claimed_by_node_id": None,
            "payload": dict(payload or {}),
            "status": "pending",
            "result": None,
            "error": None,
            "attempts": 0,
            "max_attempts": max_attempts,
            "locked_until": None,
            "created_at": now,
            "updated_at": now,
        }
        self.node_tasks[self._node_task_seq] = row
        return dict(row)

    def get_node_task(self, task_id: int) -> dict[str, Any] | None:
        row = self.node_tasks.get(task_id)
        return dict(row) if row is not None else None

    def list_node_tasks(
        self,
        *,
        status: str | None = None,
        node_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        rows = [
            dict(t)
            for t in self.node_tasks.values()
            if (status is None or t["status"] == status)
            and (
                node_id is None
                or t["target_node_id"] == node_id
                or t["claimed_by_node_id"] == node_id
            )
        ]
        rows.sort(key=lambda t: int(t["id"]), reverse=True)
        return rows[:limit]

    def claim_next_node_task(
        self,
        *,
        node_id: str,
        capabilities: Sequence[str],
        lock_timeout_seconds: int = 1800,
    ) -> dict[str, Any] | None:
        cap_set = {str(c) for c in capabilities}
        if not cap_set:
            return None
        now = _utcnow()
        # Reap expired max-attempt running tasks
        for t in self.node_tasks.values():
            if (
                t["required_capability"] in cap_set
                and t["status"] == "running"
                and t["locked_until"] is not None
                and t["locked_until"] < now
                and t["attempts"] >= t["max_attempts"]
            ):
                t["status"] = "failed"
                t["claimed_by_node_id"] = None
                t["locked_until"] = None
                t["error"] = t["error"] or "Archiver node lease expired after max_attempts"
                t["updated_at"] = now

        candidates = [
            t
            for t in self.node_tasks.values()
            if t["required_capability"] in cap_set
            and (t["target_node_id"] is None or t["target_node_id"] == node_id)
            and (
                t["status"] == "pending"
                or (
                    t["status"] == "running"
                    and t["locked_until"] is not None
                    and t["locked_until"] < now
                    and t["attempts"] < t["max_attempts"]
                )
            )
        ]
        if not candidates:
            return None
        chosen = sorted(candidates, key=lambda t: int(t["id"]))[0]
        chosen["status"] = "running"
        chosen["claimed_by_node_id"] = node_id
        chosen["attempts"] += 1
        chosen["locked_until"] = now + timedelta(seconds=lock_timeout_seconds)
        chosen["updated_at"] = now
        return dict(chosen)

    def extend_node_task_lease(
        self,
        task_id: int,
        *,
        node_id: str,
        lock_timeout_seconds: int = 1800,
    ) -> bool:
        row = self.node_tasks.get(task_id)
        if row is None or row["status"] != "running" or row["claimed_by_node_id"] != node_id:
            return False
        now = _utcnow()
        row["locked_until"] = now + timedelta(seconds=lock_timeout_seconds)
        row["updated_at"] = now
        return True

    def complete_node_task(
        self,
        task_id: int,
        *,
        node_id: str,
        result: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        row = self.node_tasks.get(task_id)
        if row is None:
            raise KeyError(f"Node task not found: {task_id}")
        if row["status"] != "running":
            raise RuntimeError(
                f"Task {task_id} is in status {row['status']!r}, expected 'running'."
            )
        if row["claimed_by_node_id"] != node_id:
            raise PermissionError(
                f"Task {task_id} is owned by {row['claimed_by_node_id']!r}, not {node_id!r}."
            )
        row["status"] = "done"
        row["result"] = dict(result or {})
        row["error"] = None
        row["locked_until"] = None
        row["updated_at"] = _utcnow()
        return dict(row)

    def fail_node_task(
        self,
        task_id: int,
        *,
        node_id: str,
        error_message: str,
    ) -> dict[str, Any]:
        row = self.node_tasks.get(task_id)
        if row is None:
            raise KeyError(f"Node task not found: {task_id}")
        if row["status"] != "running":
            raise RuntimeError(
                f"Task {task_id} is in status {row['status']!r}, expected 'running'."
            )
        if row["claimed_by_node_id"] != node_id:
            raise PermissionError(
                f"Task {task_id} is owned by {row['claimed_by_node_id']!r}, not {node_id!r}."
            )
        requeue = row["attempts"] < row["max_attempts"]
        row["status"] = "pending" if requeue else "failed"
        if requeue:
            row["claimed_by_node_id"] = None
        row["error"] = error_message[:4000]
        row["locked_until"] = None
        row["updated_at"] = _utcnow()
        return dict(row)
