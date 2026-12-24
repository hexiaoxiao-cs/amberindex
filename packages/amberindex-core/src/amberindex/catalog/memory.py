"""In-memory CatalogStore mirroring PostgreSQL invariants for hardware-free testing."""

from __future__ import annotations

import threading
from collections.abc import Iterator, Sequence
from datetime import datetime, timedelta
from typing import Any

from amberindex.catalog.memory_nodes import InMemoryNodesMixin
from amberindex.catalog.protocol import UpsertObjectResult, _utcnow
from amberindex.policy import PrivacyTier, normalize_rel_path


class InMemoryCatalogStore(InMemoryNodesMixin):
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
        self.archiver_nodes: dict[str, dict[str, Any]] = {}
        self.node_tasks: dict[int, dict[str, Any]] = {}
        self._loc_seq = 0
        self._job_seq = 0
        self._node_task_seq = 0
        self._lock = threading.RLock()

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
        if driver not in {
            "posix",
            "ltfs",
            "bacula",
            "bareos",
            "disk",
            "optical",
            "remote_nas",
            "s3",
        }:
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
        with self._lock:
            now = _utcnow()
            key = (sha256, plugin_name)
            if key in self._job_keys:
                existing = self.jobs[self._job_keys[key]]
                if stage == 3 and existing["stage"] == 3:
                    is_active_running = existing["status"] == "running" and (
                        existing["locked_until"] is None or existing["locked_until"] >= now
                    )
                    if is_active_running:
                        existing["dirty"] = True
                    else:
                        existing["status"] = "pending"
                        existing["dirty"] = False
                        existing["attempts"] = 0
                        existing["locked_until"] = None
                        existing["last_error"] = None
                    existing["updated_at"] = now
                    return int(existing["id"])
                return None
            self._job_seq += 1
            self.jobs[self._job_seq] = {
                "id": self._job_seq,
                "sha256": sha256,
                "stage": stage,
                "plugin_name": plugin_name,
                "priority": priority,
                "status": "pending",
                "dirty": False,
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
        with self._lock:
            now = _utcnow()
            allowed = set(plugin_names) if plugin_names else None
            # Reap expired max-attempt running jobs so crash locks never deadlock
            for j in self.jobs.values():
                if (
                    j["stage"] == stage
                    and j["status"] == "running"
                    and j["locked_until"] is not None
                    and j["locked_until"] < now
                    and j["attempts"] >= j["max_attempts"]
                    and (allowed is None or j["plugin_name"] in allowed)
                ):
                    if j.get("dirty"):
                        j["status"] = "pending"
                        j["dirty"] = False
                        j["attempts"] = 0
                    else:
                        j["status"] = "failed"
                        j["last_error"] = (
                            j["last_error"] or "Worker lease expired after max_attempts"
                        )
                    j["locked_until"] = None
                    j["updated_at"] = now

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
            chosen["dirty"] = False
            chosen["attempts"] += 1
            chosen["locked_until"] = now + timedelta(seconds=lock_timeout_seconds)
            chosen["updated_at"] = now
            return dict(chosen)

    def complete_job(self, job_id: int, *, status: str = "done") -> None:
        if status not in {"done", "skipped"}:
            raise ValueError(f"Invalid completion status: {status}")
        with self._lock:
            job = self.jobs[job_id]
            if job.get("dirty"):
                job["status"] = "pending"
                job["dirty"] = False
                job["attempts"] = 0
            else:
                job["status"] = status
            job["locked_until"] = None
            job["last_error"] = None
            job["updated_at"] = _utcnow()

    def fail_job(self, job_id: int, error_message: str) -> str:
        with self._lock:
            job = self.jobs[job_id]
            if job.get("dirty"):
                job["status"] = "pending"
                job["dirty"] = False
                job["attempts"] = 0
            else:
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

    def count_jobs_by_plugin_and_status(self) -> list[dict[str, Any]]:
        grouped: dict[tuple[int, str], dict[str, Any]] = {}
        for j in self.jobs.values():
            key = (int(j["stage"]), str(j["plugin_name"]))
            row = grouped.get(key)
            if row is None:
                row = {
                    "stage": key[0],
                    "plugin_name": key[1],
                    "pending": 0,
                    "running": 0,
                    "done": 0,
                    "skipped": 0,
                    "failed": 0,
                    "total": 0,
                    "latest_update": j["updated_at"],
                }
                grouped[key] = row
            st = str(j["status"])
            if st in row:
                row[st] += 1
            row["total"] += 1
            if j["updated_at"] and (
                row["latest_update"] is None or j["updated_at"] > row["latest_update"]
            ):
                row["latest_update"] = j["updated_at"]
        return [grouped[k] for k in sorted(grouped.keys())]

    def list_jobs_detailed(
        self,
        *,
        stage: int | None = None,
        plugin_name: str | None = None,
        status: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for j in self.jobs.values():
            if stage is not None and int(j["stage"]) != int(stage):
                continue
            if plugin_name is not None and str(j["plugin_name"]) != plugin_name:
                continue
            if status is not None and str(j["status"]) != status:
                continue
            sha = str(j["sha256"])
            obj = self.objects.get(sha)
            if obj is None:
                continue
            locs = [
                loc
                for loc in self.locations.values()
                if loc["sha256"] == sha and loc["state"] == "active"
            ]
            locs.sort(key=lambda r: (r["updated_at"], -r["id"]), reverse=True)
            top_loc = locs[0] if locs else None
            rows.append(
                {
                    "id": j["id"],
                    "sha256": sha,
                    "stage": int(j["stage"]),
                    "plugin_name": str(j["plugin_name"]),
                    "status": str(j["status"]),
                    "attempts": int(j["attempts"]),
                    "max_attempts": int(j["max_attempts"]),
                    "last_error": j["last_error"],
                    "locked_until": j["locked_until"],
                    "dirty": bool(j.get("dirty", False)),
                    "created_at": j["created_at"],
                    "updated_at": j["updated_at"],
                    "mime_type": obj["mime_type"],
                    "size_bytes": obj["size_bytes"],
                    "privacy_tier": obj["privacy_tier"],
                    "rel_path": top_loc["rel_path"] if top_loc else None,
                    "volume_id": top_loc["volume_id"] if top_loc else None,
                }
            )
        rows.sort(key=lambda r: (r["updated_at"], r["id"]), reverse=True)
        lim = max(1, min(int(limit), 500))
        off = max(0, int(offset))
        return rows[off : off + lim]

    def list_recent_enrichments(
        self,
        *,
        plugin_name: str | None = None,
        limit: int = 24,
    ) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for enr in self.enrichments.values():
            if plugin_name is not None and str(enr["plugin_name"]) != plugin_name:
                continue
            sha = str(enr["sha256"])
            obj = self.objects.get(sha)
            if obj is None:
                continue
            locs = [
                loc
                for loc in self.locations.values()
                if loc["sha256"] == sha and loc["state"] == "active"
            ]
            locs.sort(key=lambda r: (r["updated_at"], -r["id"]), reverse=True)
            top_loc = locs[0] if locs else None
            art_types = {
                str(a["artifact_type"]) for (s, _), a in self.artifacts.items() if s == sha
            }
            thumb = next(
                (t for t in ("thumb_webp", "storyboard_3x3", "vlm_proxy_1024") if t in art_types),
                None,
            )
            rows.append(
                {
                    "sha256": sha,
                    "plugin_name": str(enr["plugin_name"]),
                    "plugin_version": int(enr["plugin_version"]),
                    "model_id": enr.get("model_id"),
                    "payload": dict(enr["payload"]),
                    "extracted_at": enr["extracted_at"],
                    "mime_type": obj["mime_type"],
                    "size_bytes": obj["size_bytes"],
                    "privacy_tier": obj["privacy_tier"],
                    "rel_path": top_loc["rel_path"] if top_loc else None,
                    "volume_id": top_loc["volume_id"] if top_loc else None,
                    "thumb_artifact": thumb,
                }
            )
        rows.sort(key=lambda r: r["extracted_at"], reverse=True)
        return rows[: max(1, min(int(limit), 100))]

    def retry_failed_jobs(
        self,
        *,
        job_id: int | None = None,
        stage: int | None = None,
        plugin_name: str | None = None,
    ) -> int:
        with self._lock:
            retried = 0
            now = _utcnow()
            for j in self.jobs.values():
                if j["status"] != "failed":
                    continue
                if job_id is not None and int(j["id"]) != int(job_id):
                    continue
                if stage is not None and int(j["stage"]) != int(stage):
                    continue
                if plugin_name is not None and str(j["plugin_name"]) != plugin_name:
                    continue
                j["status"] = "pending"
                j["attempts"] = 0
                j["locked_until"] = None
                j["last_error"] = None
                j["updated_at"] = now
                retried += 1
            return retried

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
                    if (
                        vol is not None
                        and vol["tier"] == "cold"
                        and vol.get("driver") not in {"bareos", "bacula"}
                    ):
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

    # --- High-Performance Bulk & Aggregate Queries ---
    def get_stat_cache_map(self, volume_id: str) -> dict[str, dict[str, Any]]:
        return {
            rel: dict(row)
            for (vid, rel), row in self.stat_cache.items()
            if vid == volume_id
        }

    def get_volume_file_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for loc in self.locations.values():
            if loc["state"] == "active":
                vid = str(loc["volume_id"])
                counts[vid] = counts.get(vid, 0) + 1
        return counts

    def get_volume_cold_coverage(self, volume_id: str) -> tuple[int, int, int, int]:
        unique_shas = {
            str(loc["sha256"])
            for loc in self.locations.values()
            if loc["volume_id"] == volume_id and loc["state"] == "active"
        }
        if not unique_shas:
            return (0, 0, 0, 0)
        cold_by_sha: dict[str, set[str]] = {s: set() for s in unique_shas}
        for loc in self.locations.values():
            sha = str(loc["sha256"])
            if sha not in cold_by_sha or loc["state"] != "active" or loc["verified_at"] is None:
                continue
            vol = self.volumes.get(str(loc["volume_id"]))
            if (
                vol is not None
                and vol["tier"] == "cold"
                and vol.get("driver") not in {"bareos", "bacula"}
            ):
                cold_by_sha[sha].add(str(loc["volume_id"]))
        dual = sum(1 for vols in cold_by_sha.values() if len(vols) >= 2)
        single = sum(1 for vols in cold_by_sha.values() if len(vols) == 1)
        hot_only = sum(1 for vols in cold_by_sha.values() if len(vols) == 0)
        return (len(unique_shas), dual, single, hot_only)

    def get_objects_bulk(self, sha256s: Sequence[str]) -> dict[str, dict[str, Any]]:
        return {
            str(s): dict(self.objects[str(s)])
            for s in sha256s
            if str(s) in self.objects
        }

    def list_locations_for_sha256s(
        self, sha256s: Sequence[str], *, active_only: bool = True
    ) -> dict[str, list[dict[str, Any]]]:
        wanted = {str(s) for s in sha256s}
        grouped: dict[str, list[dict[str, Any]]] = {s: [] for s in wanted}
        for loc in self.locations.values():
            sha = str(loc["sha256"])
            if sha in wanted and (not active_only or loc["state"] == "active"):
                grouped[sha].append(dict(loc))
        for sha in grouped:
            grouped[sha].sort(key=self._loc_sort_key)
        return grouped

    def list_artifacts_for_sha256s(
        self, sha256s: Sequence[str]
    ) -> dict[str, list[dict[str, Any]]]:
        wanted = {str(s) for s in sha256s}
        grouped: dict[str, list[dict[str, Any]]] = {s: [] for s in wanted}
        for (sha, _atype), row in self.artifacts.items():
            if sha in wanted:
                grouped[sha].append(dict(row))
        for sha in grouped:
            grouped[sha].sort(key=lambda a: str(a["artifact_type"]))
        return grouped

    def list_enrichments_for_sha256s(
        self, sha256s: Sequence[str]
    ) -> dict[str, list[dict[str, Any]]]:
        wanted = {str(s) for s in sha256s}
        grouped: dict[str, list[dict[str, Any]]] = {s: [] for s in wanted}
        for (sha, _pname, _ver), row in self.enrichments.items():
            if sha in wanted:
                grouped[sha].append(dict(row))
        for sha in grouped:
            grouped[sha].sort(
                key=lambda e: (str(e["plugin_name"]), -int(e["plugin_version"]))
            )
        return grouped

    def list_embeddings_for_sha256s(
        self, sha256s: Sequence[str]
    ) -> dict[str, list[dict[str, Any]]]:
        wanted = {str(s) for s in sha256s}
        grouped: dict[str, list[dict[str, Any]]] = {s: [] for s in wanted}
        for (sha, _mid), row in self.embeddings.items():
            if sha in wanted:
                grouped[sha].append(dict(row))
        for sha in grouped:
            grouped[sha].sort(key=lambda e: e["created_at"], reverse=True)
        return grouped

    def list_relations_for_sha256s(
        self, sha256s: Sequence[str]
    ) -> dict[str, list[dict[str, Any]]]:
        wanted = {str(s) for s in sha256s}
        grouped: dict[str, list[dict[str, Any]]] = {s: [] for s in wanted}
        for (src, drv, _rtype), row in self.relations.items():
            if src in wanted:
                grouped[src].append(dict(row))
            if drv in wanted and drv != src:
                grouped[drv].append(dict(row))
        for sha in grouped:
            grouped[sha].sort(key=lambda r: r["created_at"])
        return grouped

    def get_stat_cache_with_objects(self, volume_id: str) -> dict[str, dict[str, Any]]:
        art_shas = {sha for sha, _ in self.artifacts}
        enr_shas = {sha for sha, _, _ in self.enrichments}
        emb_shas = {sha for sha, _ in self.embeddings}
        derived_shas = art_shas | enr_shas | emb_shas
        out: dict[str, dict[str, Any]] = {}
        for (vid, rel), sc in self.stat_cache.items():
            if vid != volume_id:
                continue
            sha = str(sc["sha256"])
            obj = self.objects.get(sha)
            out[rel] = {
                "rel_path": rel,
                "inode": sc["inode"],
                "size_bytes": sc["size_bytes"],
                "mtime_ns": sc["mtime_ns"],
                "sha256": sha,
                "mime_type": obj["mime_type"] if obj is not None else None,
                "privacy_tier": obj["privacy_tier"] if obj is not None else None,
                "has_derived_data": sha in derived_shas,
            }
        return out

    def list_objects_after(
        self, after_sha256: str | None = None, *, limit: int = 500
    ) -> list[dict[str, Any]]:
        keys = sorted(self.objects.keys())
        if after_sha256 is not None:
            keys = [k for k in keys if k > after_sha256]
        return [dict(self.objects[k]) for k in keys[:limit]]

    def claim_jobs_batch(
        self,
        *,
        stage: int,
        plugin_names: Sequence[str] | None = None,
        limit: int = 250,
        lock_timeout_seconds: int = 300,
    ) -> list[dict[str, Any]]:
        claimed: list[dict[str, Any]] = []
        for _ in range(max(1, int(limit))):
            job = self.claim_next_job(
                stage=stage,
                plugin_names=plugin_names,
                lock_timeout_seconds=lock_timeout_seconds,
            )
            if job is None:
                break
            claimed.append(job)
        return claimed

    def complete_jobs_batch(
        self, job_ids: Sequence[int], *, status: str = "done"
    ) -> None:
        for jid in job_ids:
            self.complete_job(int(jid), status=status)

    def enqueue_jobs_batch(
        self, entries: Sequence[tuple[str, int, str]]
    ) -> int:
        count = 0
        for sha, stage, plugin in sorted(
            set((str(s), int(stg), str(p)) for s, stg, p in entries)
        ):
            if self.enqueue_job(sha256=sha, stage=stage, plugin_name=plugin) is not None:
                count += 1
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
        with self._lock:
            obj = self.objects.get(sha256)
            if obj is None:
                self.complete_job(job_id, status="skipped")
                return False, None
            current_tier = PrivacyTier(int(obj["privacy_tier"]))
            allowed = (
                allow_tier0
                if current_tier == PrivacyTier.TIER0_BLACKLIST
                else int(current_tier) >= int(min_allowed_tier)
            )
            if not allowed:
                self.complete_job(job_id, status="skipped")
                return False, current_tier

            for art in artifacts:
                self.upsert_artifact(
                    sha256=sha256,
                    artifact_type=str(art["artifact_type"]),
                    rel_path=str(art["rel_path"]),
                    size_bytes=int(art["size_bytes"]),
                    meta=dict(art.get("meta") or {}),
                )
            if payload or model_id:
                self.upsert_enrichment(
                    sha256=sha256,
                    plugin_name=plugin_name,
                    plugin_version=int(plugin_version),
                    payload=dict(payload or {}),
                    model_id=model_id,
                    prompt_hash=prompt_hash,
                    token_usage=token_usage,
                )
            if embedding is not None and embedding_model_id:
                self.upsert_embedding(
                    sha256=sha256,
                    model_id=embedding_model_id,
                    embedding=embedding,
                )
            self.complete_job(job_id, status="done")
            return True, current_tier

    def list_active_object_locations_for_compliance(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for loc in self.locations.values():
            if loc["state"] != "active":
                continue
            sha = str(loc["sha256"])
            obj = self.objects.get(sha)
            vol = self.volumes.get(str(loc["volume_id"]))
            if obj is None or vol is None:
                continue
            out.append(
                {
                    "sha256": sha,
                    "size_bytes": int(obj["size_bytes"]),
                    "privacy_tier": int(obj["privacy_tier"]),
                    "rel_path": str(loc["rel_path"]),
                    "volume_id": str(loc["volume_id"]),
                    "verified_at": loc.get("verified_at"),
                    "driver": str(vol["driver"]),
                    "tier": str(vol["tier"]),
                    "vol_meta": dict(vol.get("meta") or {}),
                }
            )
        out.sort(key=lambda r: (r["sha256"], r["volume_id"]))
        return out

    def iter_active_object_locations_for_compliance(self) -> Iterator[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for loc in self.locations.values():
            if loc["state"] != "active":
                continue
            sha = str(loc["sha256"])
            obj = self.objects.get(sha)
            if obj is None:
                continue
            rows.append(
                {
                    "sha256": sha,
                    "size_bytes": int(obj["size_bytes"]),
                    "privacy_tier": int(obj["privacy_tier"]),
                    "rel_path": str(loc["rel_path"]),
                    "volume_id": str(loc["volume_id"]),
                    "verified_at": loc.get("verified_at"),
                }
            )
        rows.sort(key=lambda r: (r["sha256"], r["volume_id"]))
        yield from rows

    def has_active_staging_locations_for_batch(self, batch_id: str) -> bool:
        return any(
            loc["batch_id"] == batch_id
            and loc["volume_id"] == "STAGING"
            and loc["state"] == "active"
            for loc in self.locations.values()
        )

    def get_volume_summary_stats(self, volume_id: str) -> tuple[int, int]:
        file_count = 0
        total_bytes = 0
        for loc in self.locations.values():
            if loc["volume_id"] != volume_id or loc["state"] != "active":
                continue
            obj = self.objects.get(str(loc["sha256"]))
            file_count += 1
            if obj is not None:
                total_bytes += int(obj["size_bytes"])
        return (file_count, total_bytes)

    def find_objects_by_rel_path_and_size(
        self, pairs: Sequence[tuple[str, int]]
    ) -> dict[tuple[str, int], str]:
        wanted = {(normalize_rel_path(str(p)), int(sz)) for p, sz in pairs if p}
        if not wanted:
            return {}
        out: dict[tuple[str, int], str] = {}
        for loc in self.locations.values():
            if loc["state"] != "active":
                continue
            vol = self.volumes.get(str(loc["volume_id"]))
            if vol is None or vol.get("driver") in {"bareos", "bacula"}:
                continue
            obj = self.objects.get(str(loc["sha256"]))
            if obj is None:
                continue
            key = (normalize_rel_path(str(loc["rel_path"])), int(obj["size_bytes"]))
            if key in wanted:
                out[key] = str(loc["sha256"])
        return out

    def list_active_locations_matching_patterns(
        self,
        volume_id: str,
        *,
        prefixes: Sequence[str] = (),
        suffixes: Sequence[str] = (),
    ) -> list[dict[str, Any]]:
        low_suffixes = tuple(s.lower() for s in suffixes)
        out: list[dict[str, Any]] = []
        for loc in self.locations.values():
            if loc["volume_id"] != volume_id or loc["state"] != "active":
                continue
            rel = str(loc["rel_path"])
            rel_low = rel.lower()
            if any(rel.startswith(p) for p in prefixes) or any(
                rel_low.endswith(s) for s in low_suffixes
            ):
                out.append(dict(loc))
        return out
