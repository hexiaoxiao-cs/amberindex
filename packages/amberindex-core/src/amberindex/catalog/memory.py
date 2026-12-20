"""In-memory CatalogStore mirroring PostgreSQL invariants for hardware-free testing."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Any

from amberindex.catalog.protocol import UpsertObjectResult, _utcnow
from amberindex.policy import PrivacyTier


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
        self.archiver_nodes: dict[str, dict[str, Any]] = {}
        self.node_tasks: dict[int, dict[str, Any]] = {}
        self._loc_seq = 0
        self._job_seq = 0
        self._node_task_seq = 0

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

    # --- Multi-Node Archiver Registry & Pull-Based Task Queue ---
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
        # Never allow a heartbeat to self-unrevoke or clear draining status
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
        if row["claimed_by_node_id"] != node_id:
            raise PermissionError(
                f"Task {task_id} is owned by {row['claimed_by_node_id']!r}, not {node_id!r}."
            )
        row["status"] = "pending" if row["attempts"] < row["max_attempts"] else "failed"
        row["error"] = error_message[:4000]
        row["locked_until"] = None
        row["updated_at"] = _utcnow()
        return dict(row)
