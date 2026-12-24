"""CatalogStore repository Protocol and shared result dataclasses."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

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

    def count_jobs_by_plugin_and_status(self) -> list[dict[str, Any]]: ...

    def list_jobs_detailed(
        self,
        *,
        stage: int | None = None,
        plugin_name: str | None = None,
        status: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]: ...

    def list_recent_enrichments(
        self,
        *,
        plugin_name: str | None = None,
        limit: int = 24,
    ) -> list[dict[str, Any]]: ...

    def retry_failed_jobs(
        self,
        *,
        job_id: int | None = None,
        stage: int | None = None,
        plugin_name: str | None = None,
    ) -> int: ...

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

    # --- High-Performance Bulk & Aggregate Queries ---
    def get_stat_cache_map(self, volume_id: str) -> dict[str, dict[str, Any]]: ...

    def get_volume_file_counts(self) -> dict[str, int]: ...

    def get_volume_cold_coverage(self, volume_id: str) -> tuple[int, int, int, int]: ...

    def get_objects_bulk(self, sha256s: Sequence[str]) -> dict[str, dict[str, Any]]: ...

    def list_locations_for_sha256s(
        self, sha256s: Sequence[str], *, active_only: bool = True
    ) -> dict[str, list[dict[str, Any]]]: ...

    def list_artifacts_for_sha256s(
        self, sha256s: Sequence[str]
    ) -> dict[str, list[dict[str, Any]]]: ...

    def list_enrichments_for_sha256s(
        self, sha256s: Sequence[str]
    ) -> dict[str, list[dict[str, Any]]]: ...

    def list_embeddings_for_sha256s(
        self, sha256s: Sequence[str]
    ) -> dict[str, list[dict[str, Any]]]: ...

    def list_relations_for_sha256s(
        self, sha256s: Sequence[str]
    ) -> dict[str, list[dict[str, Any]]]: ...

    def get_stat_cache_with_objects(self, volume_id: str) -> dict[str, dict[str, Any]]: ...

    def list_objects_after(
        self, after_sha256: str | None = None, *, limit: int = 500
    ) -> list[dict[str, Any]]: ...

    def claim_jobs_batch(
        self,
        *,
        stage: int,
        plugin_names: Sequence[str] | None = None,
        limit: int = 250,
        lock_timeout_seconds: int = 300,
    ) -> list[dict[str, Any]]: ...

    def complete_jobs_batch(
        self, job_ids: Sequence[int], *, status: str = "done"
    ) -> None: ...

    def enqueue_jobs_batch(
        self, entries: Sequence[tuple[str, int, str]]
    ) -> int: ...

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
    ) -> tuple[bool, PrivacyTier | None]: ...

    def list_active_object_locations_for_compliance(self) -> list[dict[str, Any]]: ...

    def iter_active_object_locations_for_compliance(self) -> Iterator[dict[str, Any]]: ...

    def has_active_staging_locations_for_batch(self, batch_id: str) -> bool: ...

    def get_volume_summary_stats(self, volume_id: str) -> tuple[int, int]: ...

    def find_objects_by_rel_path_and_size(
        self, pairs: Sequence[tuple[str, int]]
    ) -> dict[tuple[str, int], str]: ...

    def list_active_locations_matching_patterns(
        self,
        volume_id: str,
        *,
        prefixes: Sequence[str] = (),
        suffixes: Sequence[str] = (),
    ) -> list[dict[str, Any]]: ...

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
    ) -> dict[str, Any]: ...

    def get_archiver_node(self, node_id: str) -> dict[str, Any] | None: ...

    def list_archiver_nodes(self) -> list[dict[str, Any]]: ...

    def set_archiver_node_status(self, node_id: str, status: str) -> dict[str, Any]: ...

    def unpin_archiver_node_cert(self, node_id: str) -> dict[str, Any]: ...

    def enqueue_node_task(
        self,
        *,
        task_type: str,
        required_capability: str,
        payload: dict[str, Any] | None = None,
        target_node_id: str | None = None,
        max_attempts: int = 3,
    ) -> dict[str, Any]: ...

    def get_node_task(self, task_id: int) -> dict[str, Any] | None: ...

    def list_node_tasks(
        self,
        *,
        status: str | None = None,
        node_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]: ...

    def claim_next_node_task(
        self,
        *,
        node_id: str,
        capabilities: Sequence[str],
        lock_timeout_seconds: int = 1800,
    ) -> dict[str, Any] | None: ...

    def extend_node_task_lease(
        self,
        task_id: int,
        *,
        node_id: str,
        lock_timeout_seconds: int = 1800,
    ) -> bool: ...

    def complete_node_task(
        self,
        task_id: int,
        *,
        node_id: str,
        result: dict[str, Any] | None = None,
    ) -> dict[str, Any]: ...

    def fail_node_task(
        self,
        task_id: int,
        *,
        node_id: str,
        error_message: str,
    ) -> dict[str, Any]: ...


