"""PostgreSQL -> single Meilisearch index (`archive_files`) hybrid projector.

Enforces:
- Invariant 1: PostgreSQL is the Single Source of Truth; `reindex_all(full=True)` rebuilds
  Meilisearch cleanly from scratch.
- Invariant 5: Every projected document passes through `sanitize_search_document`, guaranteeing
  Tier 0 blacklisted files NEVER emit content, AI, EXIF, or vector fields into Meilisearch.
"""

from __future__ import annotations

import argparse
import logging
import math
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Protocol

from amberindex.catalog import CatalogStore, PostgresCatalogStore
from amberindex.config import EndpointLocality, PrivacyRuntimeConfig, load_config
from amberindex.db import Database
from amberindex.desensitize import build_desensitizer
from amberindex.plugins import PluginRegistry, build_default_registry
from amberindex.policy import PrivacyTier, sanitize_search_document

logger = logging.getLogger(__name__)

FILTERABLE_ATTRIBUTES: tuple[str, ...] = (
    "volume_ids",
    "tiers",
    "mime_type",
    "doc_type",
    "tags",
    "privacy_tier",
    "taken_year",
)

SEARCHABLE_ATTRIBUTES: tuple[str, ...] = (
    "filenames",
    "paths",
    "summary",
    "entities",
    "tags",
    "doc_type",
    "extracted_key_text",
    "text_content",
)


class SearchIndexClient(Protocol):
    """Abstract client wrapping Meilisearch SDK or in-memory test implementation."""

    def ensure_index(
        self,
        index_name: str,
        *,
        filterable_attributes: Sequence[str],
        searchable_attributes: Sequence[str],
        embedding_dimensions: int,
    ) -> None: ...

    def clear_index(self, index_name: str) -> None: ...

    def upsert_documents(self, index_name: str, docs: Sequence[dict[str, Any]]) -> None: ...

    def get_document(self, index_name: str, doc_id: str) -> dict[str, Any] | None: ...

    def search(
        self,
        index_name: str,
        query: str,
        *,
        filters: dict[str, Any] | None = None,
        vector: Sequence[float] | None = None,
        hybrid: bool = False,
        limit: int = 20,
    ) -> list[dict[str, Any]]: ...


class MeilisearchAdapter:
    """Production adapter over the official `meilisearch` Python SDK."""

    def __init__(self, url: str, api_key: str) -> None:
        import meilisearch  # type: ignore[import-untyped]

        self._client = meilisearch.Client(url, api_key or None)

    def _wait_checked(self, task_uid: int) -> None:
        result = self._client.wait_for_task(task_uid)
        status = getattr(result, "status", None) or (
            result.get("status") if isinstance(result, dict) else None
        )
        if status == "failed":
            err = getattr(result, "error", None) or (
                result.get("error") if isinstance(result, dict) else None
            )
            raise RuntimeError(f"Meilisearch task {task_uid} failed: {err}")

    def ensure_index(
        self,
        index_name: str,
        *,
        filterable_attributes: Sequence[str],
        searchable_attributes: Sequence[str],
        embedding_dimensions: int,
    ) -> None:
        task = self._client.create_index(index_name, {"primaryKey": "id"})
        # Ignore `index_already_exists` if index is already present
        self._client.wait_for_task(task.task_uid)
        idx = self._client.index(index_name)
        t1 = idx.update_filterable_attributes(list(filterable_attributes))
        self._wait_checked(t1.task_uid)
        t2 = idx.update_searchable_attributes(list(searchable_attributes))
        self._wait_checked(t2.task_uid)
        t3 = idx.update_embedders(
            {
                "default": {
                    "source": "userProvided",
                    "dimensions": embedding_dimensions,
                }
            }
        )
        self._wait_checked(t3.task_uid)

    def clear_index(self, index_name: str) -> None:
        try:
            task = self._client.delete_index(index_name)
            self._client.wait_for_task(task.task_uid)
        except Exception:
            pass

    def upsert_documents(self, index_name: str, docs: Sequence[dict[str, Any]]) -> None:
        if not docs:
            return
        # Meilisearch v1.13+ requires documents without embeddings to explicitly pass
        # `_vectors: {"default": None}` when a `userProvided` embedder is configured.
        prepared: list[dict[str, Any]] = []
        for doc in docs:
            payload = dict(doc)
            if "_vectors" not in payload:
                payload["_vectors"] = {"default": None}
            prepared.append(payload)
        idx = self._client.index(index_name)
        task = idx.add_documents(prepared, primary_key="id")
        self._wait_checked(task.task_uid)

    def get_document(self, index_name: str, doc_id: str) -> dict[str, Any] | None:
        idx = self._client.index(index_name)
        try:
            doc = idx.get_document(doc_id)
            return dict(doc) if isinstance(doc, dict) else dict(doc.__dict__)
        except Exception:
            return None

    def search(
        self,
        index_name: str,
        query: str,
        *,
        filters: dict[str, Any] | None = None,
        vector: Sequence[float] | None = None,
        hybrid: bool = False,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        idx = self._client.index(index_name)
        params: dict[str, Any] = {"limit": limit}
        if filters:
            filter_parts: list[str] = []
            allowed_keys = set(FILTERABLE_ATTRIBUTES)
            for key, val in filters.items():
                if val is None:
                    continue
                if key not in allowed_keys:
                    raise ValueError(f"Unsupported Meilisearch filter attribute: {key!r}")
                if isinstance(val, int) and not isinstance(val, bool):
                    filter_parts.append(f"{key} = {val}")
                else:
                    # Escape backslashes BEFORE quotes to prevent Meilisearch filter injection
                    escaped = str(val).replace("\\", "\\\\").replace('"', '\\"')
                    filter_parts.append(f'{key} = "{escaped}"')
            if filter_parts:
                params["filter"] = " AND ".join(filter_parts)
        if hybrid and vector is not None:
            params["vector"] = list(vector)
            params["hybrid"] = {"embedder": "default", "semanticRatio": 0.5}
        res = idx.search(query, params)
        return list(res.get("hits", []))


def _cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    if len(a) != len(b) or not a:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


class InMemorySearchIndexClient:
    """In-memory Meilisearch read-model simulator for fast offline tests."""

    def __init__(self) -> None:
        self.indexes: dict[str, dict[str, dict[str, Any]]] = {}
        self.settings: dict[str, dict[str, Any]] = {}

    def ensure_index(
        self,
        index_name: str,
        *,
        filterable_attributes: Sequence[str],
        searchable_attributes: Sequence[str],
        embedding_dimensions: int,
    ) -> None:
        self.indexes.setdefault(index_name, {})
        self.settings[index_name] = {
            "filterable_attributes": tuple(filterable_attributes),
            "searchable_attributes": tuple(searchable_attributes),
            "embedding_dimensions": embedding_dimensions,
        }

    def clear_index(self, index_name: str) -> None:
        self.indexes.pop(index_name, None)
        self.settings.pop(index_name, None)

    def upsert_documents(self, index_name: str, docs: Sequence[dict[str, Any]]) -> None:
        bucket = self.indexes.setdefault(index_name, {})
        for doc in docs:
            bucket[str(doc["id"])] = dict(doc)

    def get_document(self, index_name: str, doc_id: str) -> dict[str, Any] | None:
        doc = self.indexes.get(index_name, {}).get(doc_id)
        return dict(doc) if doc is not None else None

    def _matches_filters(self, doc: dict[str, Any], filters: dict[str, Any]) -> bool:
        for key, expected in filters.items():
            if expected is None:
                continue
            val = doc.get(key)
            if isinstance(val, list):
                if expected not in val:
                    return False
            elif val != expected:
                return False
        return True

    def search(
        self,
        index_name: str,
        query: str,
        *,
        filters: dict[str, Any] | None = None,
        vector: Sequence[float] | None = None,
        hybrid: bool = False,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        docs = list(self.indexes.get(index_name, {}).values())
        if filters:
            docs = [d for d in docs if self._matches_filters(d, filters)]

        terms = [t.lower() for t in query.split() if t.strip()]
        scored: list[tuple[float, dict[str, Any]]] = []

        for doc in docs:
            haystack_parts: list[str] = []
            for field in SEARCHABLE_ATTRIBUTES:
                v = doc.get(field)
                if isinstance(v, list):
                    haystack_parts.extend(str(item) for item in v)
                elif v is not None:
                    haystack_parts.append(str(v))
            haystack = " ".join(haystack_parts).lower()

            kw_score = (
                sum(1.0 for t in terms if t in haystack) / len(terms) if terms else 1.0
            )
            vec_score = 0.0
            if hybrid and vector is not None:
                doc_vec = (doc.get("_vectors") or {}).get("default")
                if isinstance(doc_vec, list):
                    vec_score = max(0.0, _cosine_similarity(vector, doc_vec))

            use_hybrid = hybrid and vector is not None
            total = (0.5 * kw_score + 0.5 * vec_score) if use_hybrid else kw_score
            if total > 0 or not terms:
                scored.append((total, dict(doc)))

        scored.sort(key=lambda pair: (-pair[0], str(pair[1]["id"])))
        return [d for _, d in scored[:limit]]


class MeilisearchProjector:
    """Projects PostgreSQL SoT state into the single `archive_files` Meilisearch index."""

    def __init__(
        self,
        store: CatalogStore,
        search_client: SearchIndexClient,
        *,
        index_name: str = "archive_files",
        embedding_dimensions: int = 1536,
        locality: EndpointLocality = "local",
        allow_sensitive_on_local: bool = False,
        desensitize_remote_requests: bool = True,
        remote_tier0_policy: str = "block",
        custom_redact_patterns: Sequence[str] = (),
        privacy_config: PrivacyRuntimeConfig | None = None,
        registry: PluginRegistry | None = None,
    ) -> None:
        self.store = store
        self.search_client = search_client
        self.index_name = index_name
        self.embedding_dimensions = embedding_dimensions
        self.locality = locality
        self.allow_sensitive_on_local = allow_sensitive_on_local
        self.desensitize_remote_requests = desensitize_remote_requests
        self.remote_tier0_policy = remote_tier0_policy
        self._custom_redact_patterns = tuple(custom_redact_patterns)
        self._privacy_config = privacy_config
        # Lazy-initialized ONLY if `locality == "remote"` so local workers save ~500 MB RAM
        self._desensitizer: Any | None = None
        self._registry = registry or build_default_registry()

    def _get_desensitizer(self) -> Any:
        if self._desensitizer is None:
            self._desensitizer = build_desensitizer(
                self._custom_redact_patterns, privacy_config=self._privacy_config
            )
        return self._desensitizer

    def configure_index(self) -> None:
        self.search_client.ensure_index(
            self.index_name,
            filterable_attributes=FILTERABLE_ATTRIBUTES,
            searchable_attributes=SEARCHABLE_ATTRIBUTES,
            embedding_dimensions=self.embedding_dimensions,
        )

    def build_document(self, sha256: str) -> dict[str, Any]:
        obj = self.store.get_object(sha256)
        if obj is None:
            raise KeyError(f"Object sha256={sha256} not found.")

        privacy_tier = PrivacyTier(obj["privacy_tier"])
        active_locs = self.store.list_locations_for_sha256(sha256, active_only=True)

        filenames: list[str] = []
        paths: list[str] = []
        volume_ids: list[str] = []
        tiers: list[str] = []
        tar_containers: list[str] = []

        for loc in active_locs:
            rel = str(loc["rel_path"])
            fname = Path(rel).name
            if fname and fname not in filenames:
                filenames.append(fname)
            if rel not in paths:
                paths.append(rel)
            vol_id = str(loc["volume_id"])
            if vol_id not in volume_ids:
                volume_ids.append(vol_id)
            vol = self.store.get_volume(vol_id)
            if vol is not None and str(vol["tier"]) not in tiers:
                tiers.append(str(vol["tier"]))
            container = str(loc["container_path"] or "")
            if container and container not in tar_containers:
                tar_containers.append(container)

        # Lineage aggregation (Phase 2 AV1 / Immich derived assets)
        relations = self.store.list_relations(sha256)
        has_av1_online = False
        source_raw_volumes: list[str] = []
        for rel in relations:
            if rel["source_sha256"] == sha256 and rel["relation_type"] in {
                "av1_transcode",
                "immich_derived",
            }:
                derived_locs = self.store.list_locations_for_sha256(
                    str(rel["derived_sha256"]), active_only=True
                )
                for dl in derived_locs:
                    dvol = self.store.get_volume(str(dl["volume_id"]))
                    if dvol is not None and dvol["tier"] == "hot":
                        has_av1_online = True
            if rel["derived_sha256"] == sha256:
                src_locs = self.store.list_locations_for_sha256(
                    str(rel["source_sha256"]), active_only=True
                )
                for sl in src_locs:
                    svol_id = str(sl["volume_id"])
                    if svol_id not in source_raw_volumes:
                        source_raw_volumes.append(svol_id)

        doc: dict[str, Any] = {
            "id": sha256,
            "filenames": filenames,
            "paths": paths,
            "volume_ids": volume_ids,
            "tiers": tiers,
            "tar_containers": tar_containers,
            "has_av1_online": has_av1_online,
            "source_raw_volumes": source_raw_volumes,
            "mime_type": str(obj["mime_type"]),
            "size_bytes": int(obj["size_bytes"]),
            "privacy_tier": int(privacy_tier),
        }

        # Determine whether content/enrichment fields may be projected for this locality:
        # - Local Meilisearch + `allow_sensitive_on_local=True`: Tier 0 allowed locally.
        # - Remote Meilisearch: Tier 0 content ALWAYS stripped (unless desensitize_text_only),
        #   and ALL outbound documents pass through PII/secret desensitization!
        include_content = (
            privacy_tier > PrivacyTier.TIER0_BLACKLIST
            or (self.locality == "local" and self.allow_sensitive_on_local)
            or (
                self.locality == "remote"
                and self.remote_tier0_policy == "desensitize_text_only"
                and self.desensitize_remote_requests
            )
        )

        if include_content:
            latest_by_plugin: dict[str, dict[str, Any]] = {}
            for enr in self.store.list_enrichments(sha256):
                pname = str(enr["plugin_name"])
                if pname not in latest_by_plugin:
                    latest_by_plugin[pname] = dict(enr["payload"])

            # Delegate enrichment -> search-field mapping to self-describing plugins & mappers
            doc.update(self._registry.merge_search_fields(latest_by_plugin))

            embeddings = self.store.list_embeddings(sha256)
            if embeddings and (
                privacy_tier > PrivacyTier.TIER0_BLACKLIST or self.locality == "local"
            ):
                doc["_vectors"] = {"default": [float(v) for v in embeddings[0]["embedding"]]}

        if not include_content:
            doc = sanitize_search_document(doc, privacy_tier)

        if self.locality == "remote" and self.desensitize_remote_requests:
            vectors = doc.pop("_vectors", None)
            doc = self._get_desensitizer().desensitize_payload(doc)
            if vectors is not None:
                doc["_vectors"] = vectors

        return doc

    def project_object(self, sha256: str) -> dict[str, Any]:
        doc = self.build_document(sha256)
        self.search_client.upsert_documents(self.index_name, [doc])
        return doc

    def reindex_all(self, *, full: bool = True, batch_size: int = 200) -> int:
        """Rebuild Meilisearch index cleanly from PostgreSQL Single Source of Truth."""
        if full:
            self.search_client.clear_index(self.index_name)
        self.configure_index()

        objects = self.store.list_objects()
        docs_batch: list[dict[str, Any]] = []
        total = 0
        for obj in objects:
            docs_batch.append(self.build_document(str(obj["sha256"])))
            if len(docs_batch) >= batch_size:
                self.search_client.upsert_documents(self.index_name, docs_batch)
                total += len(docs_batch)
                docs_batch = []
        if docs_batch:
            self.search_client.upsert_documents(self.index_name, docs_batch)
            total += len(docs_batch)
        return total

    def run_once(self) -> bool:
        job = self.store.claim_next_job(stage=3, plugin_names=("projector",))
        if job is None:
            return False
        job_id = int(job["id"])
        sha256 = str(job["sha256"])
        try:
            self.project_object(sha256)
            self.store.complete_job(job_id, status="done")
            return True
        except Exception as exc:
            logger.exception("Projector job id=%s failed for sha256=%s", job_id, sha256)
            self.store.fail_job(job_id, f"{type(exc).__name__}: {exc}")
            return True

    def run_batch(self, *, batch_size: int = 250) -> int:
        """Claim up to `batch_size` Stage 3 jobs and push them in ONE Meilisearch HTTP batch."""
        claimed: list[dict[str, Any]] = []
        for _ in range(max(1, batch_size)):
            job = self.store.claim_next_job(stage=3, plugin_names=("projector",))
            if job is None:
                break
            claimed.append(job)
        if not claimed:
            return 0

        docs: list[dict[str, Any]] = []
        ready_ids: list[int] = []
        for job in claimed:
            job_id = int(job["id"])
            sha256 = str(job["sha256"])
            try:
                docs.append(self.build_document(sha256))
                ready_ids.append(job_id)
            except Exception as exc:
                logger.exception("Projector build failed id=%s sha256=%s", job_id, sha256)
                self.store.fail_job(job_id, f"{type(exc).__name__}: {exc}")

        if docs:
            try:
                self.search_client.upsert_documents(self.index_name, docs)
                for jid in ready_ids:
                    self.store.complete_job(jid, status="done")
            except Exception as exc:
                logger.exception("Batched Meilisearch upsert failed (%d docs)", len(docs))
                for jid in ready_ids:
                    self.store.fail_job(jid, f"{type(exc).__name__}: {exc}")
        return len(claimed)

    def drain(self, *, batch_size: int = 250) -> int:
        total = 0
        while True:
            n = self.run_batch(batch_size=batch_size)
            if n == 0:
                break
            total += n
        return total


def _main() -> None:
    parser = argparse.ArgumentParser(description="AmberIndex Stage 3 Meilisearch projector worker")
    parser.add_argument("--config", type=str, default=None)
    parser.add_argument("--reindex-full", action="store_true")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    cfg = load_config(args.config)
    adapter = MeilisearchAdapter(cfg.meilisearch.url, cfg.meilisearch.api_key)

    with Database.from_config(cfg.database) as db:
        store = PostgresCatalogStore(db)
        projector = MeilisearchProjector(
            store,
            adapter,
            index_name=cfg.meilisearch.index_name,
            embedding_dimensions=cfg.meilisearch.embedding_dimensions,
            locality=cfg.meilisearch.locality,
            allow_sensitive_on_local=cfg.privacy.allow_sensitive_on_local,
            desensitize_remote_requests=cfg.privacy.desensitize_remote_requests,
            remote_tier0_policy=cfg.privacy.remote_tier0_policy,
            custom_redact_patterns=cfg.privacy.custom_redact_patterns,
            privacy_config=cfg.privacy,
        )
        projector.configure_index()
        if args.reindex_full:
            n = projector.reindex_all(full=True)
            logger.info("Reindexed %d documents into %s.", n, cfg.meilisearch.index_name)
            return
        if args.once:
            n = projector.drain(batch_size=cfg.worker.projector_batch_size)
            logger.info("Projected %d queued objects.", n)
            return
        while True:
            if projector.run_batch(batch_size=cfg.worker.projector_batch_size) == 0:
                time.sleep(cfg.worker.poll_interval_seconds)


if __name__ == "__main__":
    _main()
