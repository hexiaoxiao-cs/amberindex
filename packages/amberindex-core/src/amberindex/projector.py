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
import signal
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Protocol

from amberindex.catalog import CatalogStore
from amberindex.config import EndpointLocality, PrivacyRuntimeConfig, load_config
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

    def __init__(
        self,
        url: str,
        api_key: str,
        *,
        task_timeout_ms: int = 120_000,
        settings_timeout_ms: int = 600_000,
    ) -> None:
        import meilisearch  # type: ignore[import-untyped]

        self._client = meilisearch.Client(url, api_key or None)
        self._task_timeout_ms = int(task_timeout_ms)
        self._settings_timeout_ms = int(settings_timeout_ms)

    def _wait_checked(self, task_uid: int, *, timeout_in_ms: int | None = None) -> None:
        result = self._client.wait_for_task(
            task_uid,
            timeout_in_ms=timeout_in_ms or self._task_timeout_ms,
        )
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
        self._client.wait_for_task(task.task_uid, timeout_in_ms=self._settings_timeout_ms)
        idx = self._client.index(index_name)
        t1 = idx.update_filterable_attributes(list(filterable_attributes))
        self._wait_checked(t1.task_uid, timeout_in_ms=self._settings_timeout_ms)
        t2 = idx.update_searchable_attributes(list(searchable_attributes))
        self._wait_checked(t2.task_uid, timeout_in_ms=self._settings_timeout_ms)
        t3 = idx.update_embedders(
            {
                "default": {
                    "source": "userProvided",
                    "dimensions": embedding_dimensions,
                }
            }
        )
        self._wait_checked(t3.task_uid, timeout_in_ms=self._settings_timeout_ms)

    def clear_index(self, index_name: str) -> None:
        try:
            task = self._client.delete_index(index_name)
            self._client.wait_for_task(task.task_uid, timeout_in_ms=self._settings_timeout_ms)
        except Exception as exc:
            if "index_not_found" in str(exc).lower():
                return
            logger.warning(
                "Meilisearch clear_index(%s) error (%s: %s)",
                index_name,
                type(exc).__name__,
                exc,
            )
            raise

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

    def _assemble_document(
        self,
        sha256: str,
        *,
        obj: dict[str, Any],
        active_locs: Sequence[dict[str, Any]],
        relations: Sequence[dict[str, Any]],
        enrichments: Sequence[dict[str, Any]],
        embeddings: Sequence[dict[str, Any]],
        vol_map: dict[str, dict[str, Any]],
        related_locs_by_sha: dict[str, list[dict[str, Any]]],
    ) -> dict[str, Any]:
        privacy_tier = PrivacyTier(obj["privacy_tier"])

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
            vol = vol_map.get(vol_id)
            if vol is not None and str(vol["tier"]) not in tiers:
                tiers.append(str(vol["tier"]))
            container = str(loc["container_path"] or "")
            if container and container not in tar_containers:
                tar_containers.append(container)

        has_av1_online = False
        source_raw_volumes: list[str] = []
        for rel in relations:
            if rel["source_sha256"] == sha256 and rel["relation_type"] in {
                "av1_transcode",
                "immich_derived",
            }:
                for dl in related_locs_by_sha.get(str(rel["derived_sha256"]), ()):
                    dvol = vol_map.get(str(dl["volume_id"]))
                    if dvol is not None and dvol["tier"] == "hot":
                        has_av1_online = True
            if rel["derived_sha256"] == sha256:
                for sl in related_locs_by_sha.get(str(rel["source_sha256"]), ()):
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
            for enr in enrichments:
                pname = str(enr["plugin_name"])
                if pname not in latest_by_plugin:
                    latest_by_plugin[pname] = dict(enr["payload"])
            doc.update(self._registry.merge_search_fields(latest_by_plugin))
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

    def build_documents_bulk(
        self,
        sha256s: Sequence[str],
        *,
        vol_map: dict[str, dict[str, Any]] | None = None,
    ) -> dict[str, dict[str, Any]]:
        """Build search documents for many `sha256`s in ~6 bulk SQL queries (eliminates N+1)."""
        unique = list(dict.fromkeys(str(s) for s in sha256s))
        if not unique:
            return {}

        vols = (
            vol_map
            if vol_map is not None
            else {str(v["volume_id"]): v for v in self.store.list_volumes()}
        )
        objs_by_sha = self.store.get_objects_bulk(unique)
        locs_by_sha = self.store.list_locations_for_sha256s(unique, active_only=True)
        rels_by_sha = self.store.list_relations_for_sha256s(unique)
        enrs_by_sha = self.store.list_enrichments_for_sha256s(unique)
        embs_by_sha = self.store.list_embeddings_for_sha256s(unique)

        # Bulk-fetch any linked derived/source sha256 locations not already in `locs_by_sha`
        extra_related_shas: set[str] = set()
        for rel_list in rels_by_sha.values():
            for rel in rel_list:
                for cand in (str(rel["source_sha256"]), str(rel["derived_sha256"])):
                    if cand not in locs_by_sha:
                        extra_related_shas.add(cand)
        related_locs = dict(locs_by_sha)
        if extra_related_shas:
            related_locs.update(
                self.store.list_locations_for_sha256s(list(extra_related_shas), active_only=True)
            )

        out: dict[str, dict[str, Any]] = {}
        for sha in unique:
            obj = objs_by_sha.get(sha)
            if obj is None:
                continue
            out[sha] = self._assemble_document(
                sha,
                obj=obj,
                active_locs=locs_by_sha.get(sha, ()),
                relations=rels_by_sha.get(sha, ()),
                enrichments=enrs_by_sha.get(sha, ()),
                embeddings=embs_by_sha.get(sha, ()),
                vol_map=vols,
                related_locs_by_sha=related_locs,
            )
        return out

    def build_document(self, sha256: str) -> dict[str, Any]:
        docs = self.build_documents_bulk([sha256])
        if sha256 not in docs:
            raise KeyError(f"Object sha256={sha256} not found.")
        return docs[sha256]

    def project_object(self, sha256: str) -> dict[str, Any]:
        doc = self.build_document(sha256)
        self.search_client.upsert_documents(self.index_name, [doc])
        return doc

    def reindex_all(self, *, full: bool = True, batch_size: int = 250) -> int:
        """Rebuild Meilisearch cleanly using keyset pagination + bulk SQL (bounded RAM)."""
        if full:
            self.search_client.clear_index(self.index_name)
        self.configure_index()

        vol_map = {str(v["volume_id"]): v for v in self.store.list_volumes()}
        total = 0
        after_sha: str | None = None
        limit = max(1, int(batch_size))
        while True:
            page = self.store.list_objects_after(after_sha, limit=limit)
            if not page:
                break
            shas = [str(obj["sha256"]) for obj in page]
            after_sha = shas[-1]
            docs_map = self.build_documents_bulk(shas, vol_map=vol_map)
            docs_batch = [docs_map[s] for s in shas if s in docs_map]
            if docs_batch:
                self.search_client.upsert_documents(self.index_name, docs_batch)
                total += len(docs_batch)
            if len(page) < limit:
                break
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
        """Claim up to `batch_size` Stage 3 jobs in ONE query, build in bulk, and push once."""
        claimed = self.store.claim_jobs_batch(
            stage=3,
            plugin_names=("projector",),
            limit=max(1, int(batch_size)),
        )
        if not claimed:
            return 0

        shas = [str(job["sha256"]) for job in claimed]
        try:
            docs_by_sha = self.build_documents_bulk(shas)
        except Exception as exc:
            logger.exception("Bulk document build failed for %d claimed jobs", len(claimed))
            for job in claimed:
                self.store.fail_job(int(job["id"]), f"{type(exc).__name__}: {exc}")
            return len(claimed)

        docs: list[dict[str, Any]] = []
        ready_ids: list[int] = []
        seen_doc_shas: set[str] = set()
        for job in claimed:
            job_id = int(job["id"])
            sha256 = str(job["sha256"])
            doc = docs_by_sha.get(sha256)
            if doc is None:
                self.store.fail_job(job_id, f"KeyError: Object sha256={sha256} not found.")
                continue
            if sha256 not in seen_doc_shas:
                docs.append(doc)
                seen_doc_shas.add(sha256)
            ready_ids.append(job_id)

        if docs:
            try:
                self.search_client.upsert_documents(self.index_name, docs)
                self.store.complete_jobs_batch(ready_ids, status="done")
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
    from amberindex.factories import build_catalog_store, build_search_client

    adapter = build_search_client(cfg)
    store, db = build_catalog_store(cfg, open_pool=True)
    try:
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
        stop_event = threading.Event()

        def _handle_signal(_signum: int, _frame: Any) -> None:
            logger.info("Shutdown signal received; stopping projector after current batch...")
            stop_event.set()

        signal.signal(signal.SIGTERM, _handle_signal)
        signal.signal(signal.SIGINT, _handle_signal)

        while not stop_event.is_set():
            if projector.run_batch(batch_size=cfg.worker.projector_batch_size) == 0:
                stop_event.wait(cfg.worker.poll_interval_seconds)
    finally:
        if db is not None:
            db.close()


if __name__ == "__main__":
    _main()
