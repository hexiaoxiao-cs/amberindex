"""Generic PostgreSQL SKIP LOCKED DAG worker runner for Stage 1 & Stage 2 plugins."""

from __future__ import annotations

import argparse
import contextlib
import logging
import signal
import threading
import time
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Literal

from amberindex.catalog import CatalogStore
from amberindex.config import AmberindexConfig, EndpointLocality, load_config
from amberindex.factories import build_catalog_store
from amberindex.plugins import build_default_registry
from amberindex.plugins.base import ExtractionContext, ExtractorPlugin, PluginRegistry
from amberindex.policy import PrivacyPolicy, PrivacyTier, load_policy

logger = logging.getLogger(__name__)


class Worker:
    """Executes Stage 1 and Stage 2 DAG jobs from PostgreSQL via `FOR UPDATE SKIP LOCKED`."""

    def __init__(
        self,
        store: CatalogStore,
        registry: PluginRegistry,
        config: AmberindexConfig,
        policy: PrivacyPolicy,
        *,
        volume_roots: Mapping[str, Path] | None = None,
    ) -> None:
        self.store = store
        self.registry = registry
        self.config = config
        self.policy = policy
        self.volume_roots: dict[str, Path] = {
            "NAS-HOT": config.paths.nas_hot_root,
            "STAGING": config.paths.staging_root,
        }
        if volume_roots:
            for vol_id, root in volume_roots.items():
                self.volume_roots[vol_id] = Path(root)
        self._vol_cache_lock = threading.Lock()
        self._vol_cache: dict[str, dict[str, Any]] = {}
        self._vol_cache_ts: float = 0.0

    def _get_volume_cached(self, volume_id: str) -> dict[str, Any] | None:
        now = time.monotonic()
        with self._vol_cache_lock:
            if self._vol_cache_ts > 0.0 and now - self._vol_cache_ts <= 30.0:
                return self._vol_cache.get(volume_id)
        # Fetch outside lock to avoid blocking concurrent worker threads during DB query
        fresh = {str(v["volume_id"]): v for v in self.store.list_volumes()}
        with self._vol_cache_lock:
            self._vol_cache = fresh
            self._vol_cache_ts = time.monotonic()
            return self._vol_cache.get(volume_id)

    def close(self) -> None:
        """Cleanly terminate persistent plugin resources (e.g., ExifTool subprocess, HTTP pools)."""
        for plugin in self.registry.all_plugins():
            close_fn = getattr(plugin, "close", None)
            if callable(close_fn):
                with contextlib.suppress(Exception):
                    close_fn()

    def _resolve_online_source(self, sha256: str) -> tuple[str, Path | None]:
        """Locate an online (`hot` or `staging`) loose file on disk (NEVER on cold LTFS tape)."""
        locs = self.store.list_locations_for_sha256(sha256, active_only=True)
        first_rel = str(locs[0]["rel_path"]) if locs else ""

        for loc in locs:
            vol = self._get_volume_cached(str(loc["volume_id"]))
            if vol is None or vol["tier"] not in {"hot", "staging"}:
                continue
            if loc["container_path"]:
                # Packed inside `.tar` container; online loose source may still exist on NAS-HOT
                continue
            root = self.volume_roots.get(str(loc["volume_id"]))
            if root is None and isinstance(vol.get("meta"), dict) and vol["meta"].get("root"):
                root = Path(str(vol["meta"]["root"]))
            if root is None:
                continue
            resolved_root = root.resolve()
            raw_candidate = resolved_root / str(loc["rel_path"])
            if raw_candidate.is_symlink():
                continue
            candidate = raw_candidate.resolve()
            if (
                candidate.is_relative_to(resolved_root)
                and candidate != resolved_root
                and candidate.is_file()
            ):
                return str(loc["rel_path"]), candidate

        return first_rel, None

    def _build_context(
        self, sha256: str, stage: Literal[1, 2], *, obj: dict[str, Any] | None = None
    ) -> ExtractionContext:
        resolved_obj = obj if obj is not None else self.store.get_object(sha256)
        if resolved_obj is None:
            raise KeyError(f"Object sha256={sha256} not found in catalog.")

        rel_path, online_source = self._resolve_online_source(sha256)

        # Stage 2 AI normally operates strictly on online proxy artifacts (never raw multi-GB
        # media). Exception: bounded online (`hot`/`staging`) PDFs when `pdf_send_original=True`
        # so PDF-capable VLMs inspect original multi-page PDFs directly without proxy bloat
        # (Invariant 2 still forbids cold/LTFS reads via `_resolve_online_source` & context guard).
        norm_mime = str(resolved_obj["mime_type"]).split(";", 1)[0].strip().lower()
        size_bytes = int(resolved_obj["size_bytes"])
        allow_stage2_pdf = (
            stage == 2
            and norm_mime == "application/pdf"
            and self.config.ai.pdf_send_original
            and online_source is not None
            and 0 < size_bytes <= self.config.ai.pdf_max_bytes
        )
        source_path = online_source if (stage == 1 or allow_stage2_pdf) else None

        existing_artifacts: dict[str, Path] = {}
        for art in self.store.list_artifacts(sha256):
            existing_artifacts[str(art["artifact_type"])] = (
                self.config.paths.artifacts_root / str(art["rel_path"])
            )

        existing_enrichments: dict[str, dict[str, Any]] = {}
        for enr in self.store.list_enrichments(sha256):
            pname = str(enr["plugin_name"])
            if pname not in existing_enrichments:
                existing_enrichments[pname] = dict(enr["payload"])

        return ExtractionContext(
            sha256=sha256,
            rel_path=rel_path,
            mime_type=str(resolved_obj["mime_type"]),
            size_bytes=int(resolved_obj["size_bytes"]),
            privacy_tier=PrivacyTier(resolved_obj["privacy_tier"]),
            artifacts_root=self.config.paths.artifacts_root,
            config=self.config,
            policy=self.policy,
            source_path=source_path,
            existing_artifacts=existing_artifacts,
            existing_enrichments=existing_enrichments,
        )

    def _refresh_batch_stage1_flags(self, sha256: str) -> None:
        batch_ids = {
            str(loc["batch_id"])
            for loc in self.store.list_locations_for_sha256(sha256, active_only=False)
            if loc.get("batch_id")
        }
        for batch_id in batch_ids:
            batch = self.store.get_staging_batch(batch_id)
            if batch is None or batch["stage1_done"]:
                continue
            if not self.store.has_incomplete_stage1_jobs_for_batch(batch_id):
                self.store.mark_batch_stage1_done(batch_id, True)

    def _plugin_locality(self, plugin_name: str) -> EndpointLocality:
        return self.registry.plugin_locality(plugin_name, self.config)

    def _plugin_allowed_for_tier(self, plugin: ExtractorPlugin, tier: PrivacyTier) -> bool:
        priv = self.config.privacy
        return self.policy.evaluate_endpoint(
            tier,
            locality=self._plugin_locality(plugin.name),
            requires_tier2=(plugin.min_privacy_tier >= int(PrivacyTier.TIER2_AI_ALLOWED)),
            allow_sensitive_on_local=priv.allow_sensitive_on_local,
            desensitize_remote_requests=priv.desensitize_remote_requests,
            remote_tier0_policy=priv.remote_tier0_policy,
        ).allowed

    def _advance_dag(
        self,
        sha256: str,
        stage: Literal[1, 2],
        plugin_name: str,
        *,
        privacy_tier: PrivacyTier | None = None,
        mime_type: str | None = None,
    ) -> None:
        if privacy_tier is not None and mime_type is not None:
            tier = privacy_tier
            resolved_mime: str | None = mime_type
        else:
            obj = self.store.get_object(sha256)
            if obj is None:
                return
            tier = privacy_tier if privacy_tier is not None else PrivacyTier(obj["privacy_tier"])
            resolved_mime = mime_type if mime_type is not None else str(obj.get("mime_type") or "")

        ai_mime_excluded = self.policy.is_mime_excluded_from_ai(resolved_mime)

        if stage == 1:
            if not self.store.has_incomplete_stage1_jobs_for_sha256(sha256):
                self._refresh_batch_stage1_flags(sha256)
                # Dynamically enqueue Stage 2 root plugins (depends_on == ()) allowed by policy
                if not ai_mime_excluded:
                    for s2_plugin in self.registry.stage_root_plugins(2):
                        if self._plugin_allowed_for_tier(s2_plugin, tier):
                            self.store.enqueue_job(
                                sha256=sha256,
                                stage=2,
                                plugin_name=s2_plugin.name,
                            )
                self.store.enqueue_job(sha256=sha256, stage=3, plugin_name="projector")
        elif stage == 2:
            # Dynamically enqueue downstream Stage 2 plugins whose `depends_on` are satisfied
            completed_names = {
                str(j["plugin_name"])
                for j in self.store.list_jobs(sha256=sha256, stage=2)
                if j["status"] == "done"
            }
            if not ai_mime_excluded:
                for downstream in self.registry.downstream_plugins(
                    plugin_name, stage=2, completed_names=completed_names
                ):
                    if self._plugin_allowed_for_tier(downstream, tier):
                        self.store.enqueue_job(
                            sha256=sha256,
                            stage=2,
                            plugin_name=downstream.name,
                        )
            self.store.enqueue_job(sha256=sha256, stage=3, plugin_name="projector")

    def run_once(self, stage: Literal[1, 2]) -> bool:
        """Claim and execute a single runnable job for `stage`. Returns True if a job ran."""
        plugin_names = self.registry.names_for_stage(stage)
        if not plugin_names:
            return False

        job = self.store.claim_next_job(
            stage=stage,
            plugin_names=plugin_names,
            lock_timeout_seconds=self.config.worker.lock_timeout_seconds,
        )
        if job is None:
            return False

        job_id = int(job["id"])
        sha256 = str(job["sha256"])
        plugin_name = str(job["plugin_name"])
        plugin = self.registry.get(plugin_name)

        try:
            obj = self.store.get_object(sha256)
            if obj is None:
                self.store.complete_job(job_id, status="skipped")
                return True

            tier = PrivacyTier(obj["privacy_tier"])
            # Locality-aware privacy gate: local processors may process Tier 0 when
            # `allow_sensitive_on_local=True`; remote endpoints enforce strict blocking/redaction.
            priv = self.config.privacy
            decision = self.policy.evaluate_endpoint(
                tier,
                locality=self._plugin_locality(plugin_name),
                requires_tier2=(plugin.min_privacy_tier >= int(PrivacyTier.TIER2_AI_ALLOWED)),
                allow_sensitive_on_local=priv.allow_sensitive_on_local,
                desensitize_remote_requests=priv.desensitize_remote_requests,
                remote_tier0_policy=priv.remote_tier0_policy,
            )
            if not decision.allowed:
                self.store.complete_job(job_id, status="skipped")
                self._advance_dag(
                    sha256,
                    stage,
                    plugin_name,
                    privacy_tier=tier,
                    mime_type=str(obj.get("mime_type") or ""),
                )
                return True

            if stage == 2 and self.policy.is_mime_excluded_from_ai(
                str(obj.get("mime_type") or "")
            ):
                self.store.complete_job(job_id, status="skipped")
                self._advance_dag(
                    sha256,
                    stage,
                    plugin_name,
                    privacy_tier=tier,
                    mime_type=str(obj.get("mime_type") or ""),
                )
                return True

            ctx = self._build_context(sha256, stage=stage, obj=obj)
            result = plugin.run(ctx)

            if result.skipped:
                self.store.complete_job(job_id, status="skipped")
                self._advance_dag(sha256, stage, plugin_name, privacy_tier=tier)
                return True

            # Atomic single-transaction persistence with `SELECT privacy_tier ... FOR SHARE`:
            # serializes against concurrent Tier 0 downgrades so stale Stage 1/2 output can
            # NEVER persist after an object becomes Tier 0 mid-flight.
            allow_tier0 = self._plugin_allowed_for_tier(plugin, PrivacyTier.TIER0_BLACKLIST)
            artifact_dicts = [
                {
                    "artifact_type": a.artifact_type,
                    "rel_path": a.rel_path,
                    "size_bytes": a.size_bytes,
                    "meta": a.meta,
                }
                for a in result.artifacts
            ]
            emb_model_id = (
                (result.embedding_model_id or self.config.qwen4.embedding_model)
                if result.embedding is not None
                else None
            )
            persisted, fresh_tier = self.store.commit_job_result(
                job_id=job_id,
                sha256=sha256,
                plugin_name=plugin.name,
                plugin_version=plugin.version,
                min_allowed_tier=plugin.min_privacy_tier,
                allow_tier0=allow_tier0,
                artifacts=artifact_dicts,
                payload=result.payload if result.payload else None,
                model_id=result.model_id,
                prompt_hash=result.prompt_hash,
                token_usage=result.token_usage,
                embedding=result.embedding,
                embedding_model_id=emb_model_id,
            )
            if not persisted and result.artifacts:
                # Object was downgraded to Tier 0 mid-flight: unlink any newly created proxy files
                from amberindex.scanner import _unlink_purged_artifacts

                _unlink_purged_artifacts(
                    self.config.paths.artifacts_root,
                    [a.rel_path for a in result.artifacts],
                )

            if fresh_tier is not None:
                self._advance_dag(sha256, stage, plugin_name, privacy_tier=fresh_tier)
            return True

        except Exception as exc:
            logger.exception("Job id=%s (%s) failed for sha256=%s", job_id, plugin_name, sha256)
            self.store.fail_job(job_id, f"{type(exc).__name__}: {exc}")
            return True

    def drain_stage(
        self,
        stage: Literal[1, 2],
        *,
        max_jobs: int | None = None,
        concurrency: int = 1,
    ) -> int:
        """Process currently pending jobs for `stage` with independent non-blocking worker loops."""
        if concurrency <= 1:
            processed = 0
            while max_jobs is None or processed < max_jobs:
                if not self.run_once(stage):
                    break
                processed += 1
            return processed

        # Independent worker loops eliminate straggler head-of-line blocking when one job is slow.
        counter_lock = threading.Lock()
        claimed_slots = [0]
        processed = [0]

        def _drain_loop() -> None:
            while True:
                if max_jobs is not None:
                    with counter_lock:
                        if claimed_slots[0] >= max_jobs:
                            return
                        claimed_slots[0] += 1
                if not self.run_once(stage):
                    if max_jobs is not None:
                        with counter_lock:
                            claimed_slots[0] = max(0, claimed_slots[0] - 1)
                    return
                with counter_lock:
                    processed[0] += 1

        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            futs = [pool.submit(_drain_loop) for _ in range(concurrency)]
            for fut in futs:
                fut.result()
        return processed[0]

    def run_forever(
        self,
        stage: Literal[1, 2],
        *,
        concurrency: int | None = None,
        stop_event: threading.Event | None = None,
    ) -> None:
        """Continuously poll PostgreSQL SKIP LOCKED queue with independent worker threads."""
        workers = max(
            1,
            concurrency
            if concurrency is not None
            else self.config.worker.concurrency_for_stage(stage),
        )
        poll_s = self.config.worker.poll_interval_seconds
        logger.info("Starting AmberIndex Stage %d worker (concurrency=%d)...", stage, workers)

        def _loop() -> None:
            while stop_event is None or not stop_event.is_set():
                if not self.run_once(stage):
                    if stop_event is not None:
                        stop_event.wait(poll_s)
                    else:
                        time.sleep(poll_s)

        if workers <= 1:
            _loop()
            return

        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [pool.submit(_loop) for _ in range(workers)]
            for fut in futs:
                fut.result()


def _main() -> None:
    parser = argparse.ArgumentParser(description="AmberIndex Stage 1 / Stage 2 DAG worker")
    parser.add_argument("--stage", type=int, choices=(1, 2), required=True)
    parser.add_argument("--config", type=str, default=None)
    parser.add_argument("--once", action="store_true", help="Drain pending jobs and exit")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    cfg = load_config(args.config)
    policy = load_policy(cfg.paths.policy_file)
    registry = build_default_registry()

    stop_event = threading.Event()

    def _handle_signal(_signum: int, _frame: Any) -> None:
        logger.info("Shutdown signal received; finishing in-flight jobs cleanly...")
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    store, db = build_catalog_store(cfg, open_pool=True)
    worker = Worker(store, registry, cfg, policy)
    stage: Literal[1, 2] = 1 if args.stage == 1 else 2
    try:
        if args.once:
            count = worker.drain_stage(
                stage, concurrency=cfg.worker.concurrency_for_stage(stage)
            )
            logger.info("Drained %d Stage %d jobs.", count, stage)
        else:
            worker.run_forever(stage, stop_event=stop_event)
    finally:
        worker.close()
        if db is not None:
            db.close()


if __name__ == "__main__":
    _main()
