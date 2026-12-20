"""FastAPI backend powering the AmberIndex Web UI.

Strict architectural invariants enforced on every HTTP endpoint:
- Invariant 1 (PostgreSQL SoT): Search results are always enriched live from PostgreSQL.
- Invariant 3 (Dual-Copy Eviction Lock): `/api/actions/evict` delegates to `EvictionEngine`.
- Invariant 5 (Default-Deny Privacy): Tier 0 objects NEVER expose enrichments, text, embeddings,
  or proxy artifacts (`/api/artifacts/...` returns 403 Forbidden for Tier 0).
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from amberindex.catalog import CatalogStore, PostgresCatalogStore
from amberindex.config import AmberindexConfig, load_config
from amberindex.db import Database
from amberindex.notify import Notifier, NtfyNotifier
from amberindex.policy import PrivacyPolicy, PrivacyTier, load_policy
from amberindex.projector import MeilisearchAdapter, MeilisearchProjector, SearchIndexClient
from amberindex.scanner import Scanner
from amberindex.tape.driver import DiskUsage, get_filesystem_usage
from amberindex.tape.watermark import (
    BaculaUncopiedSummary,
    EvictionEngine,
    query_bareos_uncopied_jobs,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"


class PolicyCheckRequest(BaseModel):
    path: str
    mime_type: str | None = None
    is_dir: bool = False


class ScanActionRequest(BaseModel):
    volume: str = "NAS-HOT"


@dataclass(slots=True)
class WebServices:
    """Dependency bundle backing FastAPI endpoints (production or test-injected)."""

    config: AmberindexConfig
    policy: PrivacyPolicy
    store: CatalogStore
    search_client: SearchIndexClient
    notifier: Notifier
    volume_roots: dict[str, Path] = field(default_factory=dict)
    usage_provider: Callable[[Path], DiskUsage] = get_filesystem_usage
    bacula_provider: Callable[[], BaculaUncopiedSummary] | None = None
    embed_query_fn: Callable[[str], list[float] | None] | None = None
    health_probe_fn: Callable[[], dict[str, Any]] | None = None
    _db: Database | None = None


def _iso(value: Any) -> str | None:
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value) if value is not None else None


def _probe_http(url: str, *, timeout: float = 1.5) -> dict[str, Any]:
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(url)
            return {"ok": resp.status_code < 400, "status_code": resp.status_code}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def _embed_query_local(cfg: AmberindexConfig, query: str) -> list[float] | None:
    try:
        url = cfg.qwen4.base_url.rstrip("/") + "/embeddings"
        headers = {
            "Authorization": f"Bearer {cfg.qwen4.api_key}",
            "Content-Type": "application/json",
        }
        with httpx.Client(timeout=min(15.0, cfg.qwen4.timeout_seconds)) as client:
            resp = client.post(
                url,
                json={"model": cfg.qwen4.embedding_model, "input": query},
                headers=headers,
            )
            resp.raise_for_status()
            return [float(x) for x in resp.json()["data"][0]["embedding"]]
    except Exception:
        return None


def _watermark_level(pct: float, cfg: AmberindexConfig) -> str:
    wm = cfg.watermark
    if pct >= wm.circuit_breaker_percent:
        return "circuit_breaker"
    if pct >= wm.high_percent:
        return "high"
    if pct >= wm.warn_percent:
        return "warn"
    return "green"


def _pick_thumbnail_artifact(artifacts: list[dict[str, Any]]) -> str | None:
    present = {str(a["artifact_type"]) for a in artifacts}
    for preferred in ("thumb_webp", "storyboard_3x3", "vlm_proxy_1024"):
        if preferred in present:
            return preferred
    return None


def create_app(
    *,
    services: WebServices | None = None,
    config_path: str | Path | None = None,
) -> FastAPI:
    """Create the FastAPI application serving both REST API and lightweight SPA frontend."""
    holder: dict[str, WebServices] = {}

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if services is not None:
            holder["svc"] = services
            yield
            return

        cfg = load_config(config_path)
        policy = load_policy(cfg.paths.policy_file)
        db = Database.from_config(cfg.database, open_pool=True)
        holder["svc"] = WebServices(
            config=cfg,
            policy=policy,
            store=PostgresCatalogStore(db),
            search_client=MeilisearchAdapter(cfg.meilisearch.url, cfg.meilisearch.api_key),
            notifier=NtfyNotifier(cfg.ntfy),
            volume_roots={
                "NAS-HOT": cfg.paths.nas_hot_root,
                "STAGING": cfg.paths.staging_root,
            },
            _db=db,
        )
        try:
            yield
        finally:
            db.close()

    app = FastAPI(
        title="AmberIndex",
        description="Privacy-first tiered cold archive & local multimodal search UI",
        version="0.1.0",
        lifespan=lifespan,
    )

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    def _svc() -> WebServices:
        if "svc" not in holder:
            if services is not None:
                holder["svc"] = services
            else:
                raise HTTPException(status_code=503, detail="Services not initialized")
        return holder["svc"]

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def index_page() -> HTMLResponse:
        index_file = STATIC_DIR / "index.html"
        if not index_file.is_file():
            raise HTTPException(status_code=404, detail="Web UI assets not found")
        return HTMLResponse(index_file.read_text(encoding="utf-8"))

    @app.get("/api/health")
    def api_health() -> dict[str, Any]:
        svc = _svc()
        if svc.health_probe_fn is not None:
            return svc.health_probe_fn()

        pg_ok = True
        pg_err: str | None = None
        if svc._db is not None:
            try:
                pg_ok = svc._db.health_check()
            except Exception as exc:
                pg_ok = False
                pg_err = f"{type(exc).__name__}: {exc}"

        meili = _probe_http(svc.config.meilisearch.url.rstrip("/") + "/health")
        tika = _probe_http(svc.config.tika.url.rstrip("/") + "/tika")
        ntfy = (
            _probe_http(svc.config.ntfy.url.rstrip("/") + "/v1/health")
            if svc.config.ntfy.enabled
            else {"ok": True, "disabled": True}
        )
        return {
            "postgres": {"ok": pg_ok, **({"error": pg_err} if pg_err else {})},
            "meilisearch": meili,
            "tika": tika,
            "ntfy": ntfy,
        }

    @app.get("/api/status")
    def api_status() -> dict[str, Any]:
        svc = _svc()
        cfg = svc.config

        staging_root = cfg.paths.staging_root
        if staging_root.exists():
            usage = svc.usage_provider(staging_root)
            pct = round(usage.usage_percent, 2)
            staging_info = {
                "exists": True,
                "used_bytes": usage.used_bytes,
                "free_bytes": usage.free_bytes,
                "total_bytes": usage.total_bytes,
                "usage_percent": pct,
                "level": _watermark_level(pct, cfg),
                "circuit_breaker_active": cfg.paths.circuit_breaker_flag_file.exists(),
                "thresholds": {
                    "warn_percent": cfg.watermark.warn_percent,
                    "high_percent": cfg.watermark.high_percent,
                    "circuit_breaker_percent": cfg.watermark.circuit_breaker_percent,
                },
            }
        else:
            staging_info = {
                "exists": False,
                "used_bytes": 0,
                "free_bytes": 0,
                "total_bytes": 0,
                "usage_percent": 0.0,
                "level": "green",
                "circuit_breaker_active": cfg.paths.circuit_breaker_flag_file.exists(),
                "thresholds": {
                    "warn_percent": cfg.watermark.warn_percent,
                    "high_percent": cfg.watermark.high_percent,
                    "circuit_breaker_percent": cfg.watermark.circuit_breaker_percent,
                },
            }

        objects = svc.store.list_objects()
        tier_counts = {"tier0": 0, "tier1": 0, "tier2": 0}
        total_bytes = 0
        for obj in objects:
            total_bytes += int(obj["size_bytes"])
            t = int(obj["privacy_tier"])
            if t == 0:
                tier_counts["tier0"] += 1
            elif t == 1:
                tier_counts["tier1"] += 1
            else:
                tier_counts["tier2"] += 1

        raw_jobs = svc.store.count_jobs_by_stage_and_status()
        jobs_summary: dict[str, dict[str, int]] = {}
        for stage in (1, 2, 3):
            jobs_summary[f"stage{stage}"] = {
                st: raw_jobs.get((stage, st), 0)
                for st in ("pending", "running", "done", "skipped", "failed")
            }

        bareos_info: dict[str, Any] | None = None
        if svc.bacula_provider is not None:
            b = svc.bacula_provider()
            bareos_info = {
                "engine": cfg.tape.track1_engine,
                "job_count": b.job_count,
                "total_bytes": b.total_bytes,
                "oldest_job_age_days": round(b.oldest_job_age_days, 2),
            }
        elif cfg.database.track1_catalog_dsn:
            try:
                b = query_bareos_uncopied_jobs(
                    cfg.database.track1_catalog_dsn,
                    disk_pool=cfg.tape.track1_disk_pool,
                )
                bareos_info = {
                    "engine": cfg.tape.track1_engine,
                    "job_count": b.job_count,
                    "total_bytes": b.total_bytes,
                    "oldest_job_age_days": round(b.oldest_job_age_days, 2),
                }
            except Exception as exc:
                bareos_info = {"engine": cfg.tape.track1_engine, "error": str(exc)}

        return {
            "app_title": cfg.web.title,
            "staging": staging_info,
            "catalog": {
                "total_objects": len(objects),
                "total_unique_bytes": total_bytes,
                "privacy_tiers": tier_counts,
                "volumes_count": len(svc.store.list_volumes()),
                "cold_volumes_count": len(svc.store.list_volumes(tier="cold")),
                "pending_batches_count": len(
                    svc.store.list_staging_batches(unevicted_only=True)
                ),
            },
            "jobs": jobs_summary,
            "track1": bareos_info,
            "abort_flag_active": cfg.paths.abort_flag_file.exists(),
        }

    @app.get("/api/search")
    def api_search(
        q: str = Query(default="", max_length=500),
        tier: str | None = Query(default=None),
        volume: str | None = Query(default=None),
        doc_type: str | None = Query(default=None),
        privacy_tier: int | None = Query(default=None, ge=0, le=2),
        hybrid: bool = Query(default=False),
        limit: int = Query(default=30, ge=1, le=100),
    ) -> dict[str, Any]:
        svc = _svc()
        filters: dict[str, Any] = {}
        if tier:
            filters["tiers"] = tier
        if volume:
            filters["volume_ids"] = volume
        if doc_type:
            filters["doc_type"] = doc_type
        if privacy_tier is not None:
            filters["privacy_tier"] = privacy_tier

        query_vec: list[float] | None = None
        used_hybrid = False
        if hybrid and q.strip():
            if svc.embed_query_fn is not None:
                query_vec = svc.embed_query_fn(q)
            else:
                query_vec = _embed_query_local(svc.config, q)
            used_hybrid = query_vec is not None

        hits = svc.search_client.search(
            svc.config.meilisearch.index_name,
            q,
            filters=filters or None,
            vector=query_vec,
            hybrid=used_hybrid,
            limit=limit,
        )

        # Enrich hits live from PostgreSQL SoT and strictly enforce Tier 0 zero-leakage!
        enriched_hits: list[dict[str, Any]] = []
        for hit in hits:
            sha = str(hit["id"])
            obj = svc.store.get_object(sha)
            if obj is None:
                continue

            ptier = PrivacyTier(int(obj["privacy_tier"]))
            live_locs = svc.store.list_locations_for_sha256(sha, active_only=True)
            paths = sorted({str(loc["rel_path"]) for loc in live_locs})
            filenames = sorted({Path(p).name for p in paths if p})
            volume_ids = sorted({str(loc["volume_id"]) for loc in live_locs})
            tiers: list[str] = []
            verified_cold_vols: set[str] = set()
            for loc in live_locs:
                vol = svc.store.get_volume(str(loc["volume_id"]))
                if vol is not None:
                    if str(vol["tier"]) not in tiers:
                        tiers.append(str(vol["tier"]))
                    if vol["tier"] == "cold" and loc.get("verified_at") is not None:
                        verified_cold_vols.add(str(vol["volume_id"]))

            item: dict[str, Any] = {
                "sha256": sha,
                "filenames": filenames,
                "paths": paths,
                "volume_ids": volume_ids,
                "tiers": tiers,
                "size_bytes": int(obj["size_bytes"]),
                "mime_type": str(obj["mime_type"]),
                "privacy_tier": int(ptier),
                "verified_cold_copies": len(verified_cold_vols),
                "has_av1_online": bool(hit.get("has_av1_online", False)),
                "thumbnail_url": None,
                "doc_type": None,
                "summary": None,
                "tags": [],
                "taken_year": None,
            }

            if ptier > PrivacyTier.TIER0_BLACKLIST:
                artifacts = svc.store.list_artifacts(sha)
                thumb_type = _pick_thumbnail_artifact(artifacts)
                if thumb_type is not None:
                    item["thumbnail_url"] = f"/api/artifacts/{sha}/{thumb_type}"
                item["doc_type"] = hit.get("doc_type")
                item["summary"] = hit.get("summary")
                item["tags"] = list(hit.get("tags") or [])
                item["taken_year"] = hit.get("taken_year")

            enriched_hits.append(item)

        return {
            "query": q,
            "hybrid_used": used_hybrid,
            "total": len(enriched_hits),
            "hits": enriched_hits,
        }

    @app.get("/api/objects/{sha256}")
    def api_object_detail(sha256: str) -> dict[str, Any]:
        svc = _svc()
        obj = svc.store.get_object(sha256)
        if obj is None:
            raise HTTPException(status_code=404, detail=f"Object not found: {sha256}")

        ptier = PrivacyTier(int(obj["privacy_tier"]))
        locations: list[dict[str, Any]] = []
        restore_commands: list[dict[str, str]] = []
        seen_vols: set[str] = set()

        for loc in svc.store.list_locations_for_sha256(sha256, active_only=False):
            vol = svc.store.get_volume(str(loc["volume_id"]))
            vol_tier = str(vol["tier"]) if vol is not None else "unknown"
            vol_status = str(vol["status"]) if vol is not None else "unknown"
            locations.append(
                {
                    "id": loc.get("id"),
                    "volume_id": str(loc["volume_id"]),
                    "volume_tier": vol_tier,
                    "volume_status": vol_status,
                    "container_path": str(loc["container_path"] or ""),
                    "rel_path": str(loc["rel_path"]),
                    "data_offset": loc.get("data_offset"),
                    "data_size": loc.get("data_size"),
                    "codec": str(loc.get("codec") or "none"),
                    "batch_id": loc.get("batch_id"),
                    "mtime": _iso(loc.get("mtime")),
                    "verified_at": _iso(loc.get("verified_at")),
                    "state": str(loc["state"]),
                }
            )
            if loc["state"] == "active" and str(loc["volume_id"]) not in seen_vols:
                vid = str(loc["volume_id"])
                seen_vols.add(vid)
                restore_commands.append(
                    {
                        "volume_id": vid,
                        "tier": vol_tier,
                        "command": f"amberctl restore {sha256} --volume {vid} --out ./restored",
                    }
                )

        relations = [
            {
                "source_sha256": str(r["source_sha256"]),
                "derived_sha256": str(r["derived_sha256"]),
                "relation_type": str(r["relation_type"]),
                "params": dict(r.get("params") or {}),
                "created_at": _iso(r.get("created_at")),
            }
            for r in svc.store.list_relations(sha256)
        ]

        # Enforce Invariant 5: Tier 0 NEVER exposes artifacts, enrichments, or embeddings!
        artifacts: list[dict[str, Any]] = []
        enrichments: list[dict[str, Any]] = []
        has_embedding = False

        if ptier > PrivacyTier.TIER0_BLACKLIST:
            for art in svc.store.list_artifacts(sha256):
                atype = str(art["artifact_type"])
                artifacts.append(
                    {
                        "artifact_type": atype,
                        "size_bytes": int(art["size_bytes"]),
                        "meta": dict(art.get("meta") or {}),
                        "url": f"/api/artifacts/{sha256}/{atype}",
                        "created_at": _iso(art.get("created_at")),
                    }
                )
            for enr in svc.store.list_enrichments(sha256):
                enrichments.append(
                    {
                        "plugin_name": str(enr["plugin_name"]),
                        "plugin_version": int(enr["plugin_version"]),
                        "model_id": enr.get("model_id"),
                        "prompt_hash": enr.get("prompt_hash"),
                        "token_usage": enr.get("token_usage"),
                        "payload": dict(enr.get("payload") or {}),
                        "extracted_at": _iso(enr.get("extracted_at")),
                    }
                )
            has_embedding = len(svc.store.list_embeddings(sha256)) > 0

        return {
            "object": {
                "sha256": sha256,
                "size_bytes": int(obj["size_bytes"]),
                "mime_type": str(obj["mime_type"]),
                "privacy_tier": int(ptier),
                "privacy_tier_name": ptier.name,
                "first_seen_at": _iso(obj.get("first_seen_at")),
            },
            "locations": locations,
            "relations": relations,
            "artifacts": artifacts,
            "enrichments": enrichments,
            "has_embedding": has_embedding,
            "restore_commands": restore_commands,
        }

    @app.get("/api/artifacts/{sha256}/{artifact_type}")
    def api_artifact_file(sha256: str, artifact_type: str) -> FileResponse:
        svc = _svc()
        obj = svc.store.get_object(sha256)
        if obj is None:
            raise HTTPException(status_code=404, detail="Object not found")

        # Hard Invariant 5 gate: Tier 0 NEVER serves proxy artifacts
        if PrivacyTier(int(obj["privacy_tier"])) == PrivacyTier.TIER0_BLACKLIST:
            raise HTTPException(
                status_code=403,
                detail="Artifacts are strictly forbidden for Tier 0 blacklisted objects.",
            )

        matching = [
            a for a in svc.store.list_artifacts(sha256) if str(a["artifact_type"]) == artifact_type
        ]
        if not matching:
            raise HTTPException(status_code=404, detail="Artifact not found")

        root = svc.config.paths.artifacts_root.resolve()
        target = (root / str(matching[0]["rel_path"])).resolve()
        if root not in target.parents or not target.is_file():
            raise HTTPException(status_code=404, detail="Artifact file unavailable on disk")

        media_type = None
        if target.suffix.lower() == ".webp":
            media_type = "image/webp"
        elif target.suffix.lower() == ".opus":
            media_type = "audio/ogg"
        elif target.suffix.lower() in {".jpg", ".jpeg"}:
            media_type = "image/jpeg"

        return FileResponse(
            target,
            media_type=media_type,
            headers={"Cache-Control": "public, max-age=31536000, immutable"},
        )

    @app.get("/api/volumes")
    def api_volumes() -> dict[str, Any]:
        svc = _svc()
        items: list[dict[str, Any]] = []
        for vol in svc.store.list_volumes():
            vid = str(vol["volume_id"])
            cap = vol.get("capacity_bytes")
            used = int(vol.get("used_bytes") or 0)
            pct = round((used / int(cap)) * 100.0, 2) if cap and int(cap) > 0 else None
            active_locs = svc.store.list_locations_for_volume(vid, active_only=True)
            items.append(
                {
                    "volume_id": vid,
                    "pair_id": vol.get("pair_id"),
                    "driver": str(vol["driver"]),
                    "tier": str(vol["tier"]),
                    "status": str(vol["status"]),
                    "capacity_bytes": int(cap) if cap is not None else None,
                    "used_bytes": used,
                    "usage_percent": pct,
                    "encryption_kad": vol.get("encryption_kad"),
                    "active_files_count": len(active_locs),
                    "updated_at": _iso(vol.get("updated_at")),
                }
            )
        return {"volumes": items}

    @app.get("/api/batches")
    def api_batches() -> dict[str, Any]:
        svc = _svc()
        engine = EvictionEngine(
            svc.store, svc.config, svc.notifier, usage_provider=svc.usage_provider
        )
        items: list[dict[str, Any]] = []
        for batch in svc.store.list_staging_batches(unevicted_only=False):
            bid = str(batch["batch_id"])
            can_evict, reason = engine.evaluate_batch_eviction(bid)
            under_rep = svc.store.count_under_replicated_files_in_batch(bid)
            items.append(
                {
                    "batch_id": bid,
                    "pair_id": str(batch["pair_id"]),
                    "total_bytes": int(batch["total_bytes"]),
                    "stage1_done": bool(batch["stage1_done"]),
                    "copy_a_volume": batch.get("copy_a_volume"),
                    "copy_a_verified": _iso(batch.get("copy_a_verified")),
                    "copy_b_volume": batch.get("copy_b_volume"),
                    "copy_b_verified": _iso(batch.get("copy_b_verified")),
                    "evicted_at": _iso(batch.get("evicted_at")),
                    "created_at": _iso(batch.get("created_at")),
                    "under_replicated_files": under_rep,
                    "can_evict": can_evict,
                    "eviction_status": reason,
                }
            )
        return {"batches": items}

    @app.post("/api/policy/check")
    def api_policy_check(req: PolicyCheckRequest) -> dict[str, Any]:
        svc = _svc()
        try:
            decision = svc.policy.classify(
                req.path,
                mime_type=req.mime_type,
                root=svc.config.paths.nas_hot_root,
                is_dir=req.is_dir,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return {
            "normalized_path": decision.normalized_path,
            "tier": int(decision.tier),
            "tier_name": decision.tier.name,
            "matched_rule": decision.matched_rule,
            "rule_kind": decision.rule_kind,
            "reason": decision.reason,
            "capabilities": {
                "exiftool": decision.allows_exiftool,
                "tika": svc.policy.allows_tika(decision.tier),
                "proxy": decision.allows_proxy,
                "stage2_ai": decision.allows_stage2_ai,
                "meilisearch_content": decision.allows_meilisearch_content,
            },
        }

    @app.post("/api/actions/scan")
    def api_action_scan(req: ScanActionRequest) -> dict[str, Any]:
        svc = _svc()
        vol_id = req.volume.upper()
        if vol_id not in {"NAS-HOT", "STAGING"} and vol_id not in svc.volume_roots:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Only online disk volumes (NAS-HOT, STAGING) may be scanned, "
                    f"got {vol_id!r}"
                ),
            )
        root_dir = svc.volume_roots.get(
            vol_id,
            svc.config.paths.staging_root if vol_id == "STAGING" else svc.config.paths.nas_hot_root,
        )
        if not root_dir.is_dir():
            raise HTTPException(status_code=400, detail=f"Scan root does not exist: {root_dir}")

        scanner = Scanner(
            svc.store,
            svc.policy,
            artifacts_root=svc.config.paths.artifacts_root,
            chunk_size=svc.config.worker.scanner_chunk_bytes,
        )
        stats = scanner.scan_volume(
            volume_id=vol_id,
            root_dir=root_dir,
            tier="staging" if vol_id == "STAGING" else "hot",
        )
        return {
            "volume_id": stats.volume_id,
            "scanned_files": stats.scanned_files,
            "cache_hits": stats.cache_hits,
            "hashed_files": stats.hashed_files,
            "new_objects": stats.new_objects,
            "reused_objects": stats.reused_objects,
            "modified_files": stats.modified_files,
            "vanished_files": stats.vanished_files,
            "tier0_files": stats.tier0_files,
            "tier0_downgrades": stats.tier0_downgrades,
            "enqueued_stage1_jobs": stats.enqueued_stage1_jobs,
        }

    @app.post("/api/actions/reindex")
    def api_action_reindex() -> dict[str, Any]:
        svc = _svc()
        projector = MeilisearchProjector(
            svc.store,
            svc.search_client,
            index_name=svc.config.meilisearch.index_name,
            embedding_dimensions=svc.config.meilisearch.embedding_dimensions,
        )
        count = projector.reindex_all(full=True)
        return {"index_name": svc.config.meilisearch.index_name, "reindexed": count}

    @app.post("/api/actions/abort")
    def api_action_abort() -> dict[str, Any]:
        svc = _svc()
        flag = svc.config.paths.abort_flag_file
        flag.parent.mkdir(parents=True, exist_ok=True)
        flag.write_text("abort\n", encoding="utf-8")
        return {"ok": True, "abort_flag_file": str(flag)}

    @app.post("/api/actions/evict")
    def api_action_evict() -> dict[str, Any]:
        svc = _svc()
        res = EvictionEngine(
            svc.store, svc.config, svc.notifier, usage_provider=svc.usage_provider
        ).evict_eligible_batches()
        return {
            "evicted_batches": list(res.evicted_batches),
            "blocked_batches": dict(res.blocked_batches),
            "freed_bytes": res.freed_bytes,
        }

    return app
