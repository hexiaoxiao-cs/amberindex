"""Health, Dashboard Status, Volumes, Staging Batches, and Operational Action routes."""

from __future__ import annotations

import threading
import time
import weakref
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from amberindex.compliance import ComplianceEvaluator
from amberindex.desensitize import build_desensitizer
from amberindex.fs_utils import query_bareos_uncopied_jobs
from amberindex.storage_guard import assert_not_readonly_storage
from amberindex.web.deps import (
    ScanActionRequest,
    ServicesDep,
    iso_format,
    probe_http,
    require_auth,
    require_csrf_action,
    watermark_level,
)

router = APIRouter(tags=["operations"])

_COMPLIANCE_CACHE_TTL_SECONDS = 15.0
_COMPLIANCE_CACHE_LOCK = threading.Lock()
_COMPLIANCE_EVAL_LOCK = threading.Lock()
_COMPLIANCE_CACHE: dict[
    tuple[int, int, bool, bool], tuple[float, weakref.ref[Any], weakref.ref[Any], dict[str, Any]]
] = {}
_REINDEX_LOCK = threading.Lock()


def invalidate_compliance_cache() -> None:
    """Clear the short-lived Dashboard compliance response cache after state mutations."""
    with _COMPLIANCE_CACHE_LOCK:
        _COMPLIANCE_CACHE.clear()


@router.get("/api/health", dependencies=[Depends(require_auth)])
def api_health(svc: ServicesDep) -> dict[str, Any]:
    if svc.health_probe_fn is not None:
        return svc.health_probe_fn()

    pg_ok = True
    pg_err: str | None = None
    if svc._db is not None:
        try:
            pg_ok = svc._db.health_check()
        except Exception as exc:
            pg_ok = False
            pg_err = type(exc).__name__

    probe_urls: dict[str, str] = {
        "meilisearch": svc.config.meilisearch.url.rstrip("/") + "/health",
        "tika": svc.config.tika.url.rstrip("/") + "/tika",
    }
    if svc.config.ntfy.enabled:
        probe_urls["ntfy"] = svc.config.ntfy.url.rstrip("/") + "/v1/health"

    results: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=len(probe_urls)) as pool:
        futs = {name: pool.submit(probe_http, url) for name, url in probe_urls.items()}
        for name, fut in futs.items():
            results[name] = fut.result()

    return {
        "postgres": {"ok": pg_ok, **({"error": pg_err} if pg_err else {})},
        "meilisearch": results["meilisearch"],
        "tika": results["tika"],
        "ntfy": results.get("ntfy", {"ok": True, "disabled": True}),
    }


@router.get("/api/status", dependencies=[Depends(require_auth)])
def api_status(svc: ServicesDep) -> dict[str, Any]:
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
            "level": watermark_level(pct, cfg),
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

    cat_stats = svc.store.get_catalog_stats()
    raw_jobs = svc.store.count_jobs_by_stage_and_status()
    jobs_summary = {
        f"stage{stage}": {
            st: raw_jobs.get((stage, st), 0)
            for st in ("pending", "running", "done", "skipped", "failed")
        }
        for stage in (1, 2, 3)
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
            bareos_info = {"engine": cfg.tape.track1_engine, "error": type(exc).__name__}

    all_volumes = svc.store.list_volumes()
    cold_volumes_count = sum(1 for v in all_volumes if v.get("tier") == "cold")

    return {
        "app_title": cfg.web.title,
        "staging": staging_info,
        "catalog": {
            "total_objects": int(cat_stats["total_objects"]),
            "total_unique_bytes": int(cat_stats["total_unique_bytes"]),
            "privacy_tiers": dict(cat_stats["privacy_tiers"]),
            "volumes_count": len(all_volumes),
            "cold_volumes_count": cold_volumes_count,
            "pending_batches_count": len(svc.store.list_staging_batches(unevicted_only=True)),
        },
        "jobs": jobs_summary,
        "track1": bareos_info,
        "abort_flag_active": cfg.paths.abort_flag_file.exists(),
    }


@router.get("/api/compliance", dependencies=[Depends(require_auth)])
def api_compliance(
    svc: ServicesDep,
    refresh: bool = Query(default=False),
) -> dict[str, Any]:
    """Evaluate 3-2-1-1-0 Protection Profiles across NAS, Blu-ray, Offsite NAS, LTO & Bareos."""
    core = svc.as_core_services()
    must_desensitize = core.must_desensitize_web()
    allow_tier0 = core.can_expose_tier0_on_web()
    key = (id(svc.store), id(svc.policy), must_desensitize, allow_tier0)

    def _get_cached() -> dict[str, Any] | None:
        now = time.monotonic()
        with _COMPLIANCE_CACHE_LOCK:
            cached = _COMPLIANCE_CACHE.get(key)
            if (
                cached is not None
                and now - cached[0] < _COMPLIANCE_CACHE_TTL_SECONDS
                and cached[1]() is svc.store
                and cached[2]() is svc.policy
            ):
                return cached[3]
        return None

    if not refresh:
        hit = _get_cached()
        if hit is not None:
            return hit

    # Singleflight evaluation prevents concurrent dashboard stampedes on 1M+ file catalogs
    with _COMPLIANCE_EVAL_LOCK:
        if not refresh:
            hit = _get_cached()
            if hit is not None:
                return hit

        payload = (
            ComplianceEvaluator(svc.store, svc.policy)
            .evaluate(include_all_objects=False, sample_limit=100)
            .to_dict(include_objects=True, expose_tier0_paths=allow_tier0)
        )
        if must_desensitize:
            payload = build_desensitizer(
                privacy_config=svc.config.privacy
            ).desensitize_payload(payload)

        finished_at = time.monotonic()
        with _COMPLIANCE_CACHE_LOCK:
            _COMPLIANCE_CACHE[key] = (
                finished_at,
                weakref.ref(svc.store),
                weakref.ref(svc.policy),
                payload,
            )
        return payload


@router.get("/api/volumes", dependencies=[Depends(require_auth)])
def api_volumes(svc: ServicesDep) -> dict[str, Any]:
    file_counts = svc.store.get_volume_file_counts()
    items: list[dict[str, Any]] = []
    for vol in svc.store.list_volumes():
        vid = str(vol["volume_id"])
        cap = vol.get("capacity_bytes")
        used = int(vol.get("used_bytes") or 0)
        pct = round((used / int(cap)) * 100.0, 2) if cap and int(cap) > 0 else None
        meta = dict(vol.get("meta") or {})
        items.append(
            {
                "volume_id": vid,
                "pair_id": vol.get("pair_id"),
                "driver": str(vol["driver"]),
                "tier": str(vol["tier"]),
                "status": str(vol["status"]),
                "media_class": meta.get("media_class"),
                "geo_zone": meta.get("geo_zone"),
                "label": meta.get("label") or vid,
                "capacity_bytes": int(cap) if cap is not None else None,
                "used_bytes": used,
                "usage_percent": pct,
                "encryption_kad": vol.get("encryption_kad"),
                "active_files_count": int(file_counts.get(vid, 0)),
                "updated_at": iso_format(vol.get("updated_at")),
            }
        )
    return {"volumes": items}


@router.get("/api/batches", dependencies=[Depends(require_auth)])
def api_batches(svc: ServicesDep) -> dict[str, Any]:
    try:
        engine = svc.as_core_services().build_eviction_engine()
    except RuntimeError:
        engine = None
    items: list[dict[str, Any]] = []
    for batch in svc.store.list_staging_batches(unevicted_only=False):
        bid = str(batch["batch_id"])
        if batch.get("evicted_at") is not None:
            can_evict, reason, under_rep = False, "already_evicted", 0
        else:
            if engine is not None:
                can_evict, reason = engine.evaluate_batch_eviction(bid)
            else:
                can_evict, reason = False, "archiver_not_installed"
            if reason == "dual_copy_verified":
                under_rep = 0
            elif reason.startswith("under_replicated_files:"):
                under_rep = int(reason.split(":", 1)[1])
            else:
                under_rep = svc.store.count_under_replicated_files_in_batch(bid)
        items.append(
            {
                "batch_id": bid,
                "pair_id": str(batch["pair_id"]),
                "total_bytes": int(batch["total_bytes"]),
                "stage1_done": bool(batch["stage1_done"]),
                "copy_a_volume": batch.get("copy_a_volume"),
                "copy_a_verified": iso_format(batch.get("copy_a_verified")),
                "copy_b_volume": batch.get("copy_b_volume"),
                "copy_b_verified": iso_format(batch.get("copy_b_verified")),
                "evicted_at": iso_format(batch.get("evicted_at")),
                "created_at": iso_format(batch.get("created_at")),
                "under_replicated_files": under_rep,
                "can_evict": can_evict,
                "eviction_status": reason,
            }
        )
    return {"batches": items}


@router.post("/api/actions/scan", dependencies=[Depends(require_csrf_action)])
def api_action_scan(
    req: ScanActionRequest,
    svc: ServicesDep,
) -> dict[str, Any]:
    vol_id = req.volume.upper()
    if vol_id not in {"NAS-HOT", "STAGING"} and vol_id not in svc.volume_roots:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Only online disk volumes (NAS-HOT, STAGING) may be scanned, got {vol_id!r}"
            ),
        )
    root_dir = svc.volume_roots.get(
        vol_id,
        svc.config.paths.staging_root if vol_id == "STAGING" else svc.config.paths.nas_hot_root,
    )
    if not root_dir.is_dir():
        raise HTTPException(status_code=400, detail=f"Scan root does not exist: {root_dir}")

    scanner = svc.as_core_services().build_scanner()
    stats = scanner.scan_volume(
        volume_id=vol_id,
        root_dir=root_dir,
        tier="staging" if vol_id == "STAGING" else "hot",
    )
    invalidate_compliance_cache()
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


@router.post("/api/actions/reindex", dependencies=[Depends(require_csrf_action)])
def api_action_reindex(svc: ServicesDep) -> dict[str, Any]:
    if not _REINDEX_LOCK.acquire(blocking=False):
        raise HTTPException(
            status_code=409,
            detail="A Meilisearch full reindex is already in progress.",
        )
    try:
        count = svc.as_core_services().reindex(full=True)
    finally:
        _REINDEX_LOCK.release()
    return {"index_name": svc.config.meilisearch.index_name, "reindexed": count}


@router.post("/api/actions/abort", dependencies=[Depends(require_csrf_action)])
def api_action_abort(svc: ServicesDep) -> dict[str, Any]:
    flag = svc.config.paths.abort_flag_file
    assert_not_readonly_storage(flag, config=svc.config, operation="write abort flag")
    flag.parent.mkdir(parents=True, exist_ok=True)
    flag.write_text("abort\n", encoding="utf-8")
    return {"ok": True, "abort_flag_file": str(flag)}


@router.post("/api/actions/evict", dependencies=[Depends(require_csrf_action)])
def api_action_evict(svc: ServicesDep) -> dict[str, Any]:
    try:
        engine = svc.as_core_services().build_eviction_engine()
    except RuntimeError as exc:
        raise HTTPException(status_code=501, detail=str(exc)) from exc
    res = engine.evict_eligible_batches()
    invalidate_compliance_cache()
    return {
        "evicted_batches": list(res.evicted_batches),
        "blocked_batches": dict(res.blocked_batches),
        "freed_bytes": res.freed_bytes,
    }


@router.post("/api/actions/bareos/sync", dependencies=[Depends(require_csrf_action)])
def api_action_bareos_sync(svc: ServicesDep) -> dict[str, Any]:
    try:
        from amberindex.bareos_sync import BareosCatalogSyncer
    except ModuleNotFoundError as exc:
        raise HTTPException(
            status_code=501,
            detail="Bareos catalog sync requires the `amberindex-connectors` package.",
        ) from exc
    dsn = svc.config.bareos.catalog_dsn or svc.config.database.track1_catalog_dsn
    if not dsn:
        raise HTTPException(
            status_code=400,
            detail=(
                "Bareos catalog DSN not configured "
                "(`bareos.catalog_dsn` or `database.bareos_dsn`)."
            ),
        )
    res = BareosCatalogSyncer(svc.store, svc.config, svc.policy).sync()
    invalidate_compliance_cache()
    return {
        "rows_scanned": res.rows_scanned,
        "matched_by_sha256": res.matched_by_sha256,
        "matched_by_lstat_path": res.matched_by_lstat_path,
        "offline_objects_created": res.offline_objects_created,
        "locations_upserted": res.locations_upserted,
        "spanning_files_mapped": res.spanning_files_mapped,
        "volumes_registered": res.volumes_registered,
        "stale_volumes_evicted": list(res.stale_volumes_evicted),
        "projector_jobs_enqueued": res.projector_jobs_enqueued,
    }
