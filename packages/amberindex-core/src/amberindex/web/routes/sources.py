"""Generic `BackupSource` API routes (`/api/sources/*`) + `/api/immich/*` compatibility aliases."""

from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query

from amberindex.web.deps import (
    ServicesDep,
    require_auth,
    require_csrf_action,
)
from amberindex.web.routes.ops import invalidate_compliance_cache

router = APIRouter(tags=["sources"])

_SOURCE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


def _inspect_source_safe(src: Any, *, scan_disk: bool) -> Any:
    try:
        return src.inspect(scan_disk=scan_disk)
    except TypeError:
        return src.inspect()


@router.get("/api/sources", dependencies=[Depends(require_auth)])
def api_list_sources(
    svc: ServicesDep,
    scan_disk: bool = Query(default=False),
) -> dict[str, Any]:
    reg = svc.as_core_services().build_source_registry()
    return {
        "sources": [
            _inspect_source_safe(src, scan_disk=scan_disk).to_dict()
            for src in reg.list_sources()
        ]
    }


@router.get("/api/sources/{source_name}/status", dependencies=[Depends(require_auth)])
def api_source_status(
    source_name: str,
    svc: ServicesDep,
    scan_disk: bool = Query(default=False),
) -> dict[str, Any]:
    if not _SOURCE_NAME_RE.match(source_name):
        raise HTTPException(status_code=400, detail="Invalid backup source name")
    reg = svc.as_core_services().build_source_registry()
    try:
        src = reg.get(source_name)
    except KeyError as exc:
        raise HTTPException(
            status_code=404, detail=f"Unknown backup source: {source_name!r}"
        ) from exc
    return _inspect_source_safe(src, scan_disk=scan_disk).to_dict()


@router.post("/api/actions/sources/{source_name}/scan", dependencies=[Depends(require_csrf_action)])
def api_action_source_scan(source_name: str, svc: ServicesDep) -> dict[str, Any]:
    if not _SOURCE_NAME_RE.match(source_name):
        raise HTTPException(status_code=400, detail="Invalid backup source name")
    reg = svc.as_core_services().build_source_registry()
    try:
        src = reg.get(source_name)
    except KeyError as exc:
        raise HTTPException(
            status_code=404, detail=f"Unknown backup source: {source_name!r}"
        ) from exc
    # Fast DB/stat check (zero full-NAS walk before scanning!)
    insp = _inspect_source_safe(src, scan_disk=False)
    if not insp.exists:
        raise HTTPException(
            status_code=400,
            detail=f"Source {source_name!r} root does not exist: {insp.root_path}",
        )
    stats = src.scan()
    invalidate_compliance_cache()
    return {
        "source": src.name,
        "volume_id": stats.volume_id,
        "scanned_files": stats.scanned_files,
        "new_objects": stats.new_objects,
        "cache_hits": stats.cache_hits,
        "tier0_files": stats.tier0_files,
        "enqueued_stage1_jobs": stats.enqueued_stage1_jobs,
    }


@router.get("/api/immich/status", dependencies=[Depends(require_auth)])
def api_immich_status(
    svc: ServicesDep,
    scan_disk: bool = Query(default=False),
) -> dict[str, Any]:
    """Backwards-compatible Immich status endpoint powered by `SourceRegistry`."""
    reg = svc.as_core_services().build_source_registry()
    try:
        src = reg.get("immich")
    except KeyError as exc:
        raise HTTPException(
            status_code=501,
            detail="Immich connector is not installed (install package `amberindex-connectors`).",
        ) from exc
    insp = _inspect_source_safe(src, scan_disk=scan_disk)
    extra = insp.extra
    return {
        "enabled": bool(extra.get("enabled", False)),
        "volume_id": insp.volume_id,
        "upload_location": str(insp.root_path),
        "exists": insp.exists,
        "included_files": insp.included_files,
        "included_bytes": insp.included_bytes,
        "excluded_cache_files": insp.excluded_cache_files,
        "excluded_cache_bytes": insp.excluded_cache_bytes,
        "present_include_dirs": list(extra.get("present_include_dirs", [])),
        "latest_db_backup": extra.get("latest_db_backup"),
        "db_backup_count": int(extra.get("db_backup_count", 0)),
        "coverage": {
            "total_tracked_files": insp.total_tracked_files,
            "dual_copy_verified": insp.dual_copy_verified,
            "single_copy_verified": insp.single_copy_verified,
            "hot_only_unarchived": insp.hot_only_unarchived,
            "dual_copy_percent": insp.dual_copy_percent,
        },
        "warnings": list(insp.warnings),
    }


@router.post("/api/actions/immich/scan", dependencies=[Depends(require_csrf_action)])
def api_action_immich_scan(svc: ServicesDep) -> dict[str, Any]:
    """Backwards-compatible Immich scan endpoint powered by `SourceRegistry`."""
    return api_action_source_scan("immich", svc)
