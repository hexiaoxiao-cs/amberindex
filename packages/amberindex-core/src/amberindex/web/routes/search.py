"""Search, Object Inspector, and Artifact streaming routes."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse

from amberindex.compliance import infer_volume_topology
from amberindex.desensitize import build_desensitizer
from amberindex.location_fmt import (
    format_bareos_restore_command,
    parse_bareos_container_path,
)
from amberindex.policy import PrivacyTier
from amberindex.web.deps import (
    ServicesDep,
    iso_format,
    pick_thumbnail_artifact,
    require_auth,
)

router = APIRouter(tags=["search"])

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ARTIFACT_TYPE_RE = re.compile(r"^[a-z0-9_]{1,64}$")
_SAFE_ARTIFACT_MEDIA_TYPES: dict[str, str] = {
    ".webp": "image/webp",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".opus": "audio/ogg",
    ".ogg": "audio/ogg",
    ".wav": "audio/wav",
    ".mp3": "audio/mpeg",
}


def _build_where_to_find(
    sha256: str,
    active_locs: list[dict[str, Any]],
    store: Any,
    *,
    vol_map: dict[str, dict[str, Any]] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Group active locations into clear human-facing categories for Universal Search."""
    online_nas: list[dict[str, Any]] = []
    optical_worm: list[dict[str, Any]] = []
    offsite_nas: list[dict[str, Any]] = []
    cold_archive: list[dict[str, Any]] = []
    bareos_backups: list[dict[str, Any]] = []

    for loc in active_locs:
        vid = str(loc["volume_id"])
        vol = vol_map.get(vid) if vol_map is not None else store.get_volume(vid)
        topo = (
            infer_volume_topology(vol)
            if vol is not None
            else infer_volume_topology({"volume_id": vid, "driver": "posix", "tier": "hot"})
        )
        driver = topo.driver
        tier = topo.tier
        meta = dict(vol.get("meta") or {}) if vol is not None else {}
        label = topo.label
        rel_path = str(loc["rel_path"])
        container = str(loc["container_path"] or "")

        if driver in {"bareos", "bacula"}:
            parsed = parse_bareos_container_path(container) or {}
            job_id = int(parsed.get("job_id") or 0)
            bareos_backups.append(
                {
                    "volume_id": vid,
                    "label": label,
                    "tier": tier,
                    "job_id": job_id,
                    "client": str(parsed.get("client") or ""),
                    "tape_files": str(parsed.get("tape_files") or ""),
                    "part": str(parsed.get("part") or "1/1"),
                    "job_type": str(parsed.get("job_type") or "B"),
                    "pool": str(parsed.get("pool") or meta.get("pool") or ""),
                    "rel_path": rel_path,
                    "verified_at": iso_format(loc.get("verified_at")),
                    "restore_command": (
                        format_bareos_restore_command(job_id=job_id, full_path=rel_path)
                        if job_id > 0
                        else f"bconsole # locate volume {vid}"
                    ),
                }
            )
        elif topo.media_class == "optical_worm" or driver == "optical":
            optical_worm.append(
                {
                    "volume_id": vid,
                    "label": label,
                    "geo_zone": topo.geo_zone,
                    "media_profile": str(meta.get("media_profile") or "BD-R"),
                    "rel_path": rel_path,
                    "verified": loc.get("verified_at") is not None,
                    "verified_at": iso_format(loc.get("verified_at")),
                    "restore_command": (
                        f"amberctl restore {sha256} --volume {vid} --out ./restored"
                    ),
                }
            )
        elif topo.media_class == "nas_offsite" or driver == "remote_nas":
            offsite_nas.append(
                {
                    "volume_id": vid,
                    "label": label,
                    "geo_zone": topo.geo_zone,
                    "rel_path": rel_path,
                    "encrypted": bool(meta.get("encrypted_transport", True)),
                    "verified": loc.get("verified_at") is not None,
                    "verified_at": iso_format(loc.get("verified_at")),
                }
            )
        elif tier == "cold":
            cold_archive.append(
                {
                    "volume_id": vid,
                    "driver": driver,
                    "media_class": topo.media_class,
                    "geo_zone": topo.geo_zone,
                    "label": label,
                    "container_path": container,
                    "rel_path": rel_path,
                    "data_offset": loc.get("data_offset"),
                    "verified": loc.get("verified_at") is not None,
                    "verified_at": iso_format(loc.get("verified_at")),
                    "restore_command": (
                        f"amberctl restore {sha256} --volume {vid} --out ./restored"
                    ),
                }
            )
        elif tier == "hot":
            online_nas.append(
                {
                    "volume_id": vid,
                    "label": label,
                    "geo_zone": topo.geo_zone,
                    "rel_path": rel_path,
                    "tier": tier,
                }
            )

    return {
        "online_nas": online_nas,
        "optical_worm": optical_worm,
        "offsite_nas": offsite_nas,
        "cold_archive": cold_archive,
        "bareos_backups": bareos_backups,
    }


@router.get("/api/search", dependencies=[Depends(require_auth)])
def api_search(
    svc: ServicesDep,
    q: str = Query(default="", max_length=500),
    tier: str | None = Query(default=None),
    volume: str | None = Query(default=None),
    doc_type: str | None = Query(default=None),
    privacy_tier: int | None = Query(default=None, ge=0, le=2),
    hybrid: bool = Query(default=False),
    limit: int = Query(default=30, ge=1, le=100),
) -> dict[str, Any]:
    filters: dict[str, Any] = {}
    if tier:
        filters["tiers"] = tier
    if volume:
        filters["volume_ids"] = volume
    if doc_type:
        filters["doc_type"] = doc_type
    if privacy_tier is not None:
        filters["privacy_tier"] = privacy_tier

    core = svc.as_core_services()
    hits, used_hybrid = core.search_raw(q, filters=filters or None, hybrid=hybrid, limit=limit)

    allow_tier0 = core.can_expose_tier0_on_web()
    desensitizer = (
        build_desensitizer(privacy_config=svc.config.privacy)
        if core.must_desensitize_web()
        else None
    )

    # Batched PostgreSQL fetch eliminating N+1 queries on search results
    hit_shas = [str(h["id"]) for h in hits]
    objs_by_sha = svc.store.get_objects_bulk(hit_shas)
    locs_by_sha = svc.store.list_locations_for_sha256s(hit_shas, active_only=True)
    arts_by_sha = svc.store.list_artifacts_for_sha256s(hit_shas)
    vol_map = {str(v["volume_id"]): v for v in svc.store.list_volumes()}

    enriched_hits: list[dict[str, Any]] = []
    for hit in hits:
        sha = str(hit["id"])
        obj = objs_by_sha.get(sha)
        if obj is None:
            continue

        ptier = PrivacyTier(int(obj["privacy_tier"]))
        live_locs = locs_by_sha.get(sha, [])
        paths = sorted({str(loc["rel_path"]) for loc in live_locs})
        filenames = sorted({Path(p).name for p in paths if p})
        volume_ids = sorted({str(loc["volume_id"]) for loc in live_locs})
        tiers: list[str] = []
        verified_cold_vols: set[str] = set()
        for loc in live_locs:
            vol = vol_map.get(str(loc["volume_id"]))
            if vol is not None:
                if str(vol["tier"]) not in tiers:
                    tiers.append(str(vol["tier"]))
                if (
                    vol["tier"] == "cold"
                    and vol.get("driver") not in {"bareos", "bacula"}
                    and loc.get("verified_at") is not None
                ):
                    verified_cold_vols.add(str(vol["volume_id"]))

        where_to_find = _build_where_to_find(sha, live_locs, svc.store, vol_map=vol_map)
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
            "where_to_find": where_to_find,
            "thumbnail_url": None,
            "doc_type": None,
            "summary": None,
            "tags": [],
            "taken_year": None,
        }

        if ptier > PrivacyTier.TIER0_BLACKLIST or allow_tier0:
            artifacts = arts_by_sha.get(sha, [])
            thumb_type = pick_thumbnail_artifact(artifacts)
            if thumb_type is not None:
                item["thumbnail_url"] = f"/api/artifacts/{sha}/{thumb_type}"
            item["doc_type"] = hit.get("doc_type")
            item["summary"] = hit.get("summary")
            item["tags"] = list(hit.get("tags") or [])
            item["taken_year"] = hit.get("taken_year")

        if desensitizer is not None:
            item = desensitizer.desensitize_payload(item)

        enriched_hits.append(item)

    return {
        "query": q,
        "hybrid_used": used_hybrid,
        "total": len(enriched_hits),
        "hits": enriched_hits,
    }


@router.get("/api/objects/{sha256}", dependencies=[Depends(require_auth)])
def api_object_detail(
    sha256: str,
    svc: ServicesDep,
) -> dict[str, Any]:
    if not _SHA256_RE.match(sha256):
        raise HTTPException(status_code=400, detail="Invalid sha256 identifier format")
    obj = svc.store.get_object(sha256)
    if obj is None:
        raise HTTPException(status_code=404, detail=f"Object not found: {sha256}")

    core = svc.as_core_services()
    ptier = PrivacyTier(int(obj["privacy_tier"]))
    locations: list[dict[str, Any]] = []
    restore_commands: list[dict[str, str]] = []
    seen_vols: set[str] = set()

    all_locs = svc.store.list_locations_for_sha256(sha256, active_only=False)
    active_locs = [loc for loc in all_locs if loc["state"] == "active"]
    vol_map = {str(v["volume_id"]): v for v in svc.store.list_volumes()}
    for loc in all_locs:
        vol = vol_map.get(str(loc["volume_id"]))
        vol_tier = str(vol["tier"]) if vol is not None else "unknown"
        vol_status = str(vol["status"]) if vol is not None else "unknown"
        vol_driver = str(vol["driver"]) if vol is not None else "posix"
        vol_meta = dict(vol.get("meta") or {}) if vol is not None else {}
        locations.append(
            {
                "id": loc.get("id"),
                "volume_id": str(loc["volume_id"]),
                "volume_label": str(vol_meta.get("label") or loc["volume_id"]),
                "volume_driver": vol_driver,
                "volume_tier": vol_tier,
                "volume_status": vol_status,
                "container_path": str(loc["container_path"] or ""),
                "rel_path": str(loc["rel_path"]),
                "data_offset": loc.get("data_offset"),
                "data_size": loc.get("data_size"),
                "codec": str(loc.get("codec") or "none"),
                "batch_id": loc.get("batch_id"),
                "mtime": iso_format(loc.get("mtime")),
                "verified_at": iso_format(loc.get("verified_at")),
                "state": str(loc["state"]),
            }
        )
        if loc["state"] == "active" and str(loc["volume_id"]) not in seen_vols:
            vid = str(loc["volume_id"])
            seen_vols.add(vid)
            if vol_driver in {"bareos", "bacula"}:
                parsed = parse_bareos_container_path(str(loc["container_path"] or "")) or {}
                jid = int(parsed.get("job_id") or 0)
                cmd = (
                    format_bareos_restore_command(job_id=jid, full_path=str(loc["rel_path"]))
                    if jid > 0
                    else f"bconsole # locate volume {vid}"
                )
            else:
                cmd = f"amberctl restore {sha256} --volume {vid} --out ./restored"
            restore_commands.append(
                {
                    "volume_id": vid,
                    "driver": vol_driver,
                    "tier": vol_tier,
                    "command": cmd,
                }
            )

    relations = [
        {
            "source_sha256": str(r["source_sha256"]),
            "derived_sha256": str(r["derived_sha256"]),
            "relation_type": str(r["relation_type"]),
            "params": dict(r.get("params") or {}),
            "created_at": iso_format(r.get("created_at")),
        }
        for r in svc.store.list_relations(sha256)
    ]

    artifacts: list[dict[str, Any]] = []
    enrichments: list[dict[str, Any]] = []
    has_embedding = False

    if ptier > PrivacyTier.TIER0_BLACKLIST or core.can_expose_tier0_on_web():
        for art in svc.store.list_artifacts(sha256):
            atype = str(art["artifact_type"])
            artifacts.append(
                {
                    "artifact_type": atype,
                    "size_bytes": int(art["size_bytes"]),
                    "meta": dict(art.get("meta") or {}),
                    "url": f"/api/artifacts/{sha256}/{atype}",
                    "created_at": iso_format(art.get("created_at")),
                }
            )
        for enr in svc.store.list_enrichments(sha256):
            enrichments.append(
                {
                    "plugin_name": str(enr["plugin_name"]),
                    "plugin_version": int(enr["plugin_version"]),
                    "model_id": enr.get("model_id"),
                    "payload": dict(enr.get("payload") or {}),
                    "extracted_at": iso_format(enr.get("extracted_at")),
                }
            )
        has_embedding = len(svc.store.list_embeddings(sha256)) > 0

    payload_out: dict[str, Any] = {
        "object": {
            "sha256": sha256,
            "size_bytes": int(obj["size_bytes"]),
            "mime_type": str(obj["mime_type"]),
            "privacy_tier": int(ptier),
            "privacy_tier_name": ptier.name,
            "first_seen_at": iso_format(obj.get("first_seen_at")),
            "local_sensitive_visible": core.can_expose_tier0_on_web(),
        },
        "locations": locations,
        "where_to_find": _build_where_to_find(sha256, active_locs, svc.store, vol_map=vol_map),
        "relations": relations,
        "artifacts": artifacts,
        "enrichments": enrichments,
        "has_embedding": has_embedding,
        "restore_commands": restore_commands,
    }
    if core.must_desensitize_web():
        payload_out = build_desensitizer(
            privacy_config=svc.config.privacy
        ).desensitize_payload(payload_out)
    return payload_out


@router.get("/api/artifacts/{sha256}/{artifact_type}", dependencies=[Depends(require_auth)])
def api_artifact_file(
    sha256: str,
    artifact_type: str,
    svc: ServicesDep,
) -> FileResponse:
    if not _SHA256_RE.match(sha256) or not _ARTIFACT_TYPE_RE.match(artifact_type):
        raise HTTPException(status_code=400, detail="Invalid artifact identifier format")
    obj = svc.store.get_object(sha256)
    if obj is None:
        raise HTTPException(status_code=404, detail="Object not found")

    core = svc.as_core_services()
    is_tier0 = PrivacyTier(int(obj["privacy_tier"])) == PrivacyTier.TIER0_BLACKLIST
    if is_tier0 and not core.can_expose_tier0_on_web():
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
    raw_target = root / str(matching[0]["rel_path"])
    if raw_target.is_symlink():
        raise HTTPException(status_code=404, detail="Artifact file unavailable on disk")
    target = raw_target.resolve()
    if root not in target.parents or not target.is_file():
        raise HTTPException(status_code=404, detail="Artifact file unavailable on disk")

    media_type = _SAFE_ARTIFACT_MEDIA_TYPES.get(target.suffix.lower())
    if media_type is None:
        raise HTTPException(status_code=403, detail="Disallowed artifact media type")

    cache_ctrl = "no-store" if is_tier0 else "private, max-age=3600"
    return FileResponse(
        target,
        media_type=media_type,
        headers={
            "Cache-Control": cache_ctrl,
            "X-Content-Type-Options": "nosniff",
        },
    )
