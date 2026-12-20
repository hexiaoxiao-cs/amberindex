"""Privacy locality matrix, Presidio desensitization sandbox, and policy dry-run routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from amberindex.desensitize import DesensitizationReport, build_desensitizer
from amberindex.web.deps import (
    DesensitizePreviewRequest,
    PolicyCheckRequest,
    ServicesDep,
    require_auth,
)

router = APIRouter(tags=["privacy"])


@router.get("/api/privacy/endpoints", dependencies=[Depends(require_auth)])
def api_privacy_endpoints(svc: ServicesDep) -> dict[str, Any]:
    return svc.as_core_services().describe_endpoints()


@router.post("/api/privacy/desensitize", dependencies=[Depends(require_auth)])
def api_privacy_desensitize(
    req: DesensitizePreviewRequest,
    svc: ServicesDep,
) -> dict[str, Any]:
    report = DesensitizationReport()
    try:
        desensitizer = build_desensitizer(privacy_config=svc.config.privacy)
        redacted = desensitizer.desensitize_text(req.text, report=report)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return {
        "original_length": len(req.text),
        "active_engine": desensitizer.active_engine,
        "loaded_languages": list(desensitizer.loaded_languages),
        "desensitized_text": redacted,
        "redaction_counts": dict(report.counts),
        "total_redactions": report.total_redactions,
    }


@router.post("/api/policy/check", dependencies=[Depends(require_auth)])
def api_policy_check(
    req: PolicyCheckRequest,
    svc: ServicesDep,
) -> dict[str, Any]:
    try:
        decision, ep_results = svc.as_core_services().evaluate_policy(
            req.path, mime_type=req.mime_type, is_dir=req.is_dir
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
        "endpoint_decisions": {k: str(v["mode"]) for k, v in ep_results.items()},
    }
