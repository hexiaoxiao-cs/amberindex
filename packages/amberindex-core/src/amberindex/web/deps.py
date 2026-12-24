"""Shared FastAPI dependencies, auth/CSRF guards, schemas, and service accessors."""

from __future__ import annotations

import hmac
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlparse

import httpx
from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, Field

from amberindex.catalog import CatalogStore
from amberindex.config import AmberindexConfig
from amberindex.db import Database
from amberindex.fs_utils import BaculaUncopiedSummary, DiskUsage, get_filesystem_usage
from amberindex.notify import Notifier
from amberindex.policy import PrivacyPolicy
from amberindex.projector import SearchIndexClient
from amberindex.services import AmberindexServices


class PolicyCheckRequest(BaseModel):
    path: str
    mime_type: str | None = None
    is_dir: bool = False


class DesensitizePreviewRequest(BaseModel):
    # Bound input size to prevent spaCy/Presidio memory exhaustion DoS
    text: str = Field(..., max_length=50_000)


class ScanActionRequest(BaseModel):
    volume: str = "NAS-HOT"


class RetryJobsRequest(BaseModel):
    job_id: int | None = None
    stage: int | None = Field(default=None, ge=1, le=3)
    plugin_name: str | None = Field(default=None, max_length=128)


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

    def as_core_services(self) -> AmberindexServices:
        return AmberindexServices(
            config=self.config,
            policy=self.policy,
            store=self.store,
            search_client=self.search_client,
            notifier=self.notifier,
            volume_roots=self.volume_roots,
            usage_provider=self.usage_provider,
            embed_query_fn=self.embed_query_fn,
        )


def iso_format(value: Any) -> str | None:
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value) if value is not None else None


def probe_http(url: str, *, timeout: float = 1.5) -> dict[str, Any]:
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.get(url)
            return {"ok": resp.status_code < 400, "status_code": resp.status_code}
    except Exception as exc:
        # Return exception class only (never leak credentials/internal URLs in error strings)
        return {"ok": False, "error": type(exc).__name__}


def watermark_level(pct: float, cfg: AmberindexConfig) -> str:
    wm = cfg.watermark
    if pct >= wm.circuit_breaker_percent:
        return "circuit_breaker"
    if pct >= wm.high_percent:
        return "high"
    if pct >= wm.warn_percent:
        return "warn"
    return "green"


def pick_thumbnail_artifact(artifacts: list[dict[str, Any]]) -> str | None:
    present = {str(a["artifact_type"]) for a in artifacts}
    for preferred in ("thumb_webp", "storyboard_3x3", "vlm_proxy_1024"):
        if preferred in present:
            return preferred
    return None


def get_services(request: Request) -> WebServices:
    svc: WebServices | None = getattr(request.app.state, "web_services", None)
    if svc is None:
        raise HTTPException(status_code=503, detail="Services not initialized")
    return svc


ServicesDep = Annotated[WebServices, Depends(get_services)]


def require_auth(request: Request) -> None:
    svc = get_services(request)
    expected = svc.config.web.auth_token
    if not expected:
        return
    auth_hdr = request.headers.get("authorization", "")
    token = ""
    if auth_hdr.lower().startswith("bearer "):
        token = auth_hdr[7:].strip()
    if not token:
        token = request.headers.get("x-amberindex-token", "").strip()
    if not token or not hmac.compare_digest(token, expected):
        raise HTTPException(status_code=401, detail="Unauthorized: invalid or missing token")


def require_csrf_action(request: Request) -> None:
    require_auth(request)
    svc = get_services(request)
    if svc.config.web.read_only_mode:
        raise HTTPException(
            status_code=403,
            detail="Web UI is running in read-only mode; action endpoints are disabled.",
        )
    if not svc.config.web.csrf_protect_actions:
        return
    host = request.headers.get("host")
    origin = request.headers.get("origin")
    if origin is not None:
        origin_netloc = urlparse(origin).netloc
        if not origin_netloc or (host and origin_netloc.lower() != host.lower()):
            raise HTTPException(
                status_code=403,
                detail="Cross-origin or null-origin action request rejected.",
            )
    else:
        referer = request.headers.get("referer")
        if referer:
            ref_netloc = urlparse(referer).netloc
            if not ref_netloc or (host and ref_netloc.lower() != host.lower()):
                raise HTTPException(
                    status_code=403,
                    detail="Cross-origin Referer on action request rejected.",
                )
    if request.headers.get("x-amberindex-action") != "1":
        raise HTTPException(
            status_code=403,
            detail="Missing required CSRF protection header `X-AmberIndex-Action: 1`.",
        )
