"""FastAPI application factory assembling static SPA assets and modular API routers."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from amberindex.catalog import PostgresCatalogStore
from amberindex.config import load_config
from amberindex.db import Database
from amberindex.notify import NtfyNotifier
from amberindex.policy import load_policy
from amberindex.projector import MeilisearchAdapter
from amberindex.web.deps import WebServices
from amberindex.web.routes import nodes, ops, privacy, search, sources

STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(
    *,
    services: WebServices | None = None,
    config_path: str | Path | None = None,
) -> FastAPI:
    """Create the FastAPI application serving both REST API routers and lightweight SPA UI."""

    @asynccontextmanager
    async def lifespan(app_inst: FastAPI):
        if services is not None:
            app_inst.state.web_services = services
            yield
            return

        cfg = load_config(config_path)
        policy = load_policy(cfg.paths.policy_file)
        db = Database.from_config(cfg.database, open_pool=True)
        app_inst.state.web_services = WebServices(
            config=cfg,
            policy=policy,
            store=PostgresCatalogStore(db),
            search_client=MeilisearchAdapter(cfg.meilisearch.url, cfg.meilisearch.api_key),
            notifier=NtfyNotifier(
                cfg.ntfy,
                desensitize_remote=cfg.privacy.desensitize_remote_requests,
                custom_redact_patterns=cfg.privacy.custom_redact_patterns,
                privacy_config=cfg.privacy,
            ),
            volume_roots={
                "NAS-HOT": cfg.paths.nas_hot_root,
                "STAGING": cfg.paths.staging_root,
                **{nv.volume_id: nv.path for nv in cfg.nas_volumes},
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
    if services is not None:
        app.state.web_services = services

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
        )
        return response

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def index_page() -> HTMLResponse:
        index_file = STATIC_DIR / "index.html"
        if not index_file.is_file():
            raise HTTPException(status_code=404, detail="Web UI assets not found")
        return HTMLResponse(index_file.read_text(encoding="utf-8"))

    app.include_router(search.router)
    app.include_router(ops.router)
    app.include_router(privacy.router)
    app.include_router(sources.router)
    app.include_router(nodes.router)

    return app


def create_node_rpc_app(
    *,
    services: WebServices | None = None,
    config_path: str | Path | None = None,
) -> FastAPI:
    """Create the dedicated zero-trust mTLS Control Plane app for Archiver nodes (port :8443)."""

    @asynccontextmanager
    async def lifespan(app_inst: FastAPI):
        if services is not None:
            app_inst.state.web_services = services
            yield
            return

        cfg = load_config(config_path)
        policy = load_policy(cfg.paths.policy_file)
        db = Database.from_config(cfg.database, open_pool=True)
        app_inst.state.web_services = WebServices(
            config=cfg,
            policy=policy,
            store=PostgresCatalogStore(db),
            search_client=MeilisearchAdapter(cfg.meilisearch.url, cfg.meilisearch.api_key),
            notifier=NtfyNotifier(
                cfg.ntfy,
                desensitize_remote=cfg.privacy.desensitize_remote_requests,
                custom_redact_patterns=cfg.privacy.custom_redact_patterns,
                privacy_config=cfg.privacy,
            ),
            volume_roots={
                "NAS-HOT": cfg.paths.nas_hot_root,
                "STAGING": cfg.paths.staging_root,
                **{nv.volume_id: nv.path for nv in cfg.nas_volumes},
            },
            _db=db,
        )
        try:
            yield
        finally:
            db.close()

    rpc_app = FastAPI(
        title="AmberIndex Node Control Plane (mTLS)",
        description="Zero-trust Mutual TLS RPC plane for distributed Archiver nodes",
        version="0.1.0",
        lifespan=lifespan,
    )
    if services is not None:
        rpc_app.state.web_services = services
    rpc_app.include_router(nodes.rpc_router)
    return rpc_app


__all__ = ["STATIC_DIR", "WebServices", "create_app", "create_node_rpc_app"]
