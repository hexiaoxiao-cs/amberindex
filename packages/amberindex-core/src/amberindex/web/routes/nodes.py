"""Multi-node Archiver Fleet API: Operator Web routes + Zero-Trust mTLS Control Plane RPC routes.

Separation of trust planes:
- `router` (mounted on human Web UI `:8080`, guarded by `require_auth` / `require_csrf_action`):
  - `GET /api/nodes` — view all registered Archiver nodes (Tape / Blu-ray / Cold HDD / Offsite)
  - `GET /api/nodes/tasks` — view queued/running/completed node tasks
  - `POST /api/actions/nodes/dispatch` — queue a capability-routed task for pull-based execution
  - `POST /api/actions/nodes/{node_id}/status` — drain, restore, or immediately revoke a node
- `rpc_router` (mounted ONLY on dedicated mTLS HTTPS listener `:8443` via `create_node_rpc_app()`):
  - Enforces CA-verified client cert + CRL + DB revocation + cert fingerprint pinning + CN binding
  - `GET /api/node-rpc/whoami`
  - `POST /api/node-rpc/heartbeat`
  - `POST /api/node-rpc/tasks/claim`
  - `POST /api/node-rpc/tasks/{task_id}/complete`
  - `POST /api/node-rpc/tasks/{task_id}/fail`
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from amberindex.mtls import MtlsAuthError, MtlsIdentity, extract_request_mtls_identity
from amberindex.pki import validate_node_id
from amberindex.web.deps import (
    ServicesDep,
    get_services,
    iso_format,
    require_auth,
    require_csrf_action,
)

router = APIRouter(tags=["nodes"])
rpc_router = APIRouter(tags=["node-rpc-mtls"])


# ---------------------------------------------------------------------------
# Request Schemas
# ---------------------------------------------------------------------------


class NodeHeartbeatRequest(BaseModel):
    node_id: str = Field(..., min_length=2, max_length=64)
    display_name: str = Field(default="", max_length=128)
    hostname: str = Field(default="", max_length=255)
    capabilities: list[str] = Field(default_factory=list, max_length=32)
    geo_zone: str = Field(default="home", max_length=64)
    version: str = Field(default="", max_length=64)
    meta: dict[str, Any] = Field(default_factory=dict)


class NodeClaimTaskRequest(BaseModel):
    capabilities: list[str] | None = Field(default=None, max_length=32)


class NodeCompleteTaskRequest(BaseModel):
    result: dict[str, Any] = Field(default_factory=dict)


class NodeFailTaskRequest(BaseModel):
    error: str = Field(..., min_length=1, max_length=4000)


class OperatorDispatchTaskRequest(BaseModel):
    task_type: str = Field(..., min_length=2, max_length=64)
    required_capability: str = Field(..., min_length=2, max_length=64)
    target_node_id: str | None = Field(default=None, max_length=64)
    payload: dict[str, Any] = Field(default_factory=dict)
    max_attempts: int = Field(default=3, ge=1, le=10)


class OperatorNodeStatusRequest(BaseModel):
    status: Literal["online", "draining", "offline", "revoked"]


# ---------------------------------------------------------------------------
# mTLS Authentication & Identity Pinning Dependency
# ---------------------------------------------------------------------------


def _authenticate_mtls_request(
    request: Request, *, allowed_roles: tuple[str, ...]
) -> MtlsIdentity:
    """Authenticate an mTLS peer cert + CRL + DB revocation + fingerprint pin."""
    svc = get_services(request)
    try:
        identity = extract_request_mtls_identity(
            request,
            svc.config.mtls,
            allowed_roles=allowed_roles,
        )
    except MtlsAuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc

    existing = svc.store.get_archiver_node(identity.node_id)
    if existing is not None:
        if existing.get("status") == "revoked":
            raise HTTPException(
                status_code=403,
                detail=f"Archiver node {identity.node_id!r} is revoked in PostgreSQL.",
            )
        pinned = existing.get("cert_fingerprint")
        if pinned and pinned != identity.fingerprint_sha256:
            raise HTTPException(
                status_code=403,
                detail=(
                    f"Certificate fingerprint mismatch for node {identity.node_id!r}: "
                    "presented cert does not match pinned fingerprint."
                ),
            )
    return identity


def require_mtls_node(request: Request) -> MtlsIdentity:
    """Allow authenticated `archiver` or `operator` certs for read-only identity checks."""
    return _authenticate_mtls_request(request, allowed_roles=("archiver", "operator"))


def require_mtls_archiver(request: Request) -> MtlsIdentity:
    """Strictly require an `archiver`-role client certificate for node mutation RPCs."""
    return _authenticate_mtls_request(request, allowed_roles=("archiver",))


MtlsNodeDep = Annotated[MtlsIdentity, Depends(require_mtls_node)]
MtlsArchiverDep = Annotated[MtlsIdentity, Depends(require_mtls_archiver)]


def _serialize_node(row: dict[str, Any], *, timeout_seconds: int) -> dict[str, Any]:
    now = datetime.now(UTC)
    hb = row.get("last_heartbeat_at")
    age_s: float | None = None
    if isinstance(hb, datetime):
        age_s = round(max(0.0, (now - hb).total_seconds()), 1)

    status = str(row.get("status") or "offline")
    if status == "revoked":
        health = "revoked"
    elif status == "draining":
        health = "draining"
    elif age_s is not None and age_s <= timeout_seconds:
        health = "online"
    else:
        health = "stale"

    fp = str(row.get("cert_fingerprint") or "")
    return {
        "node_id": str(row["node_id"]),
        "display_name": str(row.get("display_name") or row["node_id"]),
        "hostname": str(row.get("hostname") or ""),
        "capabilities": list(row.get("capabilities") or []),
        "geo_zone": str(row.get("geo_zone") or "home"),
        "cert_fingerprint": fp,
        "cert_fingerprint_short": fp[:16] if fp else None,
        "cert_subject": row.get("cert_subject"),
        "status": status,
        "health": health,
        "heartbeat_age_seconds": age_s,
        "version": str(row.get("version") or ""),
        "meta": dict(row.get("meta") or {}),
        "last_heartbeat_at": iso_format(hb),
        "created_at": iso_format(row.get("created_at")),
    }


def _serialize_task(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": int(row["id"]),
        "task_type": str(row["task_type"]),
        "required_capability": str(row["required_capability"]),
        "target_node_id": row.get("target_node_id"),
        "claimed_by_node_id": row.get("claimed_by_node_id"),
        "payload": dict(row.get("payload") or {}),
        "status": str(row["status"]),
        "result": dict(row["result"]) if row.get("result") is not None else None,
        "error": row.get("error"),
        "attempts": int(row.get("attempts") or 0),
        "max_attempts": int(row.get("max_attempts") or 3),
        "locked_until": iso_format(row.get("locked_until")),
        "created_at": iso_format(row.get("created_at")),
        "updated_at": iso_format(row.get("updated_at")),
    }


# ---------------------------------------------------------------------------
# Operator Web UI Routes (:8080)
# ---------------------------------------------------------------------------


@router.get("/api/nodes", dependencies=[Depends(require_auth)])
def api_list_nodes(svc: ServicesDep) -> dict[str, Any]:
    timeout_s = svc.config.mtls.heartbeat_timeout_seconds
    nodes = [
        _serialize_node(n, timeout_seconds=timeout_s) for n in svc.store.list_archiver_nodes()
    ]
    return {
        "mtls_enabled": svc.config.mtls.enabled,
        "node_api_port": svc.config.mtls.node_api_port,
        "nodes": nodes,
    }


@router.get("/api/nodes/tasks", dependencies=[Depends(require_auth)])
def api_list_node_tasks(
    svc: ServicesDep,
    status: str | None = Query(default=None),
    node_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
) -> dict[str, Any]:
    tasks = [
        _serialize_task(t)
        for t in svc.store.list_node_tasks(status=status, node_id=node_id, limit=limit)
    ]
    return {"tasks": tasks}


@router.post("/api/actions/nodes/dispatch", dependencies=[Depends(require_csrf_action)])
def api_dispatch_node_task(
    req: OperatorDispatchTaskRequest,
    svc: ServicesDep,
) -> dict[str, Any]:
    if req.target_node_id is not None:
        node = svc.store.get_archiver_node(req.target_node_id)
        if node is None:
            raise HTTPException(
                status_code=404, detail=f"Target archiver node not found: {req.target_node_id!r}"
            )
        if node.get("status") == "revoked":
            raise HTTPException(
                status_code=400, detail=f"Cannot dispatch to revoked node {req.target_node_id!r}"
            )
    task = svc.store.enqueue_node_task(
        task_type=req.task_type,
        required_capability=req.required_capability,
        payload=req.payload,
        target_node_id=req.target_node_id,
        max_attempts=req.max_attempts,
    )
    return {"task": _serialize_task(task)}


@router.post("/api/actions/nodes/{node_id}/status", dependencies=[Depends(require_csrf_action)])
def api_set_node_status(
    node_id: str,
    req: OperatorNodeStatusRequest,
    svc: ServicesDep,
) -> dict[str, Any]:
    try:
        safe_id = validate_node_id(node_id)
        updated = svc.store.set_archiver_node_status(safe_id, req.status)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {
        "node": _serialize_node(
            updated, timeout_seconds=svc.config.mtls.heartbeat_timeout_seconds
        )
    }


@router.post("/api/actions/nodes/{node_id}/unpin", dependencies=[Depends(require_csrf_action)])
def api_unpin_node_cert(
    node_id: str,
    svc: ServicesDep,
) -> dict[str, Any]:
    """Clear a node's pinned cert fingerprint to allow planned CA-signed certificate rotation."""
    try:
        safe_id = validate_node_id(node_id)
        updated = svc.store.unpin_archiver_node_cert(safe_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {
        "node": _serialize_node(
            updated, timeout_seconds=svc.config.mtls.heartbeat_timeout_seconds
        )
    }


# ---------------------------------------------------------------------------
# Zero-Trust mTLS Node Control Plane RPC Routes (:8443 ONLY)
# ---------------------------------------------------------------------------


@rpc_router.get("/api/node-rpc/whoami")
def rpc_whoami(identity: MtlsNodeDep, svc: ServicesDep) -> dict[str, Any]:
    node = svc.store.get_archiver_node(identity.node_id)
    return {
        "node_id": identity.node_id,
        "role": identity.role,
        "fingerprint_sha256": identity.fingerprint_sha256,
        "serial_hex": identity.serial_hex,
        "subject": identity.subject,
        "tls_version": identity.tls_version,
        "not_after": iso_format(identity.not_after),
        "registered": node is not None,
        "status": str(node["status"]) if node is not None else None,
    }


@rpc_router.post("/api/node-rpc/heartbeat")
def rpc_heartbeat(
    req: NodeHeartbeatRequest,
    identity: MtlsArchiverDep,
    svc: ServicesDep,
) -> dict[str, Any]:
    # Strict cryptographic identity binding: a node can ONLY heartbeat as its own cert CN!
    if req.node_id != identity.node_id:
        raise HTTPException(
            status_code=403,
            detail=(
                f"Identity mismatch: mTLS certificate CN is {identity.node_id!r}, "
                f"cannot heartbeat as {req.node_id!r}."
            ),
        )
    row = svc.store.upsert_archiver_node(
        node_id=identity.node_id,
        display_name=req.display_name or identity.node_id,
        hostname=req.hostname,
        capabilities=req.capabilities,
        geo_zone=req.geo_zone,
        cert_fingerprint=identity.fingerprint_sha256,
        cert_subject=identity.subject,
        version=req.version,
        meta=req.meta,
    )
    return {
        "ok": True,
        "node": _serialize_node(row, timeout_seconds=svc.config.mtls.heartbeat_timeout_seconds),
    }


@rpc_router.post("/api/node-rpc/tasks/claim")
def rpc_claim_task(
    req: NodeClaimTaskRequest,
    identity: MtlsArchiverDep,
    svc: ServicesDep,
) -> dict[str, Any]:
    node = svc.store.get_archiver_node(identity.node_id)
    if node is None:
        raise HTTPException(
            status_code=412,
            detail=f"Node {identity.node_id!r} must send a heartbeat before claiming tasks.",
        )
    if node.get("status") != "online":
        return {"task": None, "node_status": str(node.get("status"))}

    registered_caps = list(node.get("capabilities") or [])
    if req.capabilities is not None:
        reg_set = set(registered_caps)
        caps = [c for c in req.capabilities if c in reg_set]
    else:
        caps = registered_caps
    task = svc.store.claim_next_node_task(
        node_id=identity.node_id,
        capabilities=caps,
        lock_timeout_seconds=svc.config.mtls.task_lock_seconds,
    )
    return {"task": _serialize_task(task) if task is not None else None}


@rpc_router.post("/api/node-rpc/tasks/{task_id}/extend")
def rpc_extend_task_lease(
    task_id: int,
    identity: MtlsArchiverDep,
    svc: ServicesDep,
) -> dict[str, Any]:
    extended = svc.store.extend_node_task_lease(
        task_id,
        node_id=identity.node_id,
        lock_timeout_seconds=svc.config.mtls.task_lock_seconds,
    )
    if not extended:
        raise HTTPException(
            status_code=409,
            detail=f"Task {task_id} is not actively running under node {identity.node_id!r}.",
        )
    return {"ok": True, "task_id": task_id}


@rpc_router.post("/api/node-rpc/tasks/{task_id}/complete")
def rpc_complete_task(
    task_id: int,
    req: NodeCompleteTaskRequest,
    identity: MtlsArchiverDep,
    svc: ServicesDep,
) -> dict[str, Any]:
    try:
        row = svc.store.complete_node_task(
            task_id, node_id=identity.node_id, result=req.result
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"ok": True, "task": _serialize_task(row)}


@rpc_router.post("/api/node-rpc/tasks/{task_id}/fail")
def rpc_fail_task(
    task_id: int,
    req: NodeFailTaskRequest,
    identity: MtlsArchiverDep,
    svc: ServicesDep,
) -> dict[str, Any]:
    try:
        row = svc.store.fail_node_task(
            task_id, node_id=identity.node_id, error_message=req.error
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"ok": True, "task": _serialize_task(row)}
