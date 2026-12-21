"""Distributed Archiver Node Agent & Zero-Trust mTLS Control Plane client.

Runs on heterogeneous physical Archiver nodes:
- Proxmox Tape LXC/VM (`capabilities: ["tape_ltfs", "hdd_offline", "restore", "watermark_evict"]`)
- Blu-ray / M-DISC Workstation (`capabilities: ["optical_worm", "hdd_offline"]`)
- Offsite / China Push Node (`capabilities: ["remote_push"]`)

All traffic to the Core Control Plane uses strict outbound HTTPS + Mutual TLS (`CERT_REQUIRED`),
so Archiver nodes need ZERO inbound open firewall ports.
"""

from __future__ import annotations

import logging
import socket
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import Any, Protocol

import httpx

from amberindex.config import AmberindexConfig
from amberindex.mtls import build_client_ssl_context

logger = logging.getLogger(__name__)

TaskHandler = Callable[[dict[str, Any]], dict[str, Any]]


@dataclass(frozen=True, slots=True)
class ExecutedNodeTask:
    task_id: int
    task_type: str
    status: str
    result: dict[str, Any] | None = None
    error: str | None = None


class NodeControlPlaneClient(Protocol):
    """Transport-agnostic contract between an Archiver node daemon and the Control Plane.

    Default implementation: `MtlsNodeClient` (outbound TLS 1.3 Mutual TLS over `:8443`).
    Custom implementations (e.g., gRPC, NATS, in-memory test doubles) can be injected into
    `ArchiverNodeAgent` with zero changes to task lifecycle or keepalive logic.
    """

    def whoami(self) -> dict[str, Any]: ...

    def heartbeat(
        self,
        *,
        node_id: str,
        display_name: str,
        capabilities: list[str],
        geo_zone: str = "home",
        hostname: str | None = None,
        version: str = "0.1.0",
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]: ...

    def claim_task(self, *, capabilities: list[str] | None = None) -> dict[str, Any] | None: ...

    def extend_task_lease(self, task_id: int) -> dict[str, Any]: ...

    def complete_task(
        self, task_id: int, *, result: dict[str, Any] | None = None
    ) -> dict[str, Any]: ...

    def fail_task(self, task_id: int, *, error: str) -> dict[str, Any]: ...


class MtlsNodeClient:
    """Strictly mTLS-authenticated HTTP client talking to the Core Control Plane `:8443`."""

    def __init__(
        self,
        *,
        base_url: str,
        ca_cert: str | Path,
        client_cert: str | Path,
        client_key: str | Path,
        min_tls_version: str = "TLSv1.3",
        timeout_seconds: float = 30.0,
    ) -> None:
        if not base_url.lower().startswith("https://"):
            raise ValueError(
                f"MtlsNodeClient requires an `https://` Control Plane URL, got: {base_url!r}"
            )
        self.base_url = base_url.rstrip("/")
        ssl_ctx = build_client_ssl_context(
            ca_cert=ca_cert,
            client_cert=client_cert,
            client_key=client_key,
            min_tls_version=min_tls_version,
        )
        # trust_env=False prevents proxy env vars from intercepting/downgrading mTLS
        self._client = httpx.Client(
            base_url=self.base_url,
            verify=ssl_ctx,
            timeout=timeout_seconds,
            trust_env=False,
        )

    @classmethod
    def from_config(cls, config: AmberindexConfig) -> MtlsNodeClient:
        mtls = config.mtls
        if mtls.client_cert is None or mtls.client_key is None:
            raise ValueError(
                "Archiver node requires `mtls.client_cert` and `mtls.client_key` to be configured."
            )
        return cls(
            base_url=config.node_agent.control_plane_url,
            ca_cert=mtls.ca_cert,
            client_cert=mtls.client_cert,
            client_key=mtls.client_key,
            min_tls_version=mtls.min_tls_version,
            timeout_seconds=config.node_agent.request_timeout_seconds,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> MtlsNodeClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def whoami(self) -> dict[str, Any]:
        resp = self._client.get("/api/node-rpc/whoami")
        resp.raise_for_status()
        return dict(resp.json())

    def heartbeat(
        self,
        *,
        node_id: str,
        display_name: str,
        capabilities: list[str],
        geo_zone: str = "home",
        hostname: str | None = None,
        version: str = "0.1.0",
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        resp = self._client.post(
            "/api/node-rpc/heartbeat",
            json={
                "node_id": node_id,
                "display_name": display_name,
                "hostname": hostname if hostname is not None else socket.gethostname(),
                "capabilities": capabilities,
                "geo_zone": geo_zone,
                "version": version,
                "meta": dict(meta or {}),
            },
        )
        resp.raise_for_status()
        return dict(resp.json())

    def claim_task(self, *, capabilities: list[str] | None = None) -> dict[str, Any] | None:
        resp = self._client.post(
            "/api/node-rpc/tasks/claim",
            json={"capabilities": capabilities},
        )
        resp.raise_for_status()
        return resp.json().get("task")

    def extend_task_lease(self, task_id: int) -> dict[str, Any]:
        resp = self._client.post(f"/api/node-rpc/tasks/{task_id}/extend")
        resp.raise_for_status()
        return dict(resp.json())

    def complete_task(
        self, task_id: int, *, result: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        resp = self._client.post(
            f"/api/node-rpc/tasks/{task_id}/complete",
            json={"result": dict(result or {})},
        )
        resp.raise_for_status()
        return dict(resp.json())

    def fail_task(self, task_id: int, *, error: str) -> dict[str, Any]:
        resp = self._client.post(
            f"/api/node-rpc/tasks/{task_id}/fail",
            json={"error": error[:4000]},
        )
        resp.raise_for_status()
        return dict(resp.json())


class ArchiverNodeAgent:
    """Pull-based distributed Archiver daemon advertising capabilities & executing matched tasks."""

    def __init__(
        self,
        *,
        config: AmberindexConfig,
        client: NodeControlPlaneClient,
        handlers: Mapping[str, TaskHandler] | None = None,
        meta_provider: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        self.config = config
        self.client = client
        self._handlers: dict[str, TaskHandler] = dict(handlers or {})
        self._meta_provider = meta_provider

    def register_handler(self, task_type: str, handler: TaskHandler) -> None:
        self._handlers[task_type] = handler

    def send_heartbeat(self) -> dict[str, Any]:
        na = self.config.node_agent
        meta = self._meta_provider() if self._meta_provider is not None else {}
        return self.client.heartbeat(
            node_id=na.node_id,
            display_name=na.display_name,
            capabilities=list(na.capabilities),
            geo_zone=na.geo_zone,
            meta=meta,
        )

    def poll_and_execute_once(self) -> ExecutedNodeTask | None:
        """Pull at most one capability-matched task from Control Plane and execute it."""
        task = self.client.claim_task(capabilities=list(self.config.node_agent.capabilities))
        if task is None:
            return None

        task_id = int(task["id"])
        task_type = str(task["task_type"])
        payload = dict(task.get("payload") or {})
        handler = self._handlers.get(task_type)
        if handler is None:
            err = f"Node {self.config.node_agent.node_id!r} has no handler for {task_type!r}"
            self.client.fail_task(task_id, error=err)
            return ExecutedNodeTask(
                task_id=task_id, task_type=task_type, status="failed", error=err
            )

        # Keep heartbeat & task lease alive on a background thread so multi-hour tape/optical
        # tasks never go `stale` or suffer duplicate lease expiry.
        lease_stop = threading.Event()
        keepalive_interval = max(
            1.0, min(float(self.config.node_agent.heartbeat_interval_seconds), 60.0)
        )

        def _keepalive_loop() -> None:
            while not lease_stop.wait(keepalive_interval):
                try:
                    self.send_heartbeat()
                except Exception as exc:
                    logger.debug("Background heartbeat during task #%d failed: %s", task_id, exc)
                try:
                    self.client.extend_task_lease(task_id)
                except Exception as exc:
                    logger.debug("Background lease extend for task #%d failed: %s", task_id, exc)

        keepalive_thread = threading.Thread(
            target=_keepalive_loop,
            name=f"amber-lease-{task_id}",
            daemon=True,
        )
        keepalive_thread.start()
        try:
            result = handler(payload)
            lease_stop.set()
            keepalive_thread.join(timeout=2.0)
            self.client.complete_task(task_id, result=result)
            return ExecutedNodeTask(
                task_id=task_id, task_type=task_type, status="done", result=result
            )
        except Exception as exc:
            lease_stop.set()
            keepalive_thread.join(timeout=2.0)
            err = f"{type(exc).__name__}: {exc}"
            logger.exception("Archiver task %d (%s) failed", task_id, task_type)
            self.client.fail_task(task_id, error=err)
            return ExecutedNodeTask(
                task_id=task_id, task_type=task_type, status="failed", error=err
            )

    def run_forever(self, *, stop_event: threading.Event | None = None) -> None:
        """Continuously heartbeat and execute tasks until interrupted or `stop_event` is set."""
        na = self.config.node_agent
        last_hb = 0.0
        while stop_event is None or not stop_event.is_set():
            now = time.monotonic()
            if now - last_hb >= na.heartbeat_interval_seconds:
                try:
                    self.send_heartbeat()
                    last_hb = now
                except Exception as exc:
                    logger.warning("Heartbeat failed for node %s: %s", na.node_id, exc)
            try:
                executed = self.poll_and_execute_once()
                if executed is not None:
                    logger.info(
                        "Executed task #%d (%s) -> %s",
                        executed.task_id,
                        executed.task_type,
                        executed.status,
                    )
                    continue
            except Exception as exc:
                logger.warning("Task poll failed for node %s: %s", na.node_id, exc)
            if stop_event is not None:
                stop_event.wait(na.poll_interval_seconds)
            else:
                time.sleep(na.poll_interval_seconds)


def discover_node_handler_entry_points(
    rt: Any, *, group: str = "amberindex.node_handlers"
) -> dict[str, TaskHandler]:
    """Load custom Archiver task handlers from `amberindex.node_handlers` entry points."""
    discovered: dict[str, TaskHandler] = {}
    for ep in importlib_metadata.entry_points(group=group):
        obj = ep.load()
        res = obj(rt) if callable(obj) else obj
        if isinstance(res, Mapping):
            for k, v in res.items():
                discovered[str(k)] = v
        elif callable(res):
            discovered[ep.name] = res
    return discovered


def build_default_archiver_handlers(
    rt: Any, *, discover_entry_points: bool = True
) -> dict[str, TaskHandler]:
    """Wire built-in local Archiver execution handlers plus installed entry-point handlers."""
    from amberindex.storage_guard import collect_readonly_storage_roots
    from amberindex.tape.agent import TapeAgent
    from amberindex.tape.driver import RealLtoDriver
    from amberindex.tape.restore import ElevatorRestorer
    from amberindex.tape.watermark import EvictionEngine
    from amberindex.targets import OpticalDiscTarget, RemoteNasTarget, RemovableDiskTarget

    def _tape_flush(_payload: dict[str, Any]) -> dict[str, Any]:
        drv = rt.tape_driver or RealLtoDriver(
            sd_config_path=rt.config.tape.track1_sd_config_path,
            track1_label_regex=rt.config.tape.track1_label_regex,
            track1_engine="bacula" if rt.config.tape.track1_engine == "bacula" else "bareos",
            bconsole_config_path=rt.config.tape.bconsole_config_path,
        )
        res = TapeAgent(rt.store, drv, rt.config, rt.notifier).handle_tape_insertion()
        if res.action == "error":
            raise RuntimeError(res.error or "TapeAgent encountered an unhandled error")
        return {
            "action": res.action,
            "volume_id": res.volume_id,
            "batches_written": list(res.batches_written),
            "evicted_batches": list(res.evicted_batches),
        }

    def _optical_plan(payload: dict[str, Any]) -> dict[str, Any]:
        target = OpticalDiscTarget(
            store=rt.store, config=rt.config, policy=rt.policy, volume_roots=rt.volume_roots
        )
        plan = target.plan_disc(
            volume_id=str(payload["volume_id"]),
            media_profile=str(payload.get("media_profile", "bdr-25g")),
            par2_redundancy_percent=int(payload.get("par2_percent", 10)),
            profile_filter=payload.get("profile"),
        )
        return {
            "volume_id": plan.volume_id,
            "file_count": len(plan.files),
            "planned_bytes": plan.planned_bytes,
            "fill_percent": plan.fill_percent,
        }

    def _optical_build(payload: dict[str, Any]) -> dict[str, Any]:
        target = OpticalDiscTarget(
            store=rt.store, config=rt.config, policy=rt.policy, volume_roots=rt.volume_roots
        )
        plan = target.plan_disc(
            volume_id=str(payload["volume_id"]),
            media_profile=str(payload.get("media_profile", "bdr-25g")),
            par2_redundancy_percent=int(payload.get("par2_percent", 10)),
            profile_filter=payload.get("profile"),
        )
        work_dir = Path(
            str(payload.get("work_dir") or (rt.config.paths.staging_root / "optical_work"))
        )
        output_iso = Path(str(payload["output_iso"])) if payload.get("output_iso") else None
        res = target.build_iso(
            plan,
            work_dir=work_dir,
            output_iso=output_iso,
            generate_par2=bool(payload.get("generate_par2", True)),
            geo_zone=str(payload.get("geo_zone", "home")),
        )
        return {
            "volume_id": res.volume_id,
            "staging_tree": str(res.staging_tree),
            "iso_path": str(res.iso_path) if res.iso_path else None,
            "files_copied": res.files_copied,
            "total_bytes": res.total_bytes,
            "par2_generated": res.par2_generated,
        }

    def _optical_verify(payload: dict[str, Any]) -> dict[str, Any]:
        target = OpticalDiscTarget(
            store=rt.store, config=rt.config, policy=rt.policy, volume_roots=rt.volume_roots
        )
        res = target.verify_burned_disc(
            volume_id=str(payload["volume_id"]),
            mountpoint=Path(str(payload["mountpoint"])),
            geo_zone=payload.get("geo_zone"),
        )
        return {
            "volume_id": res.volume_id,
            "verified_files": res.verified_files,
            "total_bytes": res.total_bytes,
            "geo_zone": res.geo_zone,
        }

    def _remote_sync(payload: dict[str, Any]) -> dict[str, Any]:
        vid = str(payload["volume_id"])
        matches = [r for r in rt.config.remote_targets if r.volume_id == vid]
        if not matches:
            raise KeyError(f"Unknown remote target {vid!r} on node {rt.config.node_agent.node_id}")
        target = RemoteNasTarget(
            remote_cfg=matches[0],
            store=rt.store,
            config=rt.config,
            policy=rt.policy,
            volume_roots=rt.volume_roots,
        )
        res = target.push_missing_files(
            source_volume_id=str(payload.get("source_volume", "NAS-HOT")),
            profile_filter=payload.get("profile"),
            dry_run=bool(payload.get("dry_run", False)),
        )
        return {
            "volume_id": res.volume_id,
            "files_selected": res.files_selected,
            "bytes_selected": res.bytes_selected,
            "blocked_tier0_files": res.blocked_tier0_files,
        }

    def _hdd_flush(payload: dict[str, Any]) -> dict[str, Any]:
        target = RemovableDiskTarget(
            volume_id=str(payload["volume_id"]),
            pair_id=str(payload["pair_id"]),
            mountpoint=Path(str(payload["mountpoint"])),
            store=rt.store,
            config=rt.config,
            notifier=rt.notifier,
            usage_provider=rt.usage_provider,
        )
        res = target.flush_pending_batches(copy_slot=str(payload.get("slot", "B")))
        return {
            "volume_id": res.volume_id,
            "batches_written": list(res.batches_written),
            "bytes_written": res.bytes_written,
            "evicted_batches": list(res.evicted_batches),
        }

    def _watermark_evict(_payload: dict[str, Any]) -> dict[str, Any]:
        res = EvictionEngine(
            rt.store, rt.config, rt.notifier, usage_provider=rt.usage_provider
        ).evict_eligible_batches()
        return {
            "evicted_batches": list(res.evicted_batches),
            "blocked_batches": dict(res.blocked_batches),
            "freed_bytes": res.freed_bytes,
        }

    def _restore(payload: dict[str, Any]) -> dict[str, Any]:
        shas = [str(s) for s in (payload.get("sha256s") or []) if str(s)]
        if not shas:
            raise ValueError("restore task payload requires non-empty `sha256s` list")
        out_dir = Path(str(payload["out_dir"]))
        volume = payload.get("volume_id")
        restorer = ElevatorRestorer(rt.store)
        plan = restorer.plan_restore(shas, preferred_volume=str(volume) if volume else None)
        ro_roots = collect_readonly_storage_roots(rt.config)
        restored_files = 0
        total_bytes = 0
        for vol_id, items in plan.items():
            vol_root = (
                Path(str(payload["volume_root"]))
                if payload.get("volume_root")
                else rt.volume_roots.get(vol_id, rt.config.paths.ltfs_mountpoint)
            )
            rep = restorer.restore_volume_items(
                volume_root=vol_root,
                items=items,
                out_dir=out_dir,
                readonly_roots=ro_roots,
            )
            restored_files += len(rep.items)
            total_bytes += rep.total_bytes
        return {
            "restored_files": restored_files,
            "total_bytes": total_bytes,
            "volumes": sorted(plan.keys()),
        }

    def _bareos_understand(payload: dict[str, Any]) -> dict[str, Any]:
        try:
            from amberindex.bareos_understand import BareosBatchUnderstander
        except ModuleNotFoundError as exc:
            raise RuntimeError(
                "`bareos_understand` requires the `amberindex-connectors` package on this node."
            ) from exc
        understander = BareosBatchUnderstander(
            rt.store,
            rt.config,
            rt.policy,
            volume_roots=rt.volume_roots,
        )
        raw_plugins = payload.get("stage1_plugins")
        plugins_arg = [str(p) for p in raw_plugins] if isinstance(raw_plugins, list) else None
        res = understander.understand(
            job_id=int(payload["job_id"]) if payload.get("job_id") is not None else None,
            min_job_id=int(payload.get("min_job_id", 0)),
            sync_first=bool(payload.get("sync_first", True)),
            dry_run=bool(payload.get("dry_run", False)),
            max_files=int(payload["max_files"]) if payload.get("max_files") is not None else None,
            max_file_size_mb=(
                int(payload["max_file_size_mb"])
                if payload.get("max_file_size_mb") is not None
                else None
            ),
            batch_max_mb=(
                int(payload["batch_max_mb"]) if payload.get("batch_max_mb") is not None else None
            ),
            device_name=str(payload["device_name"]) if payload.get("device_name") else None,
            stage1_plugins=plugins_arg,
        )
        return {
            "rows_inspected": res.rows_inspected,
            "files_extracted": res.files_extracted,
            "files_understood": res.files_understood,
            "batches_extracted": res.batches_extracted,
            "bypassed_already_understood": res.bypassed_already_understood,
            "bypassed_tier0": res.bypassed_tier0,
            "bypassed_policy_tier": res.bypassed_policy_tier,
            "skipped_tape_media": res.skipped_tape_media,
            "enqueued_online_direct": res.enqueued_online_direct,
            "stage2_jobs_enqueued": res.stage2_jobs_enqueued,
            "stage3_jobs_enqueued": res.stage3_jobs_enqueued,
            "extraction_mismatches": res.extraction_mismatches,
            "dry_run": res.dry_run,
        }

    handlers: dict[str, TaskHandler] = {
        "tape_flush": _tape_flush,
        "optical_plan": _optical_plan,
        "optical_build": _optical_build,
        "optical_verify": _optical_verify,
        "remote_sync": _remote_sync,
        "hdd_flush": _hdd_flush,
        "watermark_evict": _watermark_evict,
        "restore": _restore,
        "bareos_understand": _bareos_understand,
    }
    if discover_entry_points:
        handlers.update(discover_node_handler_entry_points(rt))
    return handlers


__all__ = [
    "ArchiverNodeAgent",
    "ExecutedNodeTask",
    "MtlsNodeClient",
    "NodeControlPlaneClient",
    "TaskHandler",
    "build_default_archiver_handlers",
    "discover_node_handler_entry_points",
]
