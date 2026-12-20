"""Distributed Archiver Node Fleet & mTLS Control Plane CLI subcommands (`amberctl node ...`)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer
from rich.table import Table

from amberindex.config import load_config
from amberindex.mtls import build_mtls_uvicorn_config


def register_node_cli(root_app: typer.Typer) -> typer.Typer:
    """Attach `amberctl node` subcommands onto `root_app` and return the subapp."""
    from amberindex.cli import console, get_runtime

    node_app = typer.Typer(
        help="Distributed Archiver node fleet management, mTLS control plane & pull-based tasks."
    )

    @node_app.command("serve")
    def node_serve(
        host: Annotated[str | None, typer.Option("--host")] = None,
        port: Annotated[int | None, typer.Option("--port")] = None,
        config: Annotated[Path | None, typer.Option("--config")] = None,
    ) -> None:
        """Launch the dedicated Zero-Trust mTLS Node Control Plane server (default :8443)."""
        import uvicorn

        from amberindex.web.app import create_node_rpc_app

        cfg = load_config(config)
        rpc_app = create_node_rpc_app(config_path=config)
        u_cfg = build_mtls_uvicorn_config(rpc_app, cfg.mtls, host=host, port=port)
        bind_host = host or cfg.mtls.node_api_host
        bind_port = port if port is not None else cfg.mtls.node_api_port
        console.print(
            f"[green]Starting AmberIndex mTLS Control Plane[/green] on "
            f"https://{bind_host}:{bind_port} (CERT_REQUIRED, min={cfg.mtls.min_tls_version})"
        )
        uvicorn.Server(u_cfg).run()

    @node_app.command("list")
    def node_list(
        config: Annotated[Path | None, typer.Option("--config")] = None,
    ) -> None:
        """List all distributed Archiver nodes, capabilities, geo zones, and cert pins."""
        with get_runtime(config) as rt:
            tbl = Table(title="Registered Archiver Nodes (mTLS Fleet)")
            tbl.add_column("Node ID")
            tbl.add_column("Name")
            tbl.add_column("Status")
            tbl.add_column("Capabilities")
            tbl.add_column("Geo Zone")
            tbl.add_column("Cert Pin")
            for n in rt.store.list_archiver_nodes():
                fp = str(n.get("cert_fingerprint") or "")
                tbl.add_row(
                    str(n["node_id"]),
                    str(n.get("display_name") or "-"),
                    str(n["status"]),
                    ", ".join(n.get("capabilities") or []) or "-",
                    str(n.get("geo_zone") or "home"),
                    fp[:16] if fp else "-",
                )
            console.print(tbl)

    @node_app.command("tasks")
    def node_tasks(
        status: Annotated[str | None, typer.Option("--status")] = None,
        node: Annotated[str | None, typer.Option("--node")] = None,
        limit: Annotated[int, typer.Option("--limit")] = 30,
        config: Annotated[Path | None, typer.Option("--config")] = None,
    ) -> None:
        """List queued, running, and completed distributed Archiver node tasks."""
        with get_runtime(config) as rt:
            tbl = Table(title="Distributed Archiver Tasks")
            tbl.add_column("ID", justify="right")
            tbl.add_column("Type")
            tbl.add_column("Capability")
            tbl.add_column("Target / Claimed")
            tbl.add_column("Status")
            tbl.add_column("Attempts", justify="right")
            for t in rt.store.list_node_tasks(status=status, node_id=node, limit=limit):
                owner = str(t.get("claimed_by_node_id") or t.get("target_node_id") or "any")
                tbl.add_row(
                    str(t["id"]),
                    str(t["task_type"]),
                    str(t["required_capability"]),
                    owner,
                    str(t["status"]),
                    f"{t['attempts']}/{t['max_attempts']}",
                )
            console.print(tbl)

    @node_app.command("dispatch")
    def node_dispatch(
        task_type: Annotated[
            str,
            typer.Argument(
                help="Task type: tape_flush|optical_plan|optical_verify|remote_sync|..."
            ),
        ],
        capability: Annotated[
            str, typer.Option("--cap", help="Required node capability, e.g. tape_ltfs|optical_worm")
        ],
        node: Annotated[
            str | None, typer.Option("--node", help="Optional target node_id pin")
        ] = None,
        payload: Annotated[str, typer.Option("--payload", help="JSON task payload")] = "{}",
        config: Annotated[Path | None, typer.Option("--config")] = None,
    ) -> None:
        """Queue a capability-routed task for pull-based execution by an Archiver node."""
        parsed = json.loads(payload)
        if not isinstance(parsed, dict):
            console.print("[red]Payload must be a JSON object.[/red]")
            raise typer.Exit(code=1)
        with get_runtime(config) as rt:
            task = rt.store.enqueue_node_task(
                task_type=task_type,
                required_capability=capability,
                payload=parsed,
                target_node_id=node,
            )
            console.print(
                f"[green]Dispatched task #{task['id']}[/green] "
                f"(type={task['task_type']}, cap={task['required_capability']}, "
                f"target={task['target_node_id'] or 'any'})"
            )

    @node_app.command("revoke")
    def node_revoke(
        node_id: Annotated[str, typer.Argument(help="Archiver node_id to immediately revoke")],
        config: Annotated[Path | None, typer.Option("--config")] = None,
    ) -> None:
        """Immediately revoke an Archiver node in PostgreSQL (blocks all mTLS RPC calls)."""
        with get_runtime(config) as rt:
            updated = rt.store.set_archiver_node_status(node_id, "revoked")
            console.print(f"[red]Revoked Archiver node {updated['node_id']}[/red]")

    @node_app.command("drain")
    def node_drain(
        node_id: Annotated[str, typer.Argument(help="Archiver node_id to drain")],
        config: Annotated[Path | None, typer.Option("--config")] = None,
    ) -> None:
        """Mark an Archiver node as `draining` (stops claiming new tasks cleanly)."""
        with get_runtime(config) as rt:
            updated = rt.store.set_archiver_node_status(node_id, "draining")
            console.print(f"[yellow]Draining Archiver node {updated['node_id']}[/yellow]")

    @node_app.command("unpin")
    def node_unpin(
        node_id: Annotated[str, typer.Argument(help="Archiver node_id to unpin for cert rotation")],
        config: Annotated[Path | None, typer.Option("--config")] = None,
    ) -> None:
        """Clear a node's pinned cert fingerprint so a renewed CA-signed cert can bind cleanly."""
        with get_runtime(config) as rt:
            updated = rt.store.unpin_archiver_node_cert(node_id)
            console.print(
                f"[green]Unpinned certificate fingerprint for {updated['node_id']}[/green] "
                "(next valid CA-signed heartbeat will pin the new certificate)."
            )

    root_app.add_typer(node_app, name="node")
    return node_app
