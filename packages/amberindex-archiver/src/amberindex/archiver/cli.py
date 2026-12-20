"""CLI plugin registering cold archive & hardware executor commands on `amberctl`.

Provides `stage`, `restore`, `abort`, `watermark`, `tape`, `target`, `optical`, and `remote`.
Installed ONLY on tape/cold-media control nodes (and full dev workspaces), NEVER required on
read-only Search/Web LXC nodes.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.table import Table

from amberindex.archiver.node_agent import (
    ArchiverNodeAgent,
    MtlsNodeClient,
    build_default_archiver_handlers,
)
from amberindex.cli import (
    CliRuntime,
    console,
    format_bytes,
    get_or_create_subapp,
    get_runtime,
    subapp_has_command,
)
from amberindex.packer import stage_path
from amberindex.storage_guard import assert_not_readonly_storage, collect_readonly_storage_roots
from amberindex.tape.agent import TapeAgent, TapeWatcher
from amberindex.tape.bareos import verify_bareos_dir_config, verify_bareos_sd_config
from amberindex.tape.driver import RealLtoDriver, TapeDriver
from amberindex.tape.manifest import ManifestVerificationError, import_tape_manifest
from amberindex.tape.restore import ElevatorRestorer
from amberindex.tape.watermark import EvictionEngine, WatermarkMonitor
from amberindex.targets import OpticalDiscTarget, RemoteNasTarget, RemovableDiskTarget

tape_app = typer.Typer(
    help="LTO-9 tape initialization, sealing, automation, DR import & Bareos/Bacula checks."
)
target_app = typer.Typer(
    help="Storage-agnostic cold archive targets (removable cold disks, LTFS tapes, etc.)."
)
optical_app = typer.Typer(
    help="Blu-ray / M-DISC WORM optical disc bin-packing, PAR2/UDF ISO build & verification."
)


def _require_tape_driver(rt: CliRuntime) -> TapeDriver:
    if rt.tape_driver is not None:
        return rt.tape_driver
    cfg = rt.config
    return RealLtoDriver(
        sd_config_path=cfg.tape.track1_sd_config_path,
        track1_label_regex=cfg.tape.track1_label_regex,
        track1_engine="bacula" if cfg.tape.track1_engine == "bacula" else "bareos",
        bconsole_config_path=cfg.tape.bconsole_config_path,
    )


def stage(
    path: Annotated[Path, typer.Argument(help="File or directory path to stage for cold archive")],
    pair: Annotated[
        str, typer.Option("--pair", help="Target tape pair ID (e.g., ARC-001)")
    ] = "ARC-001",
    pack_small: Annotated[
        bool,
        typer.Option(
            "--pack-small/--no-pack-small",
            help="Pack small files into uncompressed .tar",
        ),
    ] = True,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Stage files into a new batch, packing small files into uncompressed `.tar` bundles."""
    with get_runtime(config) as rt:
        cfg = rt.config
        result = stage_path(
            source_path=path,
            staging_root=cfg.paths.staging_root,
            pair_id=pair,
            store=rt.store,
            policy=rt.policy,
            pack_small=pack_small,
            small_file_threshold_bytes=cfg.tape.small_file_threshold_mb * 1024 * 1024,
            tar_target_max_bytes=cfg.tape.tar_target_max_gb * 1024 * 1024 * 1024,
            circuit_breaker_flag_file=cfg.paths.circuit_breaker_flag_file,
            rel_base=cfg.paths.nas_hot_root,
            allow_sensitive_on_local=cfg.privacy.allow_sensitive_on_local,
            tika_locality=cfg.tika.locality,
            remote_tier0_policy=cfg.privacy.remote_tier0_policy,
            readonly_roots=collect_readonly_storage_roots(cfg),
            artifacts_root=cfg.paths.artifacts_root,
        )
        console.print(
            f"[green]Staged {result.batch_id}[/green] -> pair={result.pair_id}, "
            f"bundles={len(result.bundles)}, loose={len(result.loose_files)}, "
            f"size={format_bytes(result.total_bytes)}, stage1_done={result.stage1_done}"
        )


def restore(
    sha256s: Annotated[list[str], typer.Argument(help="One or more SHA-256 file IDs to restore")],
    out: Annotated[Path, typer.Option("--out", help="Destination directory for restored files")],
    volume: Annotated[
        str | None, typer.Option("--volume", help="Specific volume_id to restore from")
    ] = None,
    mount: Annotated[
        Path | None, typer.Option("--mount", help="Override mounted volume root path")
    ] = None,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Elevator-sorted O(1) `lseek` restore with streaming SHA-256 verification."""
    with get_runtime(config) as rt:
        restorer = ElevatorRestorer(rt.store)
        plan = restorer.plan_restore(sha256s, preferred_volume=volume)

        total_files = 0
        total_bytes = 0
        total_elapsed = 0.0

        for vol_id, items in plan.items():
            vol_meta = rt.store.get_volume(vol_id)
            if mount is not None:
                vol_root = mount
            elif vol_id in rt.volume_roots:
                vol_root = rt.volume_roots[vol_id]
            elif vol_meta is not None and vol_meta["tier"] == "cold":
                vol_root = rt.config.paths.ltfs_mountpoint
            elif (
                vol_meta is not None
                and isinstance(vol_meta.get("meta"), dict)
                and vol_meta["meta"].get("root")
            ):
                vol_root = Path(str(vol_meta["meta"]["root"]))
            else:
                vol_root = rt.config.paths.ltfs_mountpoint

            report = restorer.restore_volume_items(
                volume_root=vol_root,
                items=items,
                out_dir=out,
                readonly_roots=collect_readonly_storage_roots(rt.config),
            )
            total_files += len(report.items)
            total_bytes += report.total_bytes
            total_elapsed += report.elapsed_seconds

        throughput = (
            (total_bytes / (1024 * 1024)) / total_elapsed if total_elapsed > 0 else 0.0
        )
        console.print(
            f"[green]Restored {total_files} file(s)[/green] ({format_bytes(total_bytes)}) "
            f"to {out} — SHA-256 verified ({throughput:.2f} MiB/s)"
        )


def abort(
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Touch `/run/amberindex/abort` to cancel an active 30s auto-flush countdown."""
    with get_runtime(config) as rt:
        flag = rt.config.paths.abort_flag_file
        assert_not_readonly_storage(flag, config=rt.config, operation="write abort flag")
        flag.parent.mkdir(parents=True, exist_ok=True)
        flag.write_text("abort\n", encoding="utf-8")
        console.print(f"[yellow]Abort signal written:[/yellow] {flag}")


def watermark(
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Run staging watermark monitor (70%/85%/90% circuit breaker) & dual-copy eviction sweep."""
    with get_runtime(config) as rt:
        eviction = EvictionEngine(
            rt.store, rt.config, rt.notifier, usage_provider=rt.usage_provider
        ).evict_eligible_batches()
        monitor = WatermarkMonitor(
            rt.store,
            rt.config,
            rt.notifier,
            usage_provider=rt.usage_provider,
            bacula_provider=rt.bacula_provider,
        )
        wm_status = monitor.check()
        console.print(
            f"Watermark level=[bold]{wm_status.level}[/bold] ({wm_status.usage_percent:.1f}%) "
            f"circuit_breaker={wm_status.circuit_breaker_active} "
            f"evicted={list(eviction.evicted_batches)}"
        )


@tape_app.command("init")
def tape_init(
    volume_id: Annotated[str, typer.Argument(help="LTFS volume label, e.g. ARC-001A")],
    pair: Annotated[str, typer.Option("--pair", help="Tape pair ID, e.g. ARC-001")],
    capacity_tb: Annotated[
        float, typer.Option("--capacity-tb", help="Native tape capacity TB")
    ] = 18.0,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Skip interactive confirmation")] = False,
    force_overwrite: Annotated[
        bool,
        typer.Option(
            "--force-overwrite",
            help="DANGEROUS: permit formatting a non-blank tape or existing volume record",
        ),
    ] = False,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Manual workflow to verify `stenc` encryption, run `mkltfs`, and register volume."""
    if not yes and not typer.confirm(
        f"Format currently inserted tape with LTFS label {volume_id} (pair {pair})? "
        "THIS ERASES EXISTING MEDIA."
    ):
        raise typer.Abort()

    with get_runtime(config) as rt:
        agent = TapeAgent(rt.store, _require_tape_driver(rt), rt.config, rt.notifier)
        vol = agent.manual_init_tape(
            volume_id=volume_id,
            pair_id=pair,
            capacity_bytes=int(capacity_tb * 1_000_000_000_000),
            force_overwrite=force_overwrite,
        )
        console.print(
            f"[green]Initialized LTFS volume {vol['volume_id']}[/green] "
            f"(pair={vol['pair_id']}, kad={vol['encryption_kad']})"
        )


@tape_app.command("seal")
def tape_seal(
    pair_id: Annotated[str, typer.Argument(help="Tape pair ID to seal (e.g. ARC-001)")],
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Mark `<pair_id>A` and `<pair_id>B` as `sealed` (read-only)."""
    with get_runtime(config) as rt:
        vols = rt.store.list_volumes(pair_id=pair_id)
        if not vols:
            console.print(f"[red]No registered volumes found for pair {pair_id!r}[/red]")
            raise typer.Exit(code=1)
        sealed_ids: list[str] = []
        for vol in vols:
            vid = str(vol["volume_id"])
            rt.store.update_volume_status(vid, "sealed")
            sealed_ids.append(vid)
        console.print(f"[green]Sealed tape pair {pair_id}:[/green] {', '.join(sealed_ids)}")


@tape_app.command("run-once")
def tape_run_once(
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Run one cycle of the `udev` full-auto tape insertion handler."""
    with get_runtime(config) as rt:
        agent = TapeAgent(rt.store, _require_tape_driver(rt), rt.config, rt.notifier)
        res = agent.handle_tape_insertion()
        console.print(
            f"Tape agent action=[bold]{res.action}[/bold] volume={res.volume_id or '-'} "
            f"batches={list(res.batches_written)} evicted={list(res.evicted_batches)}"
        )
        if res.action == "error":
            raise typer.Exit(code=1)


def _run_track1_check(sd_conf: Path, dir_conf: Path | None, engine_label: str) -> None:
    sd_res = verify_bareos_sd_config(sd_conf)
    ok = sd_res.ok
    for err in sd_res.errors:
        console.print(f"[red]ERROR:[/red] {err}")

    if dir_conf is not None:
        dir_res = verify_bareos_dir_config(dir_conf)
        ok = ok and dir_res.ok
        for err in dir_res.errors:
            console.print(f"[red]ERROR:[/red] {err}")
        for warn in dir_res.warnings:
            console.print(f"[yellow]WARN:[/yellow] {warn}")

    if not ok:
        raise typer.Exit(code=1)
    console.print(f"[green]{engine_label} coexistence safeguards verified OK.[/green]")


@tape_app.command("watch")
def tape_watch(
    interval: Annotated[
        float,
        typer.Option("--interval", help="Polling interval in seconds for LXC `sg_turs` watcher"),
    ] = 5.0,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Edge-triggered `sg_turs` tape watcher daemon (ideal inside Proxmox LXC containers)."""
    with get_runtime(config) as rt:
        agent = TapeAgent(rt.store, _require_tape_driver(rt), rt.config, rt.notifier)
        watcher = TapeWatcher(agent, poll_interval_seconds=interval)
        console.print(
            f"[green]Watching {rt.config.tape.sg_device}[/green] every {interval:.1f}s "
            "(Ctrl+C to stop)..."
        )
        try:
            watcher.watch_forever()
        except KeyboardInterrupt:
            console.print("[yellow]Tape watcher stopped.[/yellow]")


@tape_app.command("import-manifest")
def tape_import_manifest(
    target: Annotated[
        Path,
        typer.Argument(
            help="Path to mounted LTFS root (e.g. /mnt/ltfs) or `.manifest.jsonl.zst` file"
        ),
    ],
    volume: Annotated[
        str | None, typer.Option("--volume", help="Override volume_id (e.g. ARC-001A)")
    ] = None,
    pair: Annotated[
        str | None, typer.Option("--pair", help="Override tape pair_id (e.g. ARC-001)")
    ] = None,
    skip_verify: Annotated[
        bool,
        typer.Option(
            "--skip-verify",
            help="Skip `_catalog/SHA256SUMS` verification (for standalone manifest recovery)",
        ),
    ] = False,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Self-healing DR: import a tape's `/_catalog/<vol>.manifest.jsonl.zst` into PostgreSQL."""
    with get_runtime(config) as rt:
        try:
            res = import_tape_manifest(
                rt.store,
                manifest_path=target,
                volume_id=volume,
                pair_id=pair,
                verify_checksums=not skip_verify,
            )
        except (FileNotFoundError, ValueError, ManifestVerificationError) as exc:
            console.print(f"[red]Manifest import failed:[/red] {exc}")
            raise typer.Exit(code=1) from exc

        console.print(
            f"[green]Imported manifest for {res.volume_id}[/green] "
            f"(checksums_verified={res.checksums_verified}): "
            f"objects={res.objects_imported} locations={res.locations_imported} "
            f"enrichments={res.enrichments_imported} relations={res.relations_imported}"
        )


@tape_app.command("check-bareos")
def tape_check_bareos(
    sd_conf: Annotated[
        Path, typer.Argument(help="Path to /etc/bareos/bareos-sd.d (or .conf file)")
    ] = Path("/etc/bareos/bareos-sd.d"),
    dir_conf: Annotated[
        Path | None, typer.Option("--dir-conf", help="Path to /etc/bareos/bareos-dir.d")
    ] = None,
) -> None:
    """Pre-flight verifier for Bareos SD & Director single-drive coexistence safeguards."""
    _run_track1_check(sd_conf, dir_conf, "Bareos")


@tape_app.command("check-bacula")
def tape_check_bacula(
    sd_conf: Annotated[Path, typer.Argument(help="Path to bacula-sd.conf")],
    dir_conf: Annotated[
        Path | None, typer.Option("--dir-conf", help="Path to bacula-dir.conf")
    ] = None,
) -> None:
    """Pre-flight verifier for Bacula SD & Director single-drive coexistence safeguards."""
    _run_track1_check(sd_conf, dir_conf, "Bacula")


@target_app.command("init-disk")
def target_init_disk(
    volume_id: Annotated[str, typer.Argument(help="Cold disk volume ID, e.g. DISK-001B")],
    pair: Annotated[str, typer.Option("--pair", help="Archive pair ID, e.g. ARC-001")],
    mount: Annotated[Path, typer.Option("--mount", help="Mounted offline disk directory")],
    force: Annotated[bool, typer.Option("--force", help="Overwrite existing disk marker")] = False,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Initialize a mounted removable USB/SATA HDD as a cold `ArchiveTarget` volume."""
    with get_runtime(config) as rt:
        target = RemovableDiskTarget(
            volume_id=volume_id,
            pair_id=pair,
            mountpoint=mount,
            store=rt.store,
            config=rt.config,
            notifier=rt.notifier,
            usage_provider=rt.usage_provider,
        )
        vol = target.init_volume(force=force)
        console.print(
            f"[green]Initialized cold disk volume {vol['volume_id']}[/green] "
            f"(pair={vol['pair_id']}, mount={mount})"
        )


@target_app.command("flush-disk")
def target_flush_disk(
    volume_id: Annotated[str, typer.Argument(help="Registered cold disk volume ID")],
    pair: Annotated[str, typer.Option("--pair", help="Archive pair ID, e.g. ARC-001")],
    mount: Annotated[Path, typer.Option("--mount", help="Mounted offline disk directory")],
    slot: Annotated[str, typer.Option("--slot", help="Copy slot: A or B")] = "B",
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Flush verified staging batches to a removable cold disk and export self-healing manifest."""
    with get_runtime(config) as rt:
        target = RemovableDiskTarget(
            volume_id=volume_id,
            pair_id=pair,
            mountpoint=mount,
            store=rt.store,
            config=rt.config,
            notifier=rt.notifier,
            usage_provider=rt.usage_provider,
        )
        res = target.flush_pending_batches(copy_slot=slot)
        console.print(
            f"[green]Flushed {len(res.batches_written)} batch(es) to {res.volume_id}[/green] "
            f"(slot={res.copy_slot}, written={format_bytes(res.bytes_written)}, "
            f"evicted={', '.join(res.evicted_batches) or 'none'})"
        )


@optical_app.command("plan")
def optical_plan(
    volume_id: Annotated[str, typer.Argument(help="Optical disc label, e.g. BD-001")],
    media: Annotated[
        str, typer.Option("--media", help="bdr-25g|mdisc-25g|bdr-50g|bdxl-100g|mdisc-100g")
    ] = "bdr-25g",
    par2_percent: Annotated[
        int, typer.Option("--par2", help="PAR2 Reed-Solomon redundancy percent")
    ] = 10,
    profile: Annotated[
        str | None, typer.Option("--profile", help="Restrict to a Protection Profile name")
    ] = None,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Bin-pack online files missing an `optical_worm` Blu-ray copy into a disc plan."""
    with get_runtime(config) as rt:
        target = OpticalDiscTarget(
            store=rt.store, config=rt.config, policy=rt.policy, volume_roots=rt.volume_roots
        )
        plan = target.plan_disc(
            volume_id=volume_id,
            media_profile=media,
            par2_redundancy_percent=par2_percent,
            profile_filter=profile,
        )
        console.print(
            f"[bold]Optical Plan {plan.volume_id}[/bold] "
            f"({plan.media_profile}, PAR2 {par2_percent}%): "
            f"{len(plan.files)} file(s), {format_bytes(plan.planned_bytes)} / "
            f"{format_bytes(plan.usable_data_budget_bytes)} ({plan.fill_percent:.1f}% full)"
        )


@optical_app.command("build")
def optical_build(
    volume_id: Annotated[str, typer.Argument(help="Optical disc label, e.g. BD-001")],
    out_iso: Annotated[
        Path | None, typer.Option("--out-iso", help="Output UDF 2.50 ISO path")
    ] = None,
    media: Annotated[str, typer.Option("--media")] = "bdr-25g",
    par2_percent: Annotated[int, typer.Option("--par2")] = 10,
    geo_zone: Annotated[str, typer.Option("--geo-zone")] = "home",
    no_par2: Annotated[bool, typer.Option("--no-par2")] = False,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Stage planned Blu-ray files read-only, generate PAR2 + manifest & master UDF 2.50 ISO."""
    with get_runtime(config) as rt:
        target = OpticalDiscTarget(
            store=rt.store, config=rt.config, policy=rt.policy, volume_roots=rt.volume_roots
        )
        plan = target.plan_disc(
            volume_id=volume_id, media_profile=media, par2_redundancy_percent=par2_percent
        )
        work_dir = rt.config.paths.staging_root / "optical_work"
        res = target.build_iso(
            plan,
            work_dir=work_dir,
            output_iso=out_iso,
            generate_par2=not no_par2,
            geo_zone=geo_zone,
        )
        console.print(
            f"[green]Built optical disc {res.volume_id}:[/green] files={res.files_copied} "
            f"bytes={format_bytes(res.total_bytes)} par2={res.par2_generated} "
            f"iso={res.iso_path or '(tree only)'}"
        )


@optical_app.command("verify")
def optical_verify(
    volume_id: Annotated[str, typer.Argument(help="Optical disc label, e.g. BD-001")],
    mount: Annotated[Path, typer.Option("--mount", help="Mounted burned Blu-ray path")],
    geo_zone: Annotated[str | None, typer.Option("--geo-zone")] = None,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Read back and SHA-256 verify a burned Blu-ray disc, then seal it as WORM in PostgreSQL."""
    with get_runtime(config) as rt:
        target = OpticalDiscTarget(
            store=rt.store, config=rt.config, policy=rt.policy, volume_roots=rt.volume_roots
        )
        res = target.verify_burned_disc(
            volume_id=volume_id, mountpoint=mount, geo_zone=geo_zone
        )
        console.print(
            f"[green]Verified & SEALED WORM disc {res.volume_id}[/green] "
            f"(geo={res.geo_zone}): {res.verified_files} file(s), "
            f"{format_bytes(res.total_bytes)}"
        )


def remote_list(
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """List configured offsite / China remote NAS targets."""
    with get_runtime(config) as rt:
        tbl = Table(title="Configured Offsite Remote NAS Targets")
        tbl.add_column("Volume ID")
        tbl.add_column("Label")
        tbl.add_column("Geo Zone")
        tbl.add_column("Mode")
        tbl.add_column("Remote")
        tbl.add_column("Encrypted")
        for rc in rt.config.remote_targets:
            tbl.add_row(
                rc.volume_id,
                rc.label,
                rc.geo_zone,
                rc.mode,
                rc.rclone_remote or "-",
                "yes" if rc.encrypted_transport else "no",
            )
        console.print(tbl)


def remote_verify(
    volume_id: Annotated[str, typer.Argument(help="Remote NAS volume_id, e.g. CN-NAS")],
    manifest: Annotated[
        Path | None,
        typer.Option("--manifest", help="Optional local SHA256SUMS file fetched from remote NAS"),
    ] = None,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Read-only SHA-256 verification of files present on an offsite/China remote NAS."""
    with get_runtime(config) as rt:
        matches = [r for r in rt.config.remote_targets if r.volume_id == volume_id]
        if not matches:
            console.print(f"[red]Unknown remote target:[/red] {volume_id}")
            raise typer.Exit(code=1)
        target = RemoteNasTarget(
            remote_cfg=matches[0],
            store=rt.store,
            config=rt.config,
            policy=rt.policy,
            volume_roots=rt.volume_roots,
        )
        res = (
            target.verify_manifest_text(manifest.read_text(encoding="utf-8"))
            if manifest is not None
            else target.verify_via_rclone_hashsum()
        )
        console.print(
            f"[green]Verified remote target {res.volume_id} ({res.geo_zone}):[/green] "
            f"matched={res.matched_objects} unmatched={res.unmatched_remote_files} "
            f"evicted={res.evicted_vanished_locations}"
        )


def remote_sync(
    volume_id: Annotated[str, typer.Argument(help="Remote NAS volume_id, e.g. CN-NAS")],
    source_volume: Annotated[str, typer.Option("--source-volume")] = "NAS-HOT",
    profile: Annotated[str | None, typer.Option("--profile")] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run")] = False,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Policy-driven rclone push of files missing this target's geo_zone (requires rclone_push)."""
    with get_runtime(config) as rt:
        matches = [r for r in rt.config.remote_targets if r.volume_id == volume_id]
        if not matches:
            console.print(f"[red]Unknown remote target:[/red] {volume_id}")
            raise typer.Exit(code=1)
        target = RemoteNasTarget(
            remote_cfg=matches[0],
            store=rt.store,
            config=rt.config,
            policy=rt.policy,
            volume_roots=rt.volume_roots,
        )
        res = target.push_missing_files(
            source_volume_id=source_volume, profile_filter=profile, dry_run=dry_run
        )
        console.print(
            f"[green]Remote sync {res.volume_id} ({res.geo_zone}):[/green] "
            f"selected={res.files_selected} ({format_bytes(res.bytes_selected)}) "
            f"blocked_tier0={res.blocked_tier0_files} skipped_offline={res.skipped_offline_files}"
        )


def node_ping(
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Test mutual TLS handshake & inspect verified identity on the Core Control Plane."""
    from amberindex.config import load_config

    cfg = load_config(config)
    with MtlsNodeClient.from_config(cfg) as client:
        info = client.whoami()
        console.print(
            f"[green]mTLS handshake verified[/green] ({info.get('tls_version')})\n"
            f"  Node ID:     {info['node_id']} (role={info['role']})\n"
            f"  Fingerprint: {info['fingerprint_sha256']}\n"
            f"  Registered:  {info['registered']} (status={info.get('status') or '-'})"
        )


def node_run(
    once: Annotated[
        bool,
        typer.Option("--once", help="Send one heartbeat, run at most one task, and exit"),
    ] = False,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Run the distributed Archiver node daemon over mTLS (heartbeat + capability task pull)."""
    with get_runtime(config) as rt, MtlsNodeClient.from_config(rt.config) as client:
        agent = ArchiverNodeAgent(
            config=rt.config,
            client=client,
            handlers=build_default_archiver_handlers(rt),
        )
        hb = agent.send_heartbeat()
        console.print(
            f"[green]Archiver node {rt.config.node_agent.node_id} online[/green] "
            f"(caps={rt.config.node_agent.capabilities}, status={hb['node']['status']})"
        )
        if once:
            executed = agent.poll_and_execute_once()
            if executed is None:
                console.print("[dim]No pending tasks matched this node's capabilities.[/dim]")
            else:
                console.print(
                    f"Task #{executed.task_id} ({executed.task_type}) -> "
                    f"[bold]{executed.status}[/bold]"
                )
            return
        try:
            agent.run_forever()
        except KeyboardInterrupt:
            console.print("[yellow]Archiver node agent stopped.[/yellow]")


def register_cli(root_app: typer.Typer) -> None:
    """Entry-point hook (`amberindex.cli`) registering cold archiver commands & subapps."""
    root_app.command("stage")(stage)
    root_app.command("restore")(restore)
    root_app.command("abort")(abort)
    root_app.command("watermark")(watermark)
    root_app.add_typer(tape_app, name="tape")
    root_app.add_typer(target_app, name="target")
    root_app.add_typer(optical_app, name="optical")

    remote_app = get_or_create_subapp(
        root_app,
        "remote",
        help="Offsite / China remote NAS read-only hashsum verification & rclone policy sync.",
    )
    if not subapp_has_command(remote_app, "list"):
        remote_app.command("list")(remote_list)
    if not subapp_has_command(remote_app, "verify"):
        remote_app.command("verify")(remote_verify)
    if not subapp_has_command(remote_app, "sync"):
        remote_app.command("sync")(remote_sync)

    node_app = get_or_create_subapp(
        root_app,
        "node",
        help="Distributed Archiver node fleet management, mTLS control plane & node daemon.",
    )
    if not subapp_has_command(node_app, "ping"):
        node_app.command("ping")(node_ping)
    if not subapp_has_command(node_app, "run"):
        node_app.command("run")(node_run)
