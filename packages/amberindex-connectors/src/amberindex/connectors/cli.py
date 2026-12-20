"""CLI plugin registering read-only connector commands (`immich`, `bareos`) on `amberctl`."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.table import Table

from amberindex.bareos_sync import BareosCatalogSyncer
from amberindex.cli import (
    console,
    format_bytes,
    get_or_create_subapp,
    get_runtime,
    subapp_has_command,
)
from amberindex.immich import ImmichBackupManager
from amberindex.remote_nas_observer import RemoteNasObserver

immich_app = typer.Typer(
    help="Read-only Immich library backup, DB freshness checks & album/people metadata sync."
)
bareos_app = typer.Typer(
    help="Strictly read-only Bareos catalog file-hash -> physical tape volume sync."
)


@bareos_app.command("sync")
def bareos_sync(
    min_job_id: Annotated[
        int, typer.Option("--min-job-id", help="Sync only Bareos JobIds strictly greater than this")
    ] = 0,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Read-only sync of Bareos file SHA-256 digests -> physical tape volumes (`BAR-xxx`)."""
    with get_runtime(config) as rt:
        syncer = BareosCatalogSyncer(rt.store, rt.config, rt.policy)
        res = syncer.sync(min_job_id=min_job_id)
        console.print(
            f"[green]Bareos catalog sync complete:[/green] rows={res.rows_scanned} "
            f"sha256_matched={res.matched_by_sha256} lstat_matched={res.matched_by_lstat_path} "
            f"offline_created={res.offline_objects_created} locations={res.locations_upserted} "
            f"spanning={res.spanning_files_mapped} volumes={res.volumes_registered} "
            f"evicted={', '.join(res.stale_volumes_evicted) or 'none'}"
        )


@bareos_app.command("status")
def bareos_status(
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Show synced Bareos volumes and read-only uncopied DiskPool summary."""
    with get_runtime(config) as rt:
        bareos_vols = [v for v in rt.store.list_volumes() if v.get("driver") == "bareos"]
        file_counts = rt.store.get_volume_file_counts()
        tbl = Table(title="Synced Bareos Volumes (Read-Only)")
        tbl.add_column("Volume")
        tbl.add_column("Tier")
        tbl.add_column("Status")
        tbl.add_column("Pool")
        tbl.add_column("Media Type")
        tbl.add_column("Tracked Files", justify="right")
        for vol in bareos_vols:
            vid = str(vol["volume_id"])
            meta = dict(vol.get("meta") or {})
            active_count = file_counts.get(vid, 0)
            tbl.add_row(
                vid,
                str(vol["tier"]),
                str(vol["status"]),
                str(meta.get("pool") or "-"),
                str(meta.get("media_type") or "-"),
                str(active_count),
            )
        console.print(tbl)


@immich_app.command("status")
def immich_status(
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Inspect Immich backup directories, DB dump freshness, cache savings & 2-copy coverage."""
    with get_runtime(config) as rt:
        mgr = ImmichBackupManager(rt.store, rt.config, rt.policy, rt.notifier)
        insp = mgr.inspect()

        console.print(
            f"[bold]Immich Upload Location:[/bold] {insp.upload_location} "
            f"({'exists' if insp.exists else 'MISSING'})"
        )
        inc_dirs = ", ".join(insp.present_include_dirs) or "-"
        console.print(
            f"[bold]Critical Data to Back Up:[/bold] {insp.included_files} file(s) "
            f"({format_bytes(insp.included_bytes)}) in {inc_dirs}"
        )
        console.print(
            f"[bold]Excluded Regenerable Caches:[/bold] {insp.excluded_cache_files} file(s) "
            f"({format_bytes(insp.excluded_cache_bytes)} saved from tape)"
        )
        if insp.latest_db_backup is not None:
            db_b = insp.latest_db_backup
            fresh_tag = "[green]FRESH[/green]" if db_b.is_fresh else "[red]STALE[/red]"
            console.print(
                f"[bold]Latest DB Dump:[/bold] {db_b.rel_path} "
                f"({format_bytes(db_b.size_bytes)}, age={db_b.age_hours:.1f}h) {fresh_tag}"
            )
        else:
            console.print("[bold]Latest DB Dump:[/bold] [yellow]None found under backups/[/yellow]")

        cov = insp.coverage
        console.print(
            f"[bold]Cold 3-2-1 Coverage:[/bold] tracked={cov.total_tracked_files} "
            f"2x_verified={cov.dual_copy_verified} ({cov.dual_copy_percent:.1f}%) "
            f"1x_only={cov.single_copy_verified} hot_only={cov.hot_only_unarchived}"
        )
        for warn in insp.warnings:
            console.print(f"[yellow]Warning:[/yellow] {warn}")


@immich_app.command("scan")
def immich_scan(
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Read-only incremental scan of Immich critical directories (skips thumbs/encoded-video)."""
    with get_runtime(config) as rt:
        mgr = ImmichBackupManager(rt.store, rt.config, rt.policy, rt.notifier)
        stats = mgr.scan()
        console.print(
            f"[green]Immich scan complete ({stats.volume_id}):[/green] "
            f"scanned={stats.scanned_files} new={stats.new_objects} "
            f"cache_hits={stats.cache_hits} tier0={stats.tier0_files} "
            f"stage1_jobs={stats.enqueued_stage1_jobs}"
        )


@immich_app.command("sync-meta")
def immich_sync_meta(
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Read-only sync of Immich albums, people, favorites & descriptions into AmberIndex."""
    with get_runtime(config) as rt:
        mgr = ImmichBackupManager(rt.store, rt.config, rt.policy, rt.notifier)
        res = mgr.sync_metadata()
        console.print(
            f"[green]Immich metadata sync complete:[/green] "
            f"albums={res.albums_fetched} people={res.people_fetched} "
            f"matched={res.assets_matched} unmatched={res.assets_unmatched} "
            f"enrichments={res.enrichments_written}"
        )


@immich_app.command("backup")
def immich_backup(
    pair: Annotated[
        str | None, typer.Option("--pair", help="Target tape pair ID (default: immich config)")
    ] = None,
    pack_small: Annotated[
        bool,
        typer.Option(
            "--pack-small/--no-pack-small",
            help="Pack small files into uncompressed .tar",
        ),
    ] = True,
    pg_dump: Annotated[
        bool,
        typer.Option("--pg-dump", help="Also run on-demand pg_dump using immich.database_dsn"),
    ] = False,
    force_stale_db: Annotated[
        bool,
        typer.Option("--force-stale-db", help="Proceed even if Immich DB backup is missing/stale"),
    ] = False,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Stage critical Immich library + DB dumps into a Dual-Copy LTO-9 batch (read-only)."""
    with get_runtime(config) as rt:
        mgr = ImmichBackupManager(rt.store, rt.config, rt.policy, rt.notifier)
        try:
            res = mgr.stage_backup(
                pair_id=pair,
                pack_small=pack_small,
                run_pg_dump=pg_dump,
                force_stale_db=force_stale_db,
            )
        except RuntimeError as exc:
            console.print(f"[red]Immich backup staging unavailable:[/red] {exc}")
            raise typer.Exit(code=1) from exc
        st = res.staging_result
        console.print(
            f"[green]Staged Immich backup {st.batch_id}[/green] -> pair={st.pair_id}, "
            f"bundles={len(st.bundles)}, loose={len(st.loose_files)}, "
            f"size={format_bytes(st.total_bytes)}, "
            f"skipped_cache={format_bytes(res.inspection.excluded_cache_bytes)}"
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
        observer = RemoteNasObserver(remote_cfg=matches[0], store=rt.store)
        res = (
            observer.verify_manifest_text(manifest.read_text(encoding="utf-8"))
            if manifest is not None
            else observer.verify_via_rclone_hashsum()
        )
        console.print(
            f"[green]Verified remote target {res.volume_id} ({res.geo_zone}):[/green] "
            f"matched={res.matched_objects} unmatched={res.unmatched_remote_files} "
            f"evicted={res.evicted_vanished_locations}"
        )


def register_cli(root_app: typer.Typer) -> None:
    """Entry-point hook (`amberindex.cli`) registering read-only connector subcommands."""
    root_app.add_typer(immich_app, name="immich")
    root_app.add_typer(bareos_app, name="bareos")
    remote_app = get_or_create_subapp(
        root_app,
        "remote",
        help="Offsite / China remote NAS read-only SHA-256 verification.",
    )
    if not subapp_has_command(remote_app, "list"):
        remote_app.command("list")(remote_list)
    if not subapp_has_command(remote_app, "verify"):
        remote_app.command("verify")(remote_verify)
