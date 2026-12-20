"""`amberctl` Typer + Rich CLI entrypoint for AmberIndex (Section 9)."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.table import Table

from amberindex.bareos_sync import BareosCatalogSyncer
from amberindex.catalog import CatalogStore, PostgresCatalogStore
from amberindex.compliance import ComplianceEvaluator
from amberindex.config import AmberindexConfig, load_config
from amberindex.db import Database
from amberindex.desensitize import get_desensitizer_status
from amberindex.immich import ImmichBackupManager
from amberindex.notify import Notifier, NtfyNotifier
from amberindex.packer import stage_path
from amberindex.policy import PrivacyPolicy, load_policy
from amberindex.projector import MeilisearchAdapter, SearchIndexClient
from amberindex.services import AmberindexServices
from amberindex.storage_guard import assert_not_readonly_storage, collect_readonly_storage_roots
from amberindex.tape.agent import TapeAgent, TapeWatcher
from amberindex.tape.bareos import verify_bareos_dir_config, verify_bareos_sd_config
from amberindex.tape.driver import DiskUsage, RealLtoDriver, TapeDriver, get_filesystem_usage
from amberindex.tape.manifest import ManifestVerificationError, import_tape_manifest
from amberindex.tape.restore import ElevatorRestorer
from amberindex.tape.watermark import (
    BaculaUncopiedSummary,
    EvictionEngine,
    WatermarkMonitor,
    query_bareos_uncopied_jobs,
)
from amberindex.targets import OpticalDiscTarget, RemoteNasTarget, RemovableDiskTarget

app = typer.Typer(
    name="amberctl",
    help="AmberIndex: Cold archive, dual-track LTO-9 automation & multimodal search CLI.",
    no_args_is_help=True,
)
tape_app = typer.Typer(
    help="LTO-9 tape initialization, sealing, automation, DR import & Bareos/Bacula checks."
)
policy_app = typer.Typer(help="Privacy policy diagnostics (Strict Default-Deny).")
immich_app = typer.Typer(
    help="Read-only Immich library backup, DB freshness checks & album/people metadata sync."
)
source_app = typer.Typer(
    help="Plug-and-play backup sources (nas-hot, immich, and custom BackupSource plugins)."
)
target_app = typer.Typer(
    help="Storage-agnostic cold archive targets (removable cold disks, LTFS tapes, etc.)."
)
bareos_app = typer.Typer(
    help="Strictly read-only Bareos catalog file-hash -> physical tape volume sync."
)
optical_app = typer.Typer(
    help="Blu-ray / M-DISC WORM optical disc bin-packing, PAR2/UDF ISO build & verification."
)
remote_app = typer.Typer(
    help="Offsite / China remote NAS read-only hashsum verification & rclone policy sync."
)

app.add_typer(tape_app, name="tape")
app.add_typer(policy_app, name="policy")
app.add_typer(immich_app, name="immich")
app.add_typer(source_app, name="source")
app.add_typer(target_app, name="target")
app.add_typer(bareos_app, name="bareos")
app.add_typer(optical_app, name="optical")
app.add_typer(remote_app, name="remote")

console = Console()


@dataclass(slots=True)
class CliRuntime:
    """Bundled runtime services used by CLI commands (injectable for E2E tests)."""

    config: AmberindexConfig
    policy: PrivacyPolicy
    store: CatalogStore
    search_client: SearchIndexClient
    tape_driver: TapeDriver
    notifier: Notifier
    volume_roots: dict[str, Path] = field(default_factory=dict)
    usage_provider: Callable[[Path], DiskUsage] = get_filesystem_usage
    bacula_provider: Callable[[], BaculaUncopiedSummary] | None = None
    embed_query_fn: Callable[[str], list[float]] | None = None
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

    def close(self) -> None:
        if self._db is not None:
            self._db.close()


_RUNTIME_OVERRIDE: CliRuntime | None = None


@contextmanager
def runtime_override(rt: CliRuntime):
    """Test helper allowing CLI tests to inject mock/in-memory services cleanly."""
    global _RUNTIME_OVERRIDE
    prev = _RUNTIME_OVERRIDE
    _RUNTIME_OVERRIDE = rt
    try:
        yield rt
    finally:
        _RUNTIME_OVERRIDE = prev


@contextmanager
def _get_runtime(config_path: Path | None = None):
    if _RUNTIME_OVERRIDE is not None:
        yield _RUNTIME_OVERRIDE
        return

    cfg = load_config(config_path)
    policy = load_policy(cfg.paths.policy_file)
    db = Database.from_config(cfg.database, open_pool=True)
    rt = CliRuntime(
        config=cfg,
        policy=policy,
        store=PostgresCatalogStore(db),
        search_client=MeilisearchAdapter(cfg.meilisearch.url, cfg.meilisearch.api_key),
        tape_driver=RealLtoDriver(
            sd_config_path=cfg.tape.track1_sd_config_path,
            track1_label_regex=cfg.tape.track1_label_regex,
            track1_engine=(
                "bacula" if cfg.tape.track1_engine == "bacula" else "bareos"
            ),
            bconsole_config_path=cfg.tape.bconsole_config_path,
        ),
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
        yield rt
    finally:
        rt.close()


def _format_bytes(num_bytes: int | None) -> str:
    if num_bytes is None:
        return "-"
    val = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if val < 1024.0 or unit == "TiB":
            return f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{num_bytes} B"


@app.command()
def status(
    config: Annotated[Path | None, typer.Option("--config", help="Path to amberindex.yaml")] = None,
) -> None:
    """Show staging usage vs. 90% cap, pending batches, Bacula queue, tape pairs, and jobs."""
    with _get_runtime(config) as rt:
        cfg = rt.config
        staging_root = cfg.paths.staging_root
        if staging_root.exists():
            usage = rt.usage_provider(staging_root)
            pct = usage.usage_percent
            usage_str = (
                f"{pct:.1f}% ({_format_bytes(usage.used_bytes)} / "
                f"{_format_bytes(usage.total_bytes)}) "
                f"vs {cfg.watermark.circuit_breaker_percent:.0f}% cap"
            )
        else:
            usage_str = f"missing staging root ({staging_root})"

        cb_active = cfg.paths.circuit_breaker_flag_file.exists()
        console.print(f"[bold]Staging Usage:[/bold] {usage_str}")
        console.print(
            f"[bold]Circuit Breaker:[/bold] "
            f"{'[red]PAUSED[/red]' if cb_active else '[green]NORMAL[/green]'}"
        )

        # Track 1 (Bareos / Bacula) summary
        bacula_summary: BaculaUncopiedSummary | None = None
        if rt.bacula_provider is not None:
            bacula_summary = rt.bacula_provider()
        elif cfg.database.track1_catalog_dsn:
            bacula_summary = query_bareos_uncopied_jobs(
                cfg.database.track1_catalog_dsn,
                disk_pool=cfg.tape.track1_disk_pool,
            )
        if bacula_summary is not None:
            t1_label = cfg.tape.track1_engine.capitalize()
            console.print(
                f"[bold]{t1_label} Uncopied DiskPool:[/bold] {bacula_summary.job_count} job(s), "
                f"{_format_bytes(bacula_summary.total_bytes)} "
                f"(oldest {bacula_summary.oldest_job_age_days:.1f}d)"
            )

        # Pending staging batches
        batches_table = Table(title="Pending Staging Batches")
        batches_table.add_column("Batch ID")
        batches_table.add_column("Pair")
        batches_table.add_column("Size")
        batches_table.add_column("Stage 1")
        batches_table.add_column("Copy A")
        batches_table.add_column("Copy B")
        for b in rt.store.list_staging_batches(unevicted_only=True):
            batches_table.add_row(
                str(b["batch_id"]),
                str(b["pair_id"]),
                _format_bytes(int(b["total_bytes"])),
                "DONE" if b["stage1_done"] else "PENDING",
                str(b["copy_a_volume"] or "-")
                + (" (verified)" if b["copy_a_verified"] else ""),
                str(b["copy_b_volume"] or "-")
                + (" (verified)" if b["copy_b_verified"] else ""),
            )
        console.print(batches_table)

        # Cold tape volumes
        vol_table = Table(title="Cold Archive Tape Volumes")
        vol_table.add_column("Volume")
        vol_table.add_column("Pair")
        vol_table.add_column("Status")
        vol_table.add_column("Used")
        vol_table.add_column("Free")
        for v in rt.store.list_volumes(tier="cold"):
            cap = v.get("capacity_bytes")
            used = int(v.get("used_bytes") or 0)
            free = (int(cap) - used) if cap is not None else None
            vol_table.add_row(
                str(v["volume_id"]),
                str(v.get("pair_id") or "-"),
                str(v["status"]),
                _format_bytes(used),
                _format_bytes(free),
            )
        console.print(vol_table)

        # Job queue counts
        counts = rt.store.count_jobs_by_stage_and_status()
        job_table = Table(title="Job Queue Summary")
        job_table.add_column("Stage")
        job_table.add_column("Pending")
        job_table.add_column("Running")
        job_table.add_column("Done")
        job_table.add_column("Skipped")
        job_table.add_column("Failed")
        for stg in (1, 2, 3):
            job_table.add_row(
                f"Stage {stg}",
                str(counts.get((stg, "pending"), 0)),
                str(counts.get((stg, "running"), 0)),
                str(counts.get((stg, "done"), 0)),
                str(counts.get((stg, "skipped"), 0)),
                str(counts.get((stg, "failed"), 0)),
            )
        console.print(job_table)


@app.command()
def scan(
    volume: Annotated[
        str, typer.Option("--volume", help="Volume ID to scan (NAS-HOT or STAGING)")
    ] = "NAS-HOT",
    root: Annotated[
        Path | None, typer.Option("--root", help="Override root directory to scan")
    ] = None,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Run incremental `stat_cache` + `sha256` scan and enqueue Stage 1 jobs."""
    with _get_runtime(config) as rt:
        vol_id = volume.upper()
        if root is not None:
            scan_root = root
        elif vol_id == "NAS-HOT":
            scan_root = rt.config.paths.nas_hot_root
        elif vol_id == "STAGING":
            scan_root = rt.config.paths.staging_root
        else:
            scan_root = rt.volume_roots.get(vol_id, rt.config.paths.nas_hot_root)

        tier = "staging" if vol_id == "STAGING" else "hot"
        scanner = rt.as_core_services().build_scanner()
        stats = scanner.scan_volume(volume_id=vol_id, root_dir=scan_root, tier=tier)
        console.print(
            f"[green]Scan complete ({vol_id}):[/green] "
            f"scanned={stats.scanned_files} cache_hits={stats.cache_hits} "
            f"hashed={stats.hashed_files} new={stats.new_objects} "
            f"reused={stats.reused_objects} modified={stats.modified_files} "
            f"vanished={stats.vanished_files} tier0={stats.tier0_files} "
            f"stage1_jobs={stats.enqueued_stage1_jobs}"
        )


@app.command()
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
    with _get_runtime(config) as rt:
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
        )
        console.print(
            f"[green]Staged {result.batch_id}[/green] -> pair={result.pair_id}, "
            f"bundles={len(result.bundles)}, loose={len(result.loose_files)}, "
            f"size={_format_bytes(result.total_bytes)}, stage1_done={result.stage1_done}"
        )


@app.command()
def search(
    query: Annotated[str, typer.Argument(help="Search query string")],
    tier: Annotated[
        str | None, typer.Option("--tier", help="Filter by tier: hot|staging|cold")
    ] = None,
    vol: Annotated[
        str | None, typer.Option("--vol", help="Filter by volume_id (e.g. ARC-001A)")
    ] = None,
    doc_type: Annotated[
        str | None, typer.Option("--type", help="Filter by doc_type (photo, paper, etc.)")
    ] = None,
    hybrid: Annotated[
        bool,
        typer.Option("--hybrid/--keyword", help="Enable hybrid BM25 + semantic vector search"),
    ] = False,
    limit: Annotated[int, typer.Option("--limit")] = 20,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Search Meilisearch `archive_files` and enrich hits with live PostgreSQL locations."""
    with _get_runtime(config) as rt:
        filters: dict[str, Any] = {}
        if tier:
            filters["tiers"] = tier
        if vol:
            filters["volume_ids"] = vol
        if doc_type:
            filters["doc_type"] = doc_type

        hits, _used_hybrid = rt.as_core_services().search_raw(
            query,
            filters=filters or None,
            hybrid=hybrid,
            limit=limit,
        )

        table = Table(title=f"Search Results ({len(hits)})")
        table.add_column("SHA-256", no_wrap=True)
        table.add_column("Paths")
        table.add_column("Volumes")
        table.add_column("Type")
        table.add_column("Summary / Lineage")

        for hit in hits:
            sha = str(hit["id"])
            live_locs = rt.store.list_locations_for_sha256(sha, active_only=True)
            vols = sorted({str(loc["volume_id"]) for loc in live_locs})
            paths = sorted({str(loc["rel_path"]) for loc in live_locs})
            relations = rt.store.list_relations(sha)
            summary = str(hit.get("summary") or "")
            if relations:
                rel_note = ", ".join(
                    f"{r['relation_type']}:{str(r['derived_sha256'])[:10]}"
                    for r in relations
                )
                summary = f"{summary} [lineage: {rel_note}]".strip()

            table.add_row(
                sha[:16],
                ", ".join(paths[:3]) or "-",
                ", ".join(vols) or "-",
                str(hit.get("doc_type") or hit.get("mime_type") or "-"),
                summary[:120] or "-",
            )

        console.print(table)


@app.command()
def locate(
    sha256: Annotated[str, typer.Argument(help="Full SHA-256 file_id")],
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Print full 1:N location ledger and lineage relations for a `sha256`."""
    with _get_runtime(config) as rt:
        obj = rt.store.get_object(sha256)
        if obj is None:
            console.print(f"[red]Object not found:[/red] {sha256}")
            raise typer.Exit(code=1)

        console.print(
            f"[bold]Object:[/bold] {sha256} | size={_format_bytes(int(obj['size_bytes']))} "
            f"| mime={obj['mime_type']} | privacy_tier={obj['privacy_tier']}"
        )

        loc_table = Table(title="Physical Locations")
        loc_table.add_column("Volume")
        loc_table.add_column("Container")
        loc_table.add_column("Rel Path")
        loc_table.add_column("Offset")
        loc_table.add_column("Verified At")
        loc_table.add_column("State")
        for loc in rt.store.list_locations_for_sha256(sha256, active_only=False):
            loc_table.add_row(
                str(loc["volume_id"]),
                str(loc["container_path"] or "-"),
                str(loc["rel_path"]),
                str(loc["data_offset"]) if loc["data_offset"] is not None else "-",
                str(loc["verified_at"]) if loc["verified_at"] is not None else "-",
                str(loc["state"]),
            )
        console.print(loc_table)

        relations = rt.store.list_relations(sha256)
        if relations:
            rel_table = Table(title="Lineage Relations")
            rel_table.add_column("Source SHA-256")
            rel_table.add_column("Derived SHA-256")
            rel_table.add_column("Type")
            rel_table.add_column("Params")
            for rel in relations:
                rel_table.add_row(
                    str(rel["source_sha256"])[:16],
                    str(rel["derived_sha256"])[:16],
                    str(rel["relation_type"]),
                    str(rel["params"]),
                )
            console.print(rel_table)


@app.command()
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
    with _get_runtime(config) as rt:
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
            f"[green]Restored {total_files} file(s)[/green] ({_format_bytes(total_bytes)}) "
            f"to {out} — SHA-256 verified ({throughput:.2f} MiB/s)"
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

    with _get_runtime(config) as rt:
        agent = TapeAgent(rt.store, rt.tape_driver, rt.config, rt.notifier)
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
    with _get_runtime(config) as rt:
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
    with _get_runtime(config) as rt:
        agent = TapeAgent(rt.store, rt.tape_driver, rt.config, rt.notifier)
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
    with _get_runtime(config) as rt:
        agent = TapeAgent(rt.store, rt.tape_driver, rt.config, rt.notifier)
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
    with _get_runtime(config) as rt:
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


@app.command()
def abort(
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Touch `/run/amberindex/abort` to cancel an active 30s auto-flush countdown."""
    with _get_runtime(config) as rt:
        flag = rt.config.paths.abort_flag_file
        assert_not_readonly_storage(flag, config=rt.config, operation="write abort flag")
        flag.parent.mkdir(parents=True, exist_ok=True)
        flag.write_text("abort\n", encoding="utf-8")
        console.print(f"[yellow]Abort signal written:[/yellow] {flag}")


@policy_app.command("check")
def policy_check(
    path: Annotated[str, typer.Argument(help="Relative or absolute file path to evaluate")],
    mime: Annotated[str | None, typer.Option("--mime", help="Optional MIME type")] = None,
    is_dir: Annotated[bool, typer.Option("--dir", help="Evaluate path as a directory")] = False,
    policy_file: Annotated[
        Path | None, typer.Option("--policy", help="Override policy.yaml path")
    ] = None,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Dry-run `policy.yaml` against a path and print resulting Privacy Tier (0/1/2)."""
    ep_decisions: dict[str, dict[str, Any]] | None = None
    d_status: dict[str, Any] | None = None
    if policy_file is not None:
        pol = load_policy(policy_file)
        decision = pol.classify(path, mime_type=mime, is_dir=is_dir)
    else:
        with _get_runtime(config) as rt:
            decision, ep_decisions = rt.as_core_services().evaluate_policy(
                path, mime_type=mime, is_dir=is_dir
            )
            d_status = get_desensitizer_status(rt.config.privacy)
    console.print(f"[bold]Path:[/bold] {decision.normalized_path}")
    console.print(f"[bold]Privacy Tier:[/bold] Tier {int(decision.tier)} ({decision.tier.name})")
    console.print(f"[bold]Matched Rule:[/bold] {decision.matched_rule} ({decision.rule_kind})")
    console.print(f"[bold]Reason:[/bold] {decision.reason}")
    console.print(
        f"[bold]Static Policy Capabilities:[/bold] Stage1={decision.allows_stage1} "
        f"Stage2_AI={decision.allows_stage2_ai} "
        f"MeiliContent={decision.allows_meilisearch_content}"
    )
    if ep_decisions is not None and d_status is not None:
        console.print(
            f"[bold]Desensitizer Engine:[/bold] {d_status['active_engine']} "
            f"(configured={d_status['configured_engine']}) — {d_status['note']}"
        )
        ep_table = Table(title="Locality-Aware Endpoint Decisions")
        ep_table.add_column("Endpoint")
        ep_table.add_column("Locality")
        ep_table.add_column("Allowed")
        ep_table.add_column("Desensitize")
        ep_table.add_column("Reason")
        for ep_key, info in ep_decisions.items():
            ep_table.add_row(
                ep_key,
                str(info["locality"]).upper(),
                "yes" if info["allowed"] else "no",
                "yes" if info["must_desensitize"] else "no",
                str(info["reason"]),
            )
        console.print(ep_table)


@app.command()
def reindex(
    full: Annotated[
        bool, typer.Option("--full", help="Drop & rebuild Meilisearch index from PostgreSQL SoT")
    ] = True,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Rebuild Meilisearch `archive_files` index completely from PostgreSQL SoT."""
    with _get_runtime(config) as rt:
        count = rt.as_core_services().reindex(full=full)
        console.print(
            f"[green]Reindexed {count} document(s)[/green] into "
            f"`{rt.config.meilisearch.index_name}` (full={full})."
        )


@app.command("link-av1")
def link_av1(
    source_sha256: Annotated[str, typer.Argument(help="Original lossless/raw asset SHA-256")],
    derived_sha256: Annotated[str, typer.Argument(help="Online AV1/proxy asset SHA-256")],
    immich_id: Annotated[str | None, typer.Option("--immich-id", help="Immich asset ID")] = None,
    crf: Annotated[int | None, typer.Option("--crf", help="AV1 encoder CRF value")] = None,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Record Phase 2 AV1 lineage in `object_relations`."""
    with _get_runtime(config) as rt:
        params: dict[str, Any] = {}
        if immich_id is not None:
            params["immich_asset_id"] = immich_id
        if crf is not None:
            params["crf"] = crf
        rt.store.upsert_relation(
            source_sha256=source_sha256,
            derived_sha256=derived_sha256,
            relation_type="av1_transcode",
            params=params,
        )
        rt.store.enqueue_job(sha256=source_sha256, stage=3, plugin_name="projector")
        rt.store.enqueue_job(sha256=derived_sha256, stage=3, plugin_name="projector")
        console.print(
            f"[green]Linked AV1 lineage:[/green] {source_sha256[:12]} -> {derived_sha256[:12]}"
        )


@app.command()
def watermark(
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Run staging watermark monitor (70%/85%/90% circuit breaker) & dual-copy eviction sweep."""
    with _get_runtime(config) as rt:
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


@source_app.command("list")
def source_list(
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """List all registered BackupSource plugins and their 3-2-1 cold coverage."""
    with _get_runtime(config) as rt:
        reg = rt.as_core_services().build_source_registry()
        table = Table(title="Registered Backup Sources")
        table.add_column("Name")
        table.add_column("Kind")
        table.add_column("Volume")
        table.add_column("Root")
        table.add_column("Exists")
        table.add_column("Files")
        table.add_column("2x Cold")
        for src in reg.list_sources():
            insp = src.inspect()
            table.add_row(
                insp.name,
                insp.kind,
                insp.volume_id,
                str(insp.root_path),
                "yes" if insp.exists else "no",
                f"{insp.included_files} ({_format_bytes(insp.included_bytes)})",
                f"{insp.dual_copy_verified}/{insp.total_tracked_files} ({insp.dual_copy_percent}%)",
            )
        console.print(table)


@source_app.command("status")
def source_status(
    name: Annotated[str, typer.Argument(help="Registered source name (e.g. nas-hot, immich)")],
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Inspect a registered BackupSource."""
    with _get_runtime(config) as rt:
        src = rt.as_core_services().build_source_registry().get(name)
        insp = src.inspect()
        console.print(
            f"[bold]Source:[/bold] {insp.name} ({insp.kind}) -> volume={insp.volume_id} "
            f"root={insp.root_path} ({'exists' if insp.exists else 'MISSING'})"
        )
        console.print(
            f"[bold]Files:[/bold] {insp.included_files} ({_format_bytes(insp.included_bytes)}) | "
            f"Skipped Caches: {_format_bytes(insp.excluded_cache_bytes)} | "
            f"2x Cold: {insp.dual_copy_verified}/{insp.total_tracked_files} "
            f"({insp.dual_copy_percent}%)"
        )
        for w in insp.warnings:
            console.print(f"[yellow]Warning:[/yellow] {w}")


@source_app.command("scan")
def source_scan(
    name: Annotated[str, typer.Argument(help="Registered source name (e.g. nas-hot, immich)")],
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Run incremental read-only scan for any registered BackupSource."""
    with _get_runtime(config) as rt:
        src = rt.as_core_services().build_source_registry().get(name)
        stats = src.scan()
        console.print(
            f"[green]Source scan complete ({src.name} -> {stats.volume_id}):[/green] "
            f"scanned={stats.scanned_files} new={stats.new_objects} "
            f"cache_hits={stats.cache_hits} tier0={stats.tier0_files}"
        )


@source_app.command("backup")
def source_backup(
    name: Annotated[str, typer.Argument(help="Registered source name (e.g. nas-hot, immich)")],
    pair: Annotated[str | None, typer.Option("--pair", help="Target cold pair ID")] = None,
    pack_small: Annotated[
        bool, typer.Option("--pack-small/--no-pack-small", help="Pack small files into .tar")
    ] = True,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Stage a registered BackupSource into a Dual-Copy cold archival batch."""
    with _get_runtime(config) as rt:
        src = rt.as_core_services().build_source_registry().get(name)
        res = src.stage_backup(pair_id=pair, pack_small=pack_small)
        console.print(
            f"[green]Staged source {src.name} -> {res.batch_id}[/green] "
            f"(pair={res.pair_id}, bundles={len(res.bundles)}, loose={len(res.loose_files)}, "
            f"size={_format_bytes(res.total_bytes)})"
        )


@target_app.command("init-disk")
def target_init_disk(
    volume_id: Annotated[str, typer.Argument(help="Cold disk volume ID, e.g. DISK-001B")],
    pair: Annotated[str, typer.Option("--pair", help="Archive pair ID, e.g. ARC-001")],
    mount: Annotated[Path, typer.Option("--mount", help="Mounted offline disk directory")],
    force: Annotated[bool, typer.Option("--force", help="Overwrite existing disk marker")] = False,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Initialize a mounted removable USB/SATA HDD as a cold `ArchiveTarget` volume."""
    with _get_runtime(config) as rt:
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
    with _get_runtime(config) as rt:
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
            f"(slot={res.copy_slot}, written={_format_bytes(res.bytes_written)}, "
            f"evicted={', '.join(res.evicted_batches) or 'none'})"
        )


@app.command()
def compliance(
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Evaluate 3-2-1-1-0 Protection Profiles across NAS, Blu-ray, Offsite NAS, LTO & Bareos."""
    with _get_runtime(config) as rt:
        report = ComplianceEvaluator(rt.store, rt.policy).evaluate()
        console.print(
            f"[bold]Overall 3-2-1-1-0 Compliance:[/bold] "
            f"{report.compliant_objects}/{report.total_objects} "
            f"({report.compliance_percent:.1f}%)"
        )
        tbl = Table(title="Protection Profiles Gap Radar")
        tbl.add_column("Profile")
        tbl.add_column("Objects", justify="right")
        tbl.add_column("Size", justify="right")
        tbl.add_column("Compliant", justify="right")
        tbl.add_column("Missing Media / Geo")
        for p in report.profiles:
            gaps: list[str] = []
            for m, cnt in sorted(p.missing_by_media_class.items()):
                gaps.append(f"{m}:{cnt}")
            for g, cnt in sorted(p.missing_by_geo_zone.items()):
                gaps.append(f"geo:{g}:{cnt}")
            tbl.add_row(
                p.name,
                str(p.total_objects),
                _format_bytes(p.total_bytes),
                f"{p.compliant_objects}/{p.total_objects} ({p.compliance_percent:.1f}%)",
                ", ".join(gaps) or "[green]OK[/green]",
            )
        console.print(tbl)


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
    with _get_runtime(config) as rt:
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
            f"{len(plan.files)} file(s), {_format_bytes(plan.planned_bytes)} / "
            f"{_format_bytes(plan.usable_data_budget_bytes)} ({plan.fill_percent:.1f}% full)"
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
    with _get_runtime(config) as rt:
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
            f"bytes={_format_bytes(res.total_bytes)} par2={res.par2_generated} "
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
    with _get_runtime(config) as rt:
        target = OpticalDiscTarget(
            store=rt.store, config=rt.config, policy=rt.policy, volume_roots=rt.volume_roots
        )
        res = target.verify_burned_disc(
            volume_id=volume_id, mountpoint=mount, geo_zone=geo_zone
        )
        console.print(
            f"[green]Verified & SEALED WORM disc {res.volume_id}[/green] "
            f"(geo={res.geo_zone}): {res.verified_files} file(s), "
            f"{_format_bytes(res.total_bytes)}"
        )


@remote_app.command("list")
def remote_list(
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """List configured offsite / China remote NAS targets."""
    with _get_runtime(config) as rt:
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


@remote_app.command("verify")
def remote_verify(
    volume_id: Annotated[str, typer.Argument(help="Remote NAS volume_id, e.g. CN-NAS")],
    manifest: Annotated[
        Path | None,
        typer.Option("--manifest", help="Optional local SHA256SUMS file fetched from remote NAS"),
    ] = None,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Read-only SHA-256 verification of files present on an offsite/China remote NAS."""
    with _get_runtime(config) as rt:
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


@remote_app.command("sync")
def remote_sync(
    volume_id: Annotated[str, typer.Argument(help="Remote NAS volume_id, e.g. CN-NAS")],
    source_volume: Annotated[str, typer.Option("--source-volume")] = "NAS-HOT",
    profile: Annotated[str | None, typer.Option("--profile")] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run")] = False,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Policy-driven rclone push of files missing this target's geo_zone (requires rclone_push)."""
    with _get_runtime(config) as rt:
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
            f"selected={res.files_selected} ({_format_bytes(res.bytes_selected)}) "
            f"blocked_tier0={res.blocked_tier0_files} skipped_offline={res.skipped_offline_files}"
        )


@bareos_app.command("sync")
def bareos_sync(
    min_job_id: Annotated[
        int, typer.Option("--min-job-id", help="Sync only Bareos JobIds strictly greater than this")
    ] = 0,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Read-only sync of Bareos file SHA-256 digests -> physical tape volumes (`BAR-xxx`)."""
    with _get_runtime(config) as rt:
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
    with _get_runtime(config) as rt:
        bareos_vols = [v for v in rt.store.list_volumes() if v.get("driver") == "bareos"]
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
            active_count = len(rt.store.list_locations_for_volume(vid, active_only=True))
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
    with _get_runtime(config) as rt:
        mgr = ImmichBackupManager(rt.store, rt.config, rt.policy, rt.notifier)
        insp = mgr.inspect()

        console.print(
            f"[bold]Immich Upload Location:[/bold] {insp.upload_location} "
            f"({'exists' if insp.exists else 'MISSING'})"
        )
        inc_dirs = ", ".join(insp.present_include_dirs) or "-"
        console.print(
            f"[bold]Critical Data to Back Up:[/bold] {insp.included_files} file(s) "
            f"({_format_bytes(insp.included_bytes)}) in {inc_dirs}"
        )
        console.print(
            f"[bold]Excluded Regenerable Caches:[/bold] {insp.excluded_cache_files} file(s) "
            f"({_format_bytes(insp.excluded_cache_bytes)} saved from tape)"
        )
        if insp.latest_db_backup is not None:
            db_b = insp.latest_db_backup
            fresh_tag = "[green]FRESH[/green]" if db_b.is_fresh else "[red]STALE[/red]"
            console.print(
                f"[bold]Latest DB Dump:[/bold] {db_b.rel_path} "
                f"({_format_bytes(db_b.size_bytes)}, age={db_b.age_hours:.1f}h) {fresh_tag}"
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
    with _get_runtime(config) as rt:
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
    with _get_runtime(config) as rt:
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
    with _get_runtime(config) as rt:
        mgr = ImmichBackupManager(rt.store, rt.config, rt.policy, rt.notifier)
        res = mgr.stage_backup(
            pair_id=pair,
            pack_small=pack_small,
            run_pg_dump=pg_dump,
            force_stale_db=force_stale_db,
        )
        st = res.staging_result
        console.print(
            f"[green]Staged Immich backup {st.batch_id}[/green] -> pair={st.pair_id}, "
            f"bundles={len(st.bundles)}, loose={len(st.loose_files)}, "
            f"size={_format_bytes(st.total_bytes)}, "
            f"skipped_cache={_format_bytes(res.inspection.excluded_cache_bytes)}"
        )


@app.command()
def migrate(
    migrations_dir: Annotated[Path | None, typer.Option("--dir")] = None,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Apply pending PostgreSQL schema migrations from `migrations/`."""
    cfg = load_config(config)
    with Database.from_config(cfg.database) as db:
        applied = db.apply_migrations(migrations_dir)
        console.print(
            f"[green]Migrations applied:[/green] {applied if applied else 'up to date'}"
        )


@app.command()
def web(
    host: Annotated[
        str | None, typer.Option("--host", help="Bind host (default from config)")
    ] = None,
    port: Annotated[
        int | None, typer.Option("--port", help="Bind port (default from config)")
    ] = None,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Launch the lightweight FastAPI Web UI for search, inspection, and operations."""
    import uvicorn

    from amberindex.web.app import create_app

    cfg = load_config(config)
    bind_host = host or cfg.web.host
    bind_port = port or cfg.web.port
    console.print(
        f"[green]Starting AmberIndex Web UI[/green] on http://{bind_host}:{bind_port}"
    )
    uvicorn.run(
        create_app(config_path=config),
        host=bind_host,
        port=bind_port,
        log_level="info",
    )


if __name__ == "__main__":
    app()
