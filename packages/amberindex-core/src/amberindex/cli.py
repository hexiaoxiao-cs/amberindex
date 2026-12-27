"""`amberctl` Typer + Rich core CLI entrypoint with dynamic entry-point plugin discovery.

`amberindex-core` owns only read-only catalog, universal search, 3-2-1-1-0 compliance,
privacy policy diagnostics, source inspection/scanning, migrations, and the Web UI.

Optional packages register extra commands via `[project.entry-points."amberindex.cli"]`:
- `amberindex-connectors`: `immich`, `bareos`, `remote` (`list`, `verify`)
- `amberindex-archiver`: `stage`, `restore`, `abort`, `watermark`, `tape`, `target`, `optical`,
  `remote` (`sync`)
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.table import Table

from amberindex.catalog import CatalogStore
from amberindex.cli_node import register_node_cli
from amberindex.cli_pki import register_pki_cli
from amberindex.compliance import ComplianceEvaluator
from amberindex.config import AmberindexConfig, load_config
from amberindex.db import Database
from amberindex.desensitize import get_desensitizer_status
from amberindex.factories import build_catalog_store, build_notifier, build_search_client
from amberindex.fs_utils import (
    BaculaUncopiedSummary,
    DiskUsage,
    get_filesystem_usage,
    query_bareos_uncopied_jobs,
)
from amberindex.notify import Notifier
from amberindex.policy import PrivacyPolicy, load_policy
from amberindex.projector import SearchIndexClient
from amberindex.services import AmberindexServices

logger = logging.getLogger(__name__)

app = typer.Typer(
    name="amberctl",
    help="AmberIndex: Read-only universal search, 3-2-1-1-0 compliance & modular cold archive CLI.",
    no_args_is_help=True,
)
policy_app = typer.Typer(help="Privacy policy diagnostics (Strict Default-Deny).")
source_app = typer.Typer(
    help="Plug-and-play backup sources (nas-hot, NAS volumes, and installed connector plugins)."
)
app.add_typer(policy_app, name="policy")
app.add_typer(source_app, name="source")

console = Console()

_LOADED_CLI_PLUGINS: set[str] = set()


@dataclass(slots=True)
class CliRuntime:
    """Bundled runtime services used by CLI commands (injectable for E2E tests)."""

    config: AmberindexConfig
    policy: PrivacyPolicy
    store: CatalogStore
    search_client: SearchIndexClient
    notifier: Notifier
    tape_driver: Any = None
    volume_roots: dict[str, Path] = field(default_factory=dict)
    usage_provider: Callable[[Path], DiskUsage] = get_filesystem_usage
    bacula_provider: Callable[[], BaculaUncopiedSummary] | None = None
    embed_query_fn: Callable[[str], list[float] | None] | None = None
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
        close_notifier = getattr(self.notifier, "close", None)
        if callable(close_notifier):
            close_notifier()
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


def _build_optional_tape_driver(cfg: AmberindexConfig) -> Any:
    """Build `RealLtoDriver` only when `amberindex-archiver` is installed."""
    try:
        from amberindex.tape.driver import RealLtoDriver
    except ModuleNotFoundError:
        return None
    return RealLtoDriver(
        sd_config_path=cfg.tape.track1_sd_config_path,
        track1_label_regex=cfg.tape.track1_label_regex,
        track1_engine="bacula" if cfg.tape.track1_engine == "bacula" else "bareos",
        bconsole_config_path=cfg.tape.bconsole_config_path,
    )


@contextmanager
def get_runtime(config_path: Path | None = None):
    if _RUNTIME_OVERRIDE is not None:
        yield _RUNTIME_OVERRIDE
        return

    cfg = load_config(config_path)
    policy = load_policy(cfg.paths.policy_file)
    store, db = build_catalog_store(cfg, open_pool=True)
    rt = CliRuntime(
        config=cfg,
        policy=policy,
        store=store,
        search_client=build_search_client(cfg),
        tape_driver=_build_optional_tape_driver(cfg),
        notifier=build_notifier(cfg),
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


# Backward-compatible internal alias
_get_runtime = get_runtime


def format_bytes(num_bytes: int | None) -> str:
    if num_bytes is None:
        return "-"
    val = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if val < 1024.0 or unit == "TiB":
            return f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{num_bytes} B"


_format_bytes = format_bytes


def _query_track1_uncopied_if_available(
    dsn: str, *, disk_pool: str | None = None
) -> BaculaUncopiedSummary | None:
    return query_bareos_uncopied_jobs(dsn, disk_pool=disk_pool)


@app.command()
def status(
    config: Annotated[Path | None, typer.Option("--config", help="Path to amberindex.yaml")] = None,
) -> None:
    """Show staging usage vs. 90% cap, pending batches, Track 1 queue, cold volumes, and jobs."""
    with get_runtime(config) as rt:
        cfg = rt.config
        staging_root = cfg.paths.staging_root
        if staging_root.exists():
            usage = rt.usage_provider(staging_root)
            pct = usage.usage_percent
            usage_str = (
                f"{pct:.1f}% ({format_bytes(usage.used_bytes)} / "
                f"{format_bytes(usage.total_bytes)}) "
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
            bacula_summary = _query_track1_uncopied_if_available(
                cfg.database.track1_catalog_dsn,
                disk_pool=cfg.tape.track1_disk_pool,
            )
        if bacula_summary is not None:
            t1_label = cfg.tape.track1_engine.capitalize()
            console.print(
                f"[bold]{t1_label} Uncopied DiskPool:[/bold] {bacula_summary.job_count} job(s), "
                f"{format_bytes(bacula_summary.total_bytes)} "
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
                format_bytes(int(b["total_bytes"])),
                "DONE" if b["stage1_done"] else "PENDING",
                str(b["copy_a_volume"] or "-")
                + (" (verified)" if b["copy_a_verified"] else ""),
                str(b["copy_b_volume"] or "-")
                + (" (verified)" if b["copy_b_verified"] else ""),
            )
        console.print(batches_table)

        # Cold archive volumes
        vol_table = Table(title="Cold Archive Volumes")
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
                format_bytes(used),
                format_bytes(free),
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
    subdir: Annotated[
        list[str] | None,
        typer.Option(
            "--subdir",
            help="Scan only selected top-level subdirectory(s) while preserving canonical paths.",
        ),
    ] = None,
    exclude_dir: Annotated[
        list[str] | None,
        typer.Option(
            "--exclude-dir",
            help="Skip directory name(s) anywhere in the scan tree (e.g. giant ML dataset dumps).",
        ),
    ] = None,
    max_file_gb: Annotated[
        float | None,
        typer.Option(
            "--max-file-gb",
            help="Skip individual files larger than this size in GiB (e.g. multi-TB disk images).",
        ),
    ] = None,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Run incremental `stat_cache` + `sha256` scan and enqueue Stage 1 jobs."""
    with get_runtime(config) as rt:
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
        max_bytes = (
            int(max_file_gb * 1024 * 1024 * 1024)
            if max_file_gb is not None and max_file_gb > 0
            else None
        )
        stats = scanner.scan_volume(
            volume_id=vol_id,
            root_dir=scan_root,
            tier=tier,
            exclude_dir_names=exclude_dir if exclude_dir else (),
            include_top_dirs=subdir if subdir else None,
            max_file_bytes=max_bytes,
        )
        console.print(
            f"[green]Scan complete ({vol_id}):[/green] "
            f"scanned={stats.scanned_files} cache_hits={stats.cache_hits} "
            f"hashed={stats.hashed_files} new={stats.new_objects} "
            f"reused={stats.reused_objects} modified={stats.modified_files} "
            f"vanished={stats.vanished_files} skipped_oversized={stats.skipped_oversized} "
            f"tier0={stats.tier0_files} stage1_jobs={stats.enqueued_stage1_jobs}"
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
    with get_runtime(config) as rt:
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

        hit_shas = [str(h["id"]) for h in hits]
        locs_by_sha = rt.store.list_locations_for_sha256s(hit_shas, active_only=True)
        rels_by_sha = rt.store.list_relations_for_sha256s(hit_shas)

        for hit in hits:
            sha = str(hit["id"])
            live_locs = locs_by_sha.get(sha, [])
            vols = sorted({str(loc["volume_id"]) for loc in live_locs})
            paths = sorted({str(loc["rel_path"]) for loc in live_locs})
            relations = rels_by_sha.get(sha, [])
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
    with get_runtime(config) as rt:
        obj = rt.store.get_object(sha256)
        if obj is None:
            console.print(f"[red]Object not found:[/red] {sha256}")
            raise typer.Exit(code=1)

        console.print(
            f"[bold]Object:[/bold] {sha256} | size={format_bytes(int(obj['size_bytes']))} "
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
def compliance(
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Evaluate 3-2-1-1-0 Protection Profiles across NAS, Blu-ray, Offsite NAS, LTO & Bareos."""
    with get_runtime(config) as rt:
        report = ComplianceEvaluator(rt.store, rt.policy).evaluate(include_all_objects=False)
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
                format_bytes(p.total_bytes),
                f"{p.compliant_objects}/{p.total_objects} ({p.compliance_percent:.1f}%)",
                ", ".join(gaps) or "[green]OK[/green]",
            )
        console.print(tbl)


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
        with get_runtime(config) as rt:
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
    with get_runtime(config) as rt:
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
    with get_runtime(config) as rt:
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


@source_app.command("list")
def source_list(
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """List all registered BackupSource plugins and their 3-2-1 cold coverage."""
    with get_runtime(config) as rt:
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
                f"{insp.included_files} ({format_bytes(insp.included_bytes)})",
                f"{insp.dual_copy_verified}/{insp.total_tracked_files} ({insp.dual_copy_percent}%)",
            )
        console.print(table)


@source_app.command("status")
def source_status(
    name: Annotated[str, typer.Argument(help="Registered source name (e.g. nas-hot, immich)")],
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Inspect a registered BackupSource."""
    with get_runtime(config) as rt:
        src = rt.as_core_services().build_source_registry().get(name)
        insp = src.inspect()
        console.print(
            f"[bold]Source:[/bold] {insp.name} ({insp.kind}) -> volume={insp.volume_id} "
            f"root={insp.root_path} ({'exists' if insp.exists else 'MISSING'})"
        )
        console.print(
            f"[bold]Files:[/bold] {insp.included_files} ({format_bytes(insp.included_bytes)}) | "
            f"Skipped Caches: {format_bytes(insp.excluded_cache_bytes)} | "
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
    with get_runtime(config) as rt:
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
    with get_runtime(config) as rt:
        src = rt.as_core_services().build_source_registry().get(name)
        try:
            res = src.stage_backup(pair_id=pair, pack_small=pack_small)
        except RuntimeError as exc:
            console.print(f"[red]Source backup unavailable:[/red] {exc}")
            raise typer.Exit(code=1) from exc
        console.print(
            f"[green]Staged source {src.name} -> {res.batch_id}[/green] "
            f"(pair={res.pair_id}, bundles={len(res.bundles)}, loose={len(res.loose_files)}, "
            f"size={format_bytes(res.total_bytes)})"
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


def get_or_create_subapp(
    root_app: typer.Typer,
    name: str,
    *,
    help: str = "",
) -> typer.Typer:
    """Return an existing Typer subapp attached under `name`, or create & attach a new one.

    Allows multiple entry-point plugins (e.g., `amberindex-connectors` adding read-only
    `remote list`/`verify` and `amberindex-archiver` adding active `remote sync`) to compose
    cleanly onto the same command group regardless of entry-point load order.
    """
    for group in root_app.registered_groups:
        if group.name == name and group.typer_instance is not None:
            if help and not group.typer_instance.info.help:
                group.typer_instance.info.help = help
            return group.typer_instance
    sub = typer.Typer(help=help, no_args_is_help=True)
    root_app.add_typer(sub, name=name)
    return sub


def subapp_has_command(subapp: typer.Typer, command_name: str) -> bool:
    """Return True if `command_name` is already registered on `subapp`."""
    for cmd in subapp.registered_commands:
        registered = cmd.name or (cmd.callback.__name__ if cmd.callback else "")
        if registered == command_name:
            return True
    return False


def load_cli_plugins(root_app: typer.Typer = app, *, group: str = "amberindex.cli") -> list[str]:
    """Discover and attach optional CLI plugins (`amberindex-connectors`, `amberindex-archiver`)."""
    loaded: list[str] = []
    for ep in importlib_metadata.entry_points(group=group):
        key = f"{group}:{ep.name}"
        if key in _LOADED_CLI_PLUGINS:
            continue
        try:
            register_fn = ep.load()
            register_fn(root_app)
            _LOADED_CLI_PLUGINS.add(key)
            loaded.append(ep.name)
        except Exception as exc:
            logger.warning("Failed to load CLI plugin entry point %s: %s", ep.name, exc)
    return loaded


pki_app = register_pki_cli(app)
node_app = register_node_cli(app)
load_cli_plugins(app)


if __name__ == "__main__":
    app()
