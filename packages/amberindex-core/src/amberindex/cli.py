"""`amberctl` Typer + Rich core CLI entrypoint with dynamic entry-point plugin discovery.

`amberindex-core` owns only read-only catalog, universal search, 3-2-1-1-0 compliance,
privacy policy diagnostics, source inspection/scanning, migrations, and the Web UI.

Optional packages register extra commands via `[project.entry-points."amberindex.cli"]`:
- `amberindex-connectors`: `immich`, `bareos`, `remote` (`list`, `verify`)
- `amberindex-archiver`: `stage`, `restore`, `abort`, `watermark`, `tape`, `target`, `optical`,
  `remote` (`sync`)
"""

from __future__ import annotations

import json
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

from amberindex.catalog import CatalogStore, PostgresCatalogStore
from amberindex.compliance import ComplianceEvaluator
from amberindex.config import AmberindexConfig, load_config
from amberindex.db import Database
from amberindex.desensitize import get_desensitizer_status
from amberindex.fs_utils import BaculaUncopiedSummary, DiskUsage, get_filesystem_usage
from amberindex.mtls import build_mtls_uvicorn_config
from amberindex.notify import Notifier, NtfyNotifier
from amberindex.pki import (
    NodeRole,
    init_ca,
    inspect_cert,
    issue_node_cert,
    issue_server_cert,
    load_revoked_serials,
    revoke_cert,
)
from amberindex.policy import PrivacyPolicy, load_policy
from amberindex.projector import MeilisearchAdapter, SearchIndexClient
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
pki_app = typer.Typer(
    help="Internal ECDSA P-384 PKI for zero-trust inter-node mTLS & PostgreSQL client certs."
)
node_app = typer.Typer(
    help="Distributed Archiver node fleet management, mTLS control plane & pull-based tasks."
)

app.add_typer(policy_app, name="policy")
app.add_typer(source_app, name="source")
app.add_typer(pki_app, name="pki")
app.add_typer(node_app, name="node")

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
    db = Database.from_config(cfg.database, open_pool=True)
    rt = CliRuntime(
        config=cfg,
        policy=policy,
        store=PostgresCatalogStore(db),
        search_client=MeilisearchAdapter(cfg.meilisearch.url, cfg.meilisearch.api_key),
        tape_driver=_build_optional_tape_driver(cfg),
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
    query_fn = None
    try:
        from amberindex.bareos_sync import query_bareos_uncopied_jobs as query_fn
    except ModuleNotFoundError:
        try:
            from amberindex.tape.watermark import query_bareos_uncopied_jobs as query_fn
        except ModuleNotFoundError:
            return None
    return query_fn(dsn, disk_pool=disk_pool)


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


# ---------------------------------------------------------------------------
# Internal PKI & Multi-Node mTLS Control Plane Commands
# ---------------------------------------------------------------------------


@pki_app.command("init-ca")
def pki_init_ca(
    pki_dir: Annotated[
        Path | None, typer.Option("--pki-dir", help="PKI directory (default from config)")
    ] = None,
    cn: Annotated[str, typer.Option("--cn", help="Root CA Common Name")] = "AmberIndex Root CA",
    days: Annotated[int, typer.Option("--days", help="CA validity in days")] = 3650,
    force: Annotated[bool, typer.Option("--force", help="Overwrite existing CA")] = False,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Initialize an isolated ECDSA P-384 Root CA and initial signed CRL."""
    target_dir = pki_dir or load_config(config).mtls.pki_dir
    issued = init_ca(target_dir, common_name=cn, days=days, force=force)
    console.print(
        f"[green]Initialized AmberIndex Root CA[/green] in {target_dir}\n"
        f"  CA Cert:     {issued.cert_path}\n"
        f"  CA Key:      {issued.key_path} (chmod 0600)\n"
        f"  Fingerprint: {issued.fingerprint_sha256}\n"
        f"  Expires:     {issued.not_after.isoformat()}"
    )


@pki_app.command("issue-server")
def pki_issue_server(
    name: Annotated[str, typer.Option("--name", help="Server CN")] = "amber-core",
    san_dns: Annotated[
        list[str] | None, typer.Option("--san-dns", help="DNS SAN (repeatable)")
    ] = None,
    san_ip: Annotated[
        list[str] | None, typer.Option("--san-ip", help="IP SAN (repeatable)")
    ] = None,
    days: Annotated[int, typer.Option("--days")] = 365,
    pki_dir: Annotated[Path | None, typer.Option("--pki-dir")] = None,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Issue a TLS server certificate for the Core mTLS Control Plane (`:8443`)."""
    target_dir = pki_dir or load_config(config).mtls.pki_dir
    issued = issue_server_cert(
        target_dir,
        common_name=name,
        san_dns=tuple(san_dns) if san_dns else ("localhost", name),
        san_ips=tuple(san_ip) if san_ip else ("127.0.0.1", "::1"),
        days=days,
    )
    console.print(
        f"[green]Issued server cert[/green] CN={issued.common_name}\n"
        f"  Cert:        {issued.cert_path}\n"
        f"  Key:         {issued.key_path} (chmod 0600)\n"
        f"  Fingerprint: {issued.fingerprint_sha256}"
    )


@pki_app.command("issue-node")
def pki_issue_node(
    node_id: Annotated[str, typer.Argument(help="Unique Archiver node_id, e.g. archiver-tape-01")],
    role: Annotated[
        str, typer.Option("--role", help="Certificate role: archiver|connector|operator")
    ] = "archiver",
    days: Annotated[int, typer.Option("--days")] = 365,
    pki_dir: Annotated[Path | None, typer.Option("--pki-dir")] = None,
    out_dir: Annotated[Path | None, typer.Option("--out-dir")] = None,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Issue a per-node mTLS client certificate (`CN=<node_id>`, `OU=role:<role>`)."""
    target_dir = pki_dir or load_config(config).mtls.pki_dir
    role_typed: NodeRole = role  # type: ignore[assignment]
    issued = issue_node_cert(
        target_dir,
        node_id=node_id,
        role=role_typed,
        days=days,
        out_dir=out_dir,
    )
    console.print(
        f"[green]Issued mTLS node cert[/green] CN={issued.common_name} (role={issued.role})\n"
        f"  Cert:        {issued.cert_path}\n"
        f"  Key:         {issued.key_path} (chmod 0600)\n"
        f"  Serial:      {issued.serial_hex}\n"
        f"  Fingerprint: {issued.fingerprint_sha256}"
    )


@pki_app.command("revoke")
def pki_revoke(
    cert: Annotated[Path | None, typer.Option("--cert", help="Path to node .crt to revoke")] = None,
    serial: Annotated[str | None, typer.Option("--serial", help="Hex serial to revoke")] = None,
    pki_dir: Annotated[Path | None, typer.Option("--pki-dir")] = None,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Revoke a certificate and update the CA-signed CRL (`crl.pem`)."""
    target_dir = pki_dir or load_config(config).mtls.pki_dir
    crl_path, serial_hex = revoke_cert(target_dir, serial_hex=serial, cert_path=cert)
    console.print(
        f"[yellow]Revoked certificate serial {serial_hex}[/yellow] — updated CRL at {crl_path}"
    )


@pki_app.command("status")
def pki_status(
    pki_dir: Annotated[Path | None, typer.Option("--pki-dir")] = None,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Inspect CA, server cert, issued node certs, and CRL revocation count."""
    target_dir = pki_dir or load_config(config).mtls.pki_dir
    if not target_dir.is_dir():
        console.print(f"[yellow]PKI directory does not exist:[/yellow] {target_dir}")
        raise typer.Exit(code=1)

    crl_path = target_dir / "crl.pem"
    ca_path = target_dir / "ca.crt"
    revoked = load_revoked_serials(crl_path, ca_cert_path=ca_path if ca_path.is_file() else None)
    tbl = Table(title=f"AmberIndex PKI ({target_dir}) · {len(revoked)} revoked")
    tbl.add_column("File", overflow="fold")
    tbl.add_column("CN", no_wrap=True)
    tbl.add_column("Role")
    tbl.add_column("Serial")
    tbl.add_column("Days Left", justify="right")
    tbl.add_column("Status")

    for crt in sorted(target_dir.rglob("*.crt")):
        info = inspect_cert(crt)
        is_rev = int(info.serial_hex, 16) in revoked
        st = (
            "[red]REVOKED[/red]"
            if is_rev
            else ("[red]EXPIRED[/red]" if info.days_remaining <= 0 else "[green]VALID[/green]")
        )
        tbl.add_row(
            str(crt.relative_to(target_dir)),
            info.common_name,
            info.role or ("CA" if info.is_ca else "-"),
            info.serial_hex[:16],
            f"{info.days_remaining:.1f}",
            st,
        )
    console.print(tbl)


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
        typer.Argument(help="Task type: tape_flush|optical_plan|optical_verify|remote_sync|..."),
    ],
    capability: Annotated[
        str, typer.Option("--cap", help="Required node capability, e.g. tape_ltfs|optical_worm")
    ],
    node: Annotated[str | None, typer.Option("--node", help="Optional target node_id pin")] = None,
    payload: Annotated[str, typer.Option("--payload", help="JSON task payload")] = "{}",
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Queue a capability-routed task for pull-based execution by an authenticated Archiver node."""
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


load_cli_plugins(app)


if __name__ == "__main__":
    app()
