"""Read-only Immich backup, DB dump freshness check, metadata sync & LTO-9 staging module.

Design invariants:
- Strictly NON-DESTRUCTIVE: NEVER writes to, renames, or deletes any file inside Immich's live
  `UPLOAD_LOCATION` (`library/`, `upload/`, `profile/`, `backups/`).
- Automatically excludes regenerable Immich caches (`thumbs/`, `encoded-video/`) so cold LTO-9
  tapes store only irreplaceable originals, sidecars, profile pictures, and DB dumps.
- Immich PostgreSQL dumps (`backups/*.sql.gz`, `*.sql`, `*.dump`) are ALWAYS treated as Tier 0
  sensitive objects so credentials/session tokens never leak to Tika, remote AI, or remote search.
- Optional read-only Immich API sync enriches archived originals with album names, people/face
  tags, favorites, and descriptions so offline LTO-9 photos stay searchable by Immich metadata.
"""

from __future__ import annotations

import contextlib
import logging
import os
import shutil
import subprocess
from collections.abc import Callable, Sequence
from contextlib import nullcontext
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx

from amberindex.catalog import CatalogStore
from amberindex.config import AmberindexConfig
from amberindex.notify import Notifier
from amberindex.policy import PrivacyPolicy, PrivacyTier, normalize_rel_path
from amberindex.scanner import Scanner, ScanStats, _unlink_purged_artifacts, compute_sha256
from amberindex.storage_guard import assert_not_readonly_storage, collect_readonly_storage_roots

if TYPE_CHECKING:
    from amberindex.packer import StagingResult

CommandRunner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]
logger = logging.getLogger(__name__)

_IMMICH_CONTAINER_PREFIXES = (
    "/usr/src/app/upload/",
    "usr/src/app/upload/",
    "/data/",
)
_DB_BACKUP_SUFFIXES = (".sql.gz", ".sql", ".dump", ".sql.zst")


def _default_run_cmd(cmd: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=1800)


def _normalize_immich_original_path(raw_path: str) -> str:
    """Convert an Immich DB/API `originalPath` into a clean relative path under UPLOAD_LOCATION."""
    s = raw_path.replace("\\", "/").strip()
    for prefix in _IMMICH_CONTAINER_PREFIXES:
        if s.startswith(prefix):
            s = s[len(prefix) :]
            break
    if s.startswith("upload/library/") or s.startswith("upload/upload/"):
        s = s[len("upload/") :]
    return normalize_rel_path(s)


def _is_db_backup_file(path: Path) -> bool:
    lower = path.name.lower()
    return any(lower.endswith(sfx) for sfx in _DB_BACKUP_SUFFIXES)


def _scan_dir_scandir(
    root_sub: Path,
    *,
    exclude_dirs: set[str],
    collect_db_backups: bool = False,
) -> tuple[int, int, list[tuple[datetime, Path, int]]]:
    """Fast iterative `os.scandir` tree summary resilient to concurrent file deletion."""
    file_count = 0
    total_bytes = 0
    db_backups: list[tuple[datetime, Path, int]] = []
    stack: list[Path] = [root_sub]

    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                entries = list(it)
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if entry.name not in exclude_dirs:
                        stack.append(Path(entry.path))
                elif entry.is_file(follow_symlinks=False):
                    st = entry.stat(follow_symlinks=False)
                    file_count += 1
                    total_bytes += int(st.st_size)
                    if collect_db_backups:
                        fpath = Path(entry.path)
                        if _is_db_backup_file(fpath):
                            mtime_dt = datetime.fromtimestamp(st.st_mtime, tz=UTC)
                            db_backups.append((mtime_dt, fpath, int(st.st_size)))
            except OSError:
                continue

    return file_count, total_bytes, db_backups


@dataclass(frozen=True, slots=True)
class ImmichDbBackupInfo:
    path: Path
    rel_path: str
    size_bytes: int
    mtime: datetime
    age_hours: float
    is_fresh: bool


@dataclass(frozen=True, slots=True)
class ImmichCoverageStats:
    total_tracked_files: int = 0
    dual_copy_verified: int = 0
    single_copy_verified: int = 0
    hot_only_unarchived: int = 0

    @property
    def dual_copy_percent(self) -> float:
        if self.total_tracked_files <= 0:
            return 0.0
        return round((self.dual_copy_verified / self.total_tracked_files) * 100.0, 2)


@dataclass(frozen=True, slots=True)
class ImmichInspection:
    upload_location: Path
    exists: bool
    included_files: int
    included_bytes: int
    excluded_cache_files: int
    excluded_cache_bytes: int
    present_include_dirs: tuple[str, ...]
    latest_db_backup: ImmichDbBackupInfo | None
    db_backup_count: int
    coverage: ImmichCoverageStats
    warnings: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True, slots=True)
class ImmichMetadataSyncResult:
    albums_fetched: int = 0
    people_fetched: int = 0
    assets_matched: int = 0
    assets_unmatched: int = 0
    enrichments_written: int = 0
    projector_jobs_enqueued: int = 0


@dataclass(frozen=True, slots=True)
class ImmichBackupResult:
    inspection: ImmichInspection
    scan_stats: ScanStats
    staging_result: StagingResult
    pg_dump_path: Path | None = None
    pg_dump_sha256: str | None = None


class ImmichBackupManager:
    """Orchestrates read-only Immich inspection, scanning, metadata sync, and cold staging."""

    def __init__(
        self,
        store: CatalogStore,
        config: AmberindexConfig,
        policy: PrivacyPolicy,
        notifier: Notifier | None = None,
        *,
        http_client: httpx.Client | None = None,
        cmd_runner: CommandRunner | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self.store = store
        self.config = config
        self.policy = policy
        self.notifier = notifier
        self._http_client = http_client
        self._run_cmd = cmd_runner or _default_run_cmd
        self._now = now_fn or (lambda: datetime.now(UTC))

    def _compute_coverage(self) -> ImmichCoverageStats:
        vol_id = self.config.immich.volume_id
        total, dual, single, hot_only = self.store.get_volume_cold_coverage(vol_id)
        return ImmichCoverageStats(
            total_tracked_files=total,
            dual_copy_verified=dual,
            single_copy_verified=single,
            hot_only_unarchived=hot_only,
        )

    def inspect(self, *, scan_disk: bool = True) -> ImmichInspection:
        """Inspect Immich library directories, cache savings, DB backup freshness, and coverage.

        When `scan_disk=False` (Web UI fast status path), reads tracked file counts and sizes from
        PostgreSQL (`get_volume_summary_stats`) and only scans the small `backups/` directory for
        DB dump freshness — never walking hundreds of thousands of photos on an HTTP request.
        """
        icfg = self.config.immich
        root = icfg.upload_location.resolve()
        coverage = self._compute_coverage()
        warnings: list[str] = []

        if not root.is_dir():
            return ImmichInspection(
                upload_location=root,
                exists=False,
                included_files=0,
                included_bytes=0,
                excluded_cache_files=0,
                excluded_cache_bytes=0,
                present_include_dirs=(),
                latest_db_backup=None,
                db_backup_count=0,
                coverage=coverage,
                warnings=(f"Immich upload_location does not exist: {root}",),
            )

        present_inc: list[str] = []
        inc_files = 0
        inc_bytes = 0
        exc_files = 0
        exc_bytes = 0
        db_backups: list[tuple[datetime, Path, int]] = []
        now = self._now()
        exclude_set = set(icfg.exclude_dirs)

        if not scan_disk:
            for dname in icfg.include_dirs:
                sub = root / dname
                if sub.is_dir() and not sub.is_symlink():
                    present_inc.append(dname)
            inc_files, inc_bytes = self.store.get_volume_summary_stats(icfg.volume_id)
            backups_sub = root / "backups"
            if backups_sub.is_dir() and not backups_sub.is_symlink():
                _, _, db_backups = _scan_dir_scandir(
                    backups_sub, exclude_dirs=exclude_set, collect_db_backups=True
                )
        else:
            for dname in icfg.include_dirs:
                sub = root / dname
                if not sub.is_dir() or sub.is_symlink():
                    continue
                present_inc.append(dname)
                f_cnt, f_bytes, found_dumps = _scan_dir_scandir(
                    sub, exclude_dirs=exclude_set, collect_db_backups=(dname == "backups")
                )
                inc_files += f_cnt
                inc_bytes += f_bytes
                db_backups.extend(found_dumps)

            for dname in icfg.exclude_dirs:
                sub = root / dname
                if not sub.is_dir() or sub.is_symlink():
                    continue
                f_cnt, f_bytes, _ = _scan_dir_scandir(sub, exclude_dirs=set())
                exc_files += f_cnt
                exc_bytes += f_bytes

        latest_db: ImmichDbBackupInfo | None = None
        if db_backups:
            db_backups.sort(key=lambda item: item[0], reverse=True)
            mtime_dt, fpath, size_b = db_backups[0]
            age_h = max(0.0, (now - mtime_dt).total_seconds() / 3600.0)
            is_fresh = age_h <= float(icfg.max_db_backup_age_hours)
            latest_db = ImmichDbBackupInfo(
                path=fpath,
                rel_path=normalize_rel_path(fpath.relative_to(root)),
                size_bytes=size_b,
                mtime=mtime_dt,
                age_hours=round(age_h, 2),
                is_fresh=is_fresh,
            )
            if icfg.include_db_backups and not is_fresh:
                warnings.append(
                    f"Latest Immich DB backup ({latest_db.rel_path}) is {latest_db.age_hours:.1f}h "
                    f"old (exceeds max_db_backup_age_hours={icfg.max_db_backup_age_hours})."
                )
        elif icfg.include_db_backups and not icfg.database_dsn:
            warnings.append(
                "No Immich PostgreSQL dump found under `backups/` and `immich.database_dsn` is "
                "not configured; enable Immich built-in DB backups or set `immich.database_dsn`."
            )

        if scan_disk and inc_files == 0:
            warnings.append(
                f"No files found in Immich include_dirs {icfg.include_dirs} under {root}."
            )

        return ImmichInspection(
            upload_location=root,
            exists=True,
            included_files=inc_files,
            included_bytes=inc_bytes,
            excluded_cache_files=exc_files,
            excluded_cache_bytes=exc_bytes,
            present_include_dirs=tuple(present_inc),
            latest_db_backup=latest_db,
            db_backup_count=len(db_backups),
            coverage=coverage,
            warnings=tuple(warnings),
        )

    def scan(self, *, allow_empty_wipe: bool = False) -> ScanStats:
        """Read-only incremental scan of critical Immich dirs (skipping regenerable caches)."""
        icfg = self.config.immich
        priv = self.config.privacy
        ro_roots = collect_readonly_storage_roots(self.config)
        scanner = Scanner(
            self.store,
            self.policy,
            artifacts_root=self.config.paths.artifacts_root,
            chunk_size=self.config.worker.scanner_chunk_bytes,
            hash_workers=self.config.worker.scanner_hash_workers,
            allow_sensitive_on_local=priv.allow_sensitive_on_local,
            tika_locality=self.config.tika.locality,
            remote_tier0_policy=priv.remote_tier0_policy,
            readonly_roots=ro_roots,
        )
        stats = scanner.scan_volume(
            volume_id=icfg.volume_id,
            root_dir=icfg.upload_location,
            tier="hot",
            include_top_dirs=icfg.include_dirs,
            exclude_dir_names=icfg.exclude_dirs,
            allow_empty_wipe=allow_empty_wipe,
        )

        # Defense-in-depth: force any Immich DB dump to Tier 0 even if custom policy omits it
        matched_db_locs = self.store.list_active_locations_matching_patterns(
            icfg.volume_id,
            prefixes=("backups/",),
            suffixes=_DB_BACKUP_SUFFIXES,
        )
        db_candidate_shas = sorted({str(loc["sha256"]) for loc in matched_db_locs})
        if db_candidate_shas:
            objs_by_sha = self.store.get_objects_bulk(db_candidate_shas)
            downgraded: list[tuple[str, int, str]] = []
            for sha, obj in objs_by_sha.items():
                if int(obj["privacy_tier"]) > int(PrivacyTier.TIER0_BLACKLIST):
                    upsert_res = self.store.upsert_object(
                        sha256=sha,
                        size_bytes=int(obj["size_bytes"]),
                        mime_type=str(obj["mime_type"]),
                        privacy_tier=PrivacyTier.TIER0_BLACKLIST,
                        purge_existing_tier0=not priv.allow_sensitive_on_local,
                    )
                    if upsert_res.purged_artifact_paths:
                        _unlink_purged_artifacts(
                            self.config.paths.artifacts_root,
                            upsert_res.purged_artifact_paths,
                            readonly_roots=ro_roots,
                        )
                    downgraded.append((sha, 3, "projector"))
            if downgraded:
                self.store.enqueue_jobs_batch(downgraded)

        return stats

    def take_pg_dump(self, dest_dir: Path) -> Path:
        """Create a read-only PostgreSQL custom-format snapshot of Immich's DB into `dest_dir`."""
        dsn = self.config.immich.database_dsn
        if not dsn:
            raise ValueError("`immich.database_dsn` is not configured for on-demand pg_dump.")
        assert_not_readonly_storage(
            dest_dir, config=self.config, operation="write Immich pg_dump"
        )
        if not shutil.which("pg_dump") and self._run_cmd is _default_run_cmd:
            raise RuntimeError("`pg_dump` executable not found on PATH.")

        dest_dir.mkdir(parents=True, exist_ok=True)
        ts = self._now().strftime("%Y%m%dT%H%M%SZ")
        out_path = dest_dir / f"immich-pg-dump-{ts}.dump"
        if self._run_cmd is _default_run_cmd:
            # Strip password from process argv and pass it via `PGPASSWORD` env only
            from urllib.parse import urlparse, urlunparse

            parsed = urlparse(dsn)
            env = dict(os.environ)
            safe_dsn = dsn
            if parsed.password:
                env["PGPASSWORD"] = parsed.password
                netloc = parsed.hostname or ""
                if parsed.username:
                    netloc = f"{parsed.username}@{netloc}"
                if parsed.port:
                    netloc = f"{netloc}:{parsed.port}"
                safe_dsn = urlunparse(parsed._replace(netloc=netloc))
            subprocess.run(
                [
                    "pg_dump",
                    "--format=custom",
                    "--no-owner",
                    "--no-privileges",
                    f"--file={out_path}",
                    safe_dsn,
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=1800,
                env=env,
            )
        else:
            self._run_cmd(
                [
                    "pg_dump",
                    "--format=custom",
                    "--no-owner",
                    "--no-privileges",
                    f"--file={out_path}",
                    dsn,
                ]
            )
        if not out_path.is_file():
            raise RuntimeError(f"pg_dump completed without creating expected file: {out_path}")
        with contextlib.suppress(OSError):
            os.chmod(out_path, 0o600)
        return out_path

    def _api_get(self, path: str, *, client: httpx.Client | None = None) -> Any:
        icfg = self.config.immich
        if not icfg.api_url or not icfg.api_key:
            raise ValueError("Both `immich.api_url` and `immich.api_key` must be configured.")
        url = icfg.api_url.rstrip("/") + "/" + path.lstrip("/")
        headers = {"x-api-key": icfg.api_key, "Accept": "application/json"}
        active_client = client or self._http_client
        if active_client is not None:
            resp = active_client.get(url, headers=headers, timeout=icfg.timeout_seconds)
        else:
            with httpx.Client(timeout=icfg.timeout_seconds) as tmp_client:
                resp = tmp_client.get(url, headers=headers)
        resp.raise_for_status()
        return resp.json()

    def sync_metadata(self) -> ImmichMetadataSyncResult:
        """Read-only sync of Immich albums, people, favorites & descriptions into AmberIndex."""
        icfg = self.config.immich
        vol_id = icfg.volume_id

        # Build lookup map: normalized rel_path -> sha256 from tracked Immich locations
        path_to_sha: dict[str, str] = {}
        for loc in self.store.list_locations_for_volume(vol_id, active_only=True):
            norm = normalize_rel_path(str(loc["rel_path"]))
            path_to_sha[norm] = str(loc["sha256"])

        # Aggregate metadata per Immich asset_id using a single pooled keep-alive HTTP client
        asset_records: dict[str, dict[str, Any]] = {}

        def _ensure_asset(asset: dict[str, Any]) -> dict[str, Any]:
            aid = str(asset.get("id") or "")
            rec = asset_records.setdefault(
                aid,
                {
                    "immich_asset_id": aid,
                    "original_path": str(asset.get("originalPath") or ""),
                    "original_filename": str(asset.get("originalFileName") or ""),
                    "is_favorite": bool(asset.get("isFavorite", False)),
                    "description": str(
                        (asset.get("exifInfo") or {}).get("description")
                        or asset.get("description")
                        or ""
                    ).strip(),
                    "albums": [],
                    "people": [],
                },
            )
            if asset.get("isFavorite"):
                rec["is_favorite"] = True
            return rec

        client_cm = (
            nullcontext(self._http_client)
            if self._http_client is not None
            else httpx.Client(timeout=icfg.timeout_seconds)
        )
        people_fetched = 0
        with client_cm as pooled_client:
            albums_raw = self._api_get("/api/albums", client=pooled_client)
            albums_list = albums_raw if isinstance(albums_raw, list) else []

            for alb in albums_list:
                alb_id = str(alb.get("id") or "")
                alb_name = str(alb.get("albumName") or "").strip()
                if not alb_id:
                    continue
                detail = self._api_get(f"/api/albums/{alb_id}", client=pooled_client)
                assets = detail.get("assets", []) if isinstance(detail, dict) else []
                for asset in assets:
                    if not isinstance(asset, dict):
                        continue
                    rec = _ensure_asset(asset)
                    if alb_name and alb_name not in rec["albums"]:
                        rec["albums"].append(alb_name)

            try:
                people_raw = self._api_get("/api/people", client=pooled_client)
                people_items = (
                    people_raw.get("people", [])
                    if isinstance(people_raw, dict)
                    else (people_raw if isinstance(people_raw, list) else [])
                )
                for person in people_items:
                    if not isinstance(person, dict):
                        continue
                    pid = str(person.get("id") or "")
                    pname = str(person.get("name") or "").strip()
                    if not pid or not pname:
                        continue
                    people_fetched += 1
                    p_assets = self._api_get(
                        f"/api/people/{pid}/assets", client=pooled_client
                    )
                    if not isinstance(p_assets, list):
                        continue
                    for asset in p_assets:
                        if not isinstance(asset, dict):
                            continue
                        rec = _ensure_asset(asset)
                        if pname not in rec["people"]:
                            rec["people"].append(pname)
            except Exception as exc:
                # People API is optional (older/restricted Immich keys may omit people scope)
                logger.warning(
                    "Immich /api/people sync skipped (%s: %s)", type(exc).__name__, exc
                )

        matched = 0
        unmatched = 0
        enrichments_written = 0
        projector_shas: set[str] = set()
        priv = self.config.privacy

        # Resolve paths to candidate sha256s and bulk-load objects in ONE query
        resolved_records: list[tuple[str, dict[str, Any]]] = []
        candidate_shas: set[str] = set()
        for rec in asset_records.values():
            norm_path = _normalize_immich_original_path(rec["original_path"])
            sha = path_to_sha.get(norm_path)
            if sha is None:
                unmatched += 1
                continue
            resolved_records.append((sha, rec))
            candidate_shas.add(sha)

        objs_by_sha = self.store.get_objects_bulk(list(candidate_shas)) if candidate_shas else {}

        for sha, rec in resolved_records:
            obj = objs_by_sha.get(sha)
            if obj is None:
                unmatched += 1
                continue

            tier = PrivacyTier(int(obj["privacy_tier"]))
            decision = self.policy.evaluate_endpoint(
                tier,
                locality=icfg.locality,
                allow_sensitive_on_local=priv.allow_sensitive_on_local,
                desensitize_remote_requests=priv.desensitize_remote_requests,
                remote_tier0_policy=priv.remote_tier0_policy,
            )
            if not decision.allowed:
                continue

            matched += 1
            payload = {
                "immich_asset_id": rec["immich_asset_id"],
                "albums": sorted(rec["albums"]),
                "people": sorted(rec["people"]),
                "is_favorite": bool(rec["is_favorite"]),
                "description": rec["description"],
            }
            self.store.upsert_enrichment(
                sha256=sha,
                plugin_name="immich",
                plugin_version=1,
                payload=payload,
            )
            enrichments_written += 1
            projector_shas.add(sha)

        if projector_shas:
            self.store.enqueue_jobs_batch(
                [(sha, 3, "projector") for sha in sorted(projector_shas)]
            )

        return ImmichMetadataSyncResult(
            albums_fetched=len(albums_list),
            people_fetched=people_fetched,
            assets_matched=matched,
            assets_unmatched=unmatched,
            enrichments_written=enrichments_written,
            projector_jobs_enqueued=len(projector_shas),
        )

    def stage_backup(
        self,
        *,
        pair_id: str | None = None,
        pack_small: bool = True,
        run_pg_dump: bool = False,
        force_stale_db: bool = False,
        ignore_circuit_breaker: bool = False,
    ) -> ImmichBackupResult:
        """Scan and stage critical Immich data (originals + DB dumps) into a Dual-Copy batch."""
        icfg = self.config.immich
        inspection = self.inspect()
        if not inspection.exists:
            raise FileNotFoundError(
                f"Immich upload_location does not exist: {inspection.upload_location}"
            )
        if inspection.included_files == 0:
            raise RuntimeError(
                f"Refusing Immich backup: 0 files found under {inspection.upload_location} "
                f"(include_dirs={icfg.include_dirs}). Check mount status."
            )

        if (
            icfg.include_db_backups
            and not run_pg_dump
            and not force_stale_db
            and (
                inspection.latest_db_backup is None
                or not inspection.latest_db_backup.is_fresh
            )
        ):
            detail = (
                "no DB dump found under backups/"
                if inspection.latest_db_backup is None
                else f"latest DB dump is {inspection.latest_db_backup.age_hours:.1f}h old "
                f"(> {icfg.max_db_backup_age_hours}h)"
            )
            raise RuntimeError(
                f"Immich PostgreSQL backup guard triggered ({detail}). "
                "Run with `--pg-dump` (with immich.database_dsn set) or `--force-stale-db`."
            )

        scan_stats = self.scan()
        target_pair = pair_id or icfg.default_tape_pair
        cfg = self.config

        try:
            from amberindex.packer import stage_path
        except ModuleNotFoundError as exc:
            raise RuntimeError(
                "Staging Immich cold archive batches requires the `amberindex-archiver` package."
            ) from exc

        staging_res = stage_path(
            source_path=icfg.upload_location,
            staging_root=cfg.paths.staging_root,
            pair_id=target_pair,
            store=self.store,
            policy=self.policy,
            pack_small=pack_small,
            small_file_threshold_bytes=cfg.tape.small_file_threshold_mb * 1024 * 1024,
            tar_target_max_bytes=cfg.tape.tar_target_max_gb * 1024 * 1024 * 1024,
            circuit_breaker_flag_file=cfg.paths.circuit_breaker_flag_file,
            ignore_circuit_breaker=ignore_circuit_breaker,
            rel_base=icfg.upload_location,
            allow_sensitive_on_local=cfg.privacy.allow_sensitive_on_local,
            tika_locality=cfg.tika.locality,
            remote_tier0_policy=cfg.privacy.remote_tier0_policy,
            include_top_dirs=icfg.include_dirs,
            exclude_dir_names=icfg.exclude_dirs,
            readonly_roots=collect_readonly_storage_roots(cfg),
            artifacts_root=cfg.paths.artifacts_root,
        )

        # Optional on-demand pg_dump written directly into the new staging batch (strictly Tier 0!)
        dump_path: Path | None = None
        dump_sha: str | None = None
        if run_pg_dump:
            dump_dir = staging_res.batch_dir / "loose" / "backups"
            dump_path = self.take_pg_dump(dump_dir)
            dump_sha = compute_sha256(dump_path)
            st = dump_path.stat()
            staged_rel = normalize_rel_path(dump_path.relative_to(cfg.paths.staging_root.resolve()))
            self.store.upsert_object(
                sha256=dump_sha,
                size_bytes=int(st.st_size),
                mime_type="application/octet-stream",
                privacy_tier=PrivacyTier.TIER0_BLACKLIST,
            )
            self.store.upsert_location(
                sha256=dump_sha,
                volume_id="STAGING",
                container_path="",
                rel_path=staged_rel,
                data_offset=None,
                data_size=int(st.st_size),
                codec="none",
                mtime=datetime.fromtimestamp(st.st_mtime, tz=UTC),
                batch_id=staging_res.batch_id,
                state="active",
            )
            self.store.enqueue_job(sha256=dump_sha, stage=3, plugin_name="projector")
            new_total = staging_res.total_bytes + int(st.st_size)
            self.store.create_staging_batch(
                batch_id=staging_res.batch_id,
                pair_id=target_pair,
                total_bytes=new_total,
                stage1_done=staging_res.stage1_done,
            )

        if self.notifier is not None:
            saved_mb = inspection.excluded_cache_bytes / (1024 * 1024)
            self.notifier.send(
                f"Staged Immich backup {staging_res.batch_id} -> pair {target_pair} "
                f"({inspection.included_files} originals/dumps, skipped {saved_mb:.1f} MiB "
                f"regenerable caches).",
                title="AmberIndex Immich Backup Staged",
                priority="default",
                tags=("camera", "floppy_disk"),
            )

        return ImmichBackupResult(
            inspection=inspection,
            scan_stats=scan_stats,
            staging_result=staging_res,
            pg_dump_path=dump_path,
            pg_dump_sha256=dump_sha,
        )
