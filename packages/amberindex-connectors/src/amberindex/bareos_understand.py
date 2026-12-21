"""Bareos DiskPool `sha256` Bypass + `bextract -b <job.bsr>` Batch Read-Only Understanding.

Enables single-stream multi-client backup + universal understanding without mounting every client:
1. Clients push a single encrypted TLS 1.3 backup stream to Bareos DiskPool (`MediaType = File`).
2. After a job finishes (`Run After Job` or mTLS dispatched task), AmberIndex queries Bareos PG
   (strictly read-only) for the job's SHA-256 file digests and exact `jobmedia` disk offsets.
3. Fast SQL Bypass:
   - Any `sha256` already understood in PostgreSQL (`enrichments` / `artifacts`) -> BYPASS.
   - Tier 0 blacklisted paths/secrets -> HARD BYPASS (never unpacked into temporary storage).
   - Non-allowlisted OS/cache clutter below `understand_min_privacy_tier` -> BYPASS.
   - Any tape/non-File media -> HARD BLOCKED (Invariant 2: zero random reads on tape!).
   - Files already readable locally on an online hot volume -> enqueue Stage 1 directly (zero copy).
4. Bounded Batch Single-Pass Extraction:
   - Generates a compact Bareos `.bsr` bootstrap file with exact 64-bit `VolAddr` disk offsets and
     compressed `FileIndex` ranges, invoking read-only `bextract` once per bounded batch (<= 2 GiB).
   - Verifies extracted `sha256`, executes missing Stage 1 plugins (ExifTool, Tika, Proxy) committed
     atomically via `commit_job_result()`, immediately deletes the temporary files in `finally:`,
     and enqueues async Stage 2 AI (Qwen 4 on online proxies) + Stage 3 Meilisearch projection.
"""

from __future__ import annotations

import contextlib
import inspect
import logging
import os
import re
import shutil
import subprocess
import tempfile
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Protocol

from amberindex.bareos_sync import (
    BareosCatalogReader,
    BareosCatalogRow,
    BareosCatalogSyncer,
    BareosSyncResult,
    PostgresBareosCatalogReader,
    _guess_mime_from_rel_path,
    decode_bareos_lstat,
    decode_bareos_sha256,
)
from amberindex.catalog import CatalogStore
from amberindex.config import AmberindexConfig
from amberindex.plugins import build_default_registry
from amberindex.plugins.base import ExtractionContext, PluginRegistry, mime_matches
from amberindex.policy import PrivacyPolicy, PrivacyTier, normalize_rel_path
from amberindex.scanner import (
    DEFAULT_STAGE1_PLUGINS,
    _unlink_purged_artifacts,
    compute_sha256,
    select_stage1_plugins_for_object,
)
from amberindex.storage_guard import assert_not_readonly_storage, collect_readonly_storage_roots

logger = logging.getLogger(__name__)
CommandRunner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]

_SAFE_BSR_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_SAFE_DEVICE_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,256}$")


def _default_bextract_runner(cmd: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(cmd), check=True, capture_output=True, text=True, timeout=3600)


def _validate_bsr_token(value: str, *, field_name: str) -> str:
    if not value or not _SAFE_BSR_TOKEN_RE.match(value):
        raise ValueError(f"Unsafe Bareos bootstrap {field_name}: {value!r}")
    return value


def _compress_file_indices(indices: Sequence[int]) -> list[str]:
    """Compress sorted positive integers into Bareos `FileIndex=a` / `FileIndex=a-b` ranges."""
    unique = sorted({int(i) for i in indices if int(i) > 0})
    if not unique:
        return []
    ranges: list[str] = []
    start = prev = unique[0]
    for cur in unique[1:]:
        if cur == prev + 1:
            prev = cur
        else:
            ranges.append(f"{start}" if start == prev else f"{start}-{prev}")
            start = prev = cur
    ranges.append(f"{start}" if start == prev else f"{start}-{prev}")
    return ranges


@dataclass(frozen=True, slots=True)
class BareosBootstrapSegment:
    """One DiskPool `jobmedia` extent pointing to a file's exact 64-bit byte range."""

    volume_name: str
    media_type: str
    vol_session_id: int
    vol_session_time: int
    start_file: int
    end_file: int
    start_block: int
    end_block: int
    vol_index: int = 0

    @property
    def vol_addr_start(self) -> int:
        return (max(0, self.start_file) << 32) | max(0, self.start_block)

    @property
    def vol_addr_end(self) -> int:
        return (max(0, self.end_file) << 32) | max(0, self.end_block)


@dataclass(frozen=True, slots=True)
class BareosExtractCandidate:
    """One deduplicated, policy-approved, un-understood file queued for DiskPool `bextract`."""

    sha256: str
    job_id: int
    file_index: int
    full_path: str
    rel_norm: str
    client_name: str
    size_bytes: int
    mime_type: str
    privacy_tier: PrivacyTier
    missing_stage1_plugins: tuple[str, ...]
    segments: tuple[BareosBootstrapSegment, ...]


@dataclass(frozen=True, slots=True)
class BareosUnderstandResult:
    """Detailed accounting of one Bareos DiskPool `sha256` bypass + batch understanding pass."""

    sync_result: BareosSyncResult | None = None
    rows_inspected: int = 0
    skipped_tape_media: int = 0
    skipped_no_sha256: int = 0
    bypassed_tier0: int = 0
    bypassed_policy_tier: int = 0
    skipped_too_large: int = 0
    bypassed_no_applicable_plugins: int = 0
    bypassed_already_understood: int = 0
    enqueued_online_direct: int = 0
    batches_extracted: int = 0
    files_extracted: int = 0
    files_understood: int = 0
    stage1_plugins_completed: int = 0
    stage2_jobs_enqueued: int = 0
    stage3_jobs_enqueued: int = 0
    extraction_mismatches: int = 0
    plugin_errors: int = 0
    dry_run: bool = False
    selected_candidates: tuple[str, ...] = field(default_factory=tuple)


def build_bareos_bootstrap(
    candidates: Sequence[BareosExtractCandidate],
    *,
    allowed_media_types: Sequence[str] = ("File",),
) -> str:
    """Build a sequential Bareos `.bsr` bootstrap file for `bextract -b` (DiskPool ONLY).

    Groups candidates by `(volume, media_type, vol_session_id, vol_session_time, vol_addr)` and
    compresses consecutive `FileIndex` entries so `bextract` seeks directly to exact disk extents.
    """
    allowed_lower = {m.lower() for m in allowed_media_types}
    grouped: dict[tuple[str, str, int, int, int, int], set[int]] = defaultdict(set)

    for cand in candidates:
        for seg in cand.segments:
            vol = _validate_bsr_token(seg.volume_name, field_name="Volume")
            mtype = _validate_bsr_token(seg.media_type, field_name="MediaType")
            if mtype.lower() not in allowed_lower:
                raise PermissionError(
                    f"Invariant 2 violation: refusing to build bextract bootstrap for non-disk "
                    f"MediaType={mtype!r} (volume={vol!r}; allowed={sorted(allowed_lower)})."
                )
            key = (
                vol,
                mtype,
                int(seg.vol_session_id),
                int(seg.vol_session_time),
                seg.vol_addr_start,
                seg.vol_addr_end,
            )
            grouped[key].add(int(cand.file_index))

    lines: list[str] = []
    for key in sorted(grouped.keys(), key=lambda k: (k[0], k[4], k[5], k[2], k[3])):
        vol, mtype, sess_id, sess_time, addr_start, addr_end = key
        lines.append(f'Volume="{vol}"')
        lines.append(f'MediaType="{mtype}"')
        if sess_id > 0:
            lines.append(f"VolSessionId={sess_id}")
        if sess_time > 0:
            lines.append(f"VolSessionTime={sess_time}")
        if addr_end > 0 and addr_end >= addr_start:
            lines.append(f"VolAddr={addr_start}-{addr_end}")
        for idx_expr in _compress_file_indices(sorted(grouped[key])):
            lines.append(f"FileIndex={idx_expr}")

    return ("\n".join(lines) + "\n") if lines else ""


def _resolve_extracted_file(extract_root: Path, bareos_full_path: str) -> Path | None:
    """Safely map a Bareos `full_path` inside `extract_root`, rejecting traversal and symlinks."""
    cleaned = bareos_full_path.replace("\\", "/").lstrip("/")
    if not cleaned or "\x00" in cleaned:
        return None
    parts = PurePosixPath(cleaned).parts
    if not parts or any(p in ("..", "", ".") for p in parts):
        return None
    resolved_root = extract_root.resolve()
    raw_candidate = resolved_root.joinpath(*parts)
    if raw_candidate.is_symlink():
        return None
    try:
        candidate = raw_candidate.resolve()
    except OSError:
        return None
    if not candidate.is_relative_to(resolved_root) or candidate == resolved_root:
        return None
    if not candidate.is_file():
        return None
    return candidate


class DiskPoolExtractor(Protocol):
    """Plug-and-play read-only batch extractor for backup DiskPool volumes.

    Default implementation: `BextractDiskPoolExtractor` (Bareos `bextract -b <job.bsr>`).
    Swap in custom extractors (e.g., Restic, Borg, PBS) to reuse the entire `sha256` bypass,
    Tier 0 hard gate, bounded batching, and atomic Stage 1/2/3 pipeline.
    """

    def extract_batch(
        self,
        candidates: Sequence[BareosExtractCandidate],
        *,
        batch_dir: Path,
        files_dir: Path,
        allowed_media_types: Sequence[str],
    ) -> None: ...


class BextractDiskPoolExtractor:
    """Bareos read-only `bextract -b <job.bsr>` DiskPool batch extractor."""

    def __init__(
        self,
        *,
        device_name: str,
        sd_conf_path: Path | None = None,
        cmd_runner: CommandRunner | None = None,
    ) -> None:
        if not _SAFE_DEVICE_RE.match(device_name):
            raise ValueError(f"Unsafe Bareos extract device name: {device_name!r}")
        self.device_name = device_name
        self.sd_conf_path = sd_conf_path
        self._run_cmd = cmd_runner or _default_bextract_runner

    def ensure_available(self) -> str:
        bextract_bin = shutil.which("bextract") or "/usr/sbin/bextract"
        if self._run_cmd is _default_bextract_runner and not Path(bextract_bin).is_file():
            raise RuntimeError("`bextract` executable not found on PATH or /usr/sbin/bextract.")
        return bextract_bin

    def extract_batch(
        self,
        candidates: Sequence[BareosExtractCandidate],
        *,
        batch_dir: Path,
        files_dir: Path,
        allowed_media_types: Sequence[str],
    ) -> None:
        bextract_bin = self.ensure_available()
        bsr_path = batch_dir / "extract.bsr"
        bsr_text = build_bareos_bootstrap(candidates, allowed_media_types=allowed_media_types)
        bsr_path.write_text(bsr_text, encoding="utf-8")

        cmd = [bextract_bin, "-b", str(bsr_path)]
        if self.sd_conf_path and Path(self.sd_conf_path).exists():
            cmd.extend(["-c", str(self.sd_conf_path)])
        cmd.extend([self.device_name, str(files_dir)])
        self._run_cmd(cmd)


class BareosBatchUnderstander:
    """Orchestrates `sha256` Bypass + bounded single-pass `bextract` Stage 1 understanding."""

    def __init__(
        self,
        store: CatalogStore,
        config: AmberindexConfig,
        policy: PrivacyPolicy,
        *,
        reader: BareosCatalogReader | None = None,
        registry: PluginRegistry | None = None,
        extractor: DiskPoolExtractor | None = None,
        cmd_runner: CommandRunner | None = None,
        volume_roots: Mapping[str, Path] | None = None,
    ) -> None:
        self.store = store
        self.config = config
        self.policy = policy
        if reader is not None:
            self.reader: BareosCatalogReader = reader
        else:
            dsn = config.bareos.catalog_dsn or config.database.track1_catalog_dsn
            if not dsn:
                raise ValueError(
                    "Bareos catalog DSN not configured (`bareos.catalog_dsn` or "
                    "`database.bareos_dsn`)."
                )
            self.reader = PostgresBareosCatalogReader(dsn)
        self._registry = registry
        self._extractor = extractor
        self._run_cmd = cmd_runner or _default_bextract_runner
        self._volume_roots: dict[str, Path] = {
            "NAS-HOT": config.paths.nas_hot_root,
            config.immich.volume_id: config.immich.upload_location,
            **{nv.volume_id: nv.path for nv in config.nas_volumes},
            **dict(volume_roots or {}),
        }

    def _is_extractable_disk_media(self, media_type: str, pool_name: str) -> bool:
        bcfg = self.config.bareos
        mt_lower = media_type.strip().lower()
        pl_lower = pool_name.strip().lower()
        if any(t.lower() in mt_lower for t in bcfg.tape_media_types):
            return False
        if any(p.lower() == pl_lower for p in bcfg.tape_pool_names):
            return False
        allowed = {m.strip().lower() for m in bcfg.allowed_extract_media_types}
        return mt_lower in allowed

    def _normalize_client_rel_path(self, client_name: str, full_path: str) -> str:
        raw = full_path.replace("\\", "/")
        prefix = self.config.bareos.client_path_prefixes.get(client_name, "")
        if prefix:
            norm_prefix = prefix.replace("\\", "/").rstrip("/") + "/"
            if raw.startswith(norm_prefix):
                raw = raw[len(norm_prefix) :]
        return normalize_rel_path(raw)

    def _has_local_hot_copy(
        self,
        locs: Sequence[dict[str, Any]],
        vol_map: Mapping[str, dict[str, Any]],
    ) -> bool:
        for loc in locs:
            if loc.get("container_path"):
                continue
            vid = str(loc["volume_id"])
            vol = vol_map.get(vid)
            if vol is None or vol.get("tier") != "hot":
                continue
            root = self._volume_roots.get(vid)
            if root is None and isinstance(vol.get("meta"), dict) and vol["meta"].get("root"):
                root = Path(str(vol["meta"]["root"]))
            if root is None or not root.is_dir():
                continue
            resolved_root = root.resolve()
            raw = resolved_root / normalize_rel_path(str(loc["rel_path"]))
            if raw.is_symlink():
                continue
            try:
                resolved = raw.resolve()
            except OSError:
                continue
            if resolved.is_relative_to(resolved_root) and resolved.is_file():
                return True
        return False

    def _fetch_all_rows(
        self,
        *,
        job_id: int | None,
        min_job_id: int,
    ) -> list[BareosCatalogRow]:
        page_limit = max(1, int(self.config.bareos.sync_batch_limit))
        sig = inspect.signature(self.reader.fetch_file_volume_rows)
        supports_keyset = "after_job_id" in sig.parameters and "after_file_index" in sig.parameters
        supports_job_id = "job_id" in sig.parameters

        all_rows: list[BareosCatalogRow] = []
        after_job_id = 0
        after_file_index = 0

        while True:
            kwargs: dict[str, Any] = {"min_job_id": min_job_id, "limit": page_limit}
            if supports_job_id and job_id is not None:
                kwargs["job_id"] = job_id
            if supports_keyset and after_job_id > 0:
                kwargs["after_job_id"] = after_job_id
                kwargs["after_file_index"] = after_file_index

            page = self.reader.fetch_file_volume_rows(**kwargs)
            if job_id is not None and not supports_job_id:
                page = [r for r in page if r.job_id == job_id]
            if not page:
                break

            has_more = supports_keyset and len(page) >= page_limit
            if has_more:
                last_key = (page[-1].job_id, page[-1].file_index)
                trimmed = [r for r in page if (r.job_id, r.file_index) != last_key]
                if trimmed:
                    page = trimmed
                after_job_id = page[-1].job_id
                after_file_index = page[-1].file_index

            all_rows.extend(page)
            if not has_more:
                break
        return all_rows

    def _ensure_stage1_job_id(self, sha256: str, plugin_name: str) -> int:
        jid = self.store.enqueue_job(sha256=sha256, stage=1, plugin_name=plugin_name)
        if jid is not None:
            return jid
        for row in self.store.list_jobs(sha256=sha256, stage=1):
            if str(row["plugin_name"]) == plugin_name:
                return int(row["id"])
        raise RuntimeError(f"Failed to resolve Stage 1 job row for {sha256}/{plugin_name}")

    def _enqueue_stage2_if_allowed(
        self,
        *,
        sha256: str,
        tier: PrivacyTier,
        registry: PluginRegistry,
    ) -> int:
        priv = self.config.privacy
        enqueued = 0
        for s2_plugin in registry.stage_root_plugins(2):
            decision = self.policy.evaluate_endpoint(
                tier,
                locality=registry.plugin_locality(s2_plugin.name, self.config),
                requires_tier2=(s2_plugin.min_privacy_tier >= int(PrivacyTier.TIER2_AI_ALLOWED)),
                allow_sensitive_on_local=priv.allow_sensitive_on_local,
                desensitize_remote_requests=priv.desensitize_remote_requests,
                remote_tier0_policy=priv.remote_tier0_policy,
            )
            if decision.allowed and (
                self.store.enqueue_job(sha256=sha256, stage=2, plugin_name=s2_plugin.name)
                is not None
            ):
                enqueued += 1
        return enqueued

    def _applicable_stage1_plugins(
        self,
        *,
        registry: PluginRegistry,
        requested_plugins: Sequence[str],
        mime_type: str,
        size_bytes: int,
        tier: PrivacyTier,
    ) -> list[str]:
        policy_selected = select_stage1_plugins_for_object(
            policy=self.policy,
            privacy_tier=tier,
            size_bytes=size_bytes,
            stage1_plugins=requested_plugins,
            allow_sensitive_on_local=self.config.privacy.allow_sensitive_on_local,
            tika_locality=self.config.tika.locality,
            remote_tier0_policy=self.config.privacy.remote_tier0_policy,
        )
        stage1_names = set(registry.names_for_stage(1))
        applicable: list[str] = []
        for pname in policy_selected:
            if pname not in stage1_names:
                continue
            plugin = registry.get(pname)
            if mime_matches(mime_type, plugin.mime_prefixes):
                applicable.append(pname)
        return applicable

    def understand(
        self,
        *,
        job_id: int | None = None,
        min_job_id: int = 0,
        sync_first: bool = True,
        dry_run: bool = False,
        max_files: int | None = None,
        max_file_size_mb: int | None = None,
        batch_max_mb: int | None = None,
        batch_max_files: int | None = None,
        device_name: str | None = None,
        stage1_plugins: Sequence[str] | None = None,
    ) -> BareosUnderstandResult:
        """Run `sha256` Bypass + bounded single-pass `bextract` Stage 1 understanding."""
        bcfg = self.config.bareos
        min_tier = max(1, int(bcfg.understand_min_privacy_tier))
        max_file_bytes = int(max_file_size_mb or bcfg.understand_max_file_size_mb) * 1024 * 1024
        max_batch_bytes = int(batch_max_mb or bcfg.understand_batch_max_mb) * 1024 * 1024
        max_batch_count = max(1, int(batch_max_files or bcfg.understand_batch_max_files))
        resolved_device = (device_name or bcfg.extract_device_name).strip()
        if not _SAFE_DEVICE_RE.match(resolved_device):
            raise ValueError(f"Unsafe Bareos extract device name: {resolved_device!r}")

        sync_res: BareosSyncResult | None = None
        if sync_first and not dry_run:
            sync_res = BareosCatalogSyncer(
                self.store, self.config, self.policy, reader=self.reader
            ).sync(min_job_id=min_job_id, job_id=job_id)

        raw_rows = self._fetch_all_rows(job_id=job_id, min_job_id=min_job_id)
        if not raw_rows:
            return BareosUnderstandResult(sync_result=sync_res, dry_run=dry_run)

        # Group segments by `(job_id, file_index)`
        grouped: dict[tuple[int, int], list[BareosCatalogRow]] = defaultdict(list)
        for r in raw_rows:
            grouped[(r.job_id, r.file_index)].append(r)

        owned_registry = self._registry is None
        registry = self._registry if self._registry is not None else build_default_registry()
        requested_plugins = (
            tuple(stage1_plugins) if stage1_plugins is not None else DEFAULT_STAGE1_PLUGINS
        )

        skipped_tape = 0
        skipped_no_sha = 0
        bypassed_tier0 = 0
        bypassed_policy_tier = 0
        skipped_too_large = 0
        bypassed_no_plugins = 0
        bypassed_understood = 0
        enqueued_online = 0
        stage2_enqueued = 0
        stage3_enqueued = 0

        # Pre-filter by DiskPool media + SHA-256 + deduplicate by `sha256`
        pre_candidates: dict[
            str, tuple[BareosCatalogRow, list[BareosCatalogRow], str, int, str]
        ] = {}
        for segments in grouped.values():
            ordered = sorted(segments, key=lambda r: (r.vol_index, r.start_file, r.start_block))
            disk_segments = [
                seg
                for seg in ordered
                if self._is_extractable_disk_media(seg.media_type, seg.pool_name)
            ]
            if len(disk_segments) != len(ordered):
                skipped_tape += 1
                continue
            first = disk_segments[0]
            sha = decode_bareos_sha256(first.md5)
            if sha is None:
                skipped_no_sha += 1
                continue
            if sha in pre_candidates:
                continue
            lstat = decode_bareos_lstat(first.lstat)
            rel_norm = self._normalize_client_rel_path(first.client_name, first.full_path)
            mime = _guess_mime_from_rel_path(rel_norm)
            pre_candidates[sha] = (first, disk_segments, rel_norm, lstat.st_size, mime)

        if not pre_candidates:
            if owned_registry:
                _close_registry(registry)
            return BareosUnderstandResult(
                sync_result=sync_res,
                rows_inspected=len(raw_rows),
                skipped_tape_media=skipped_tape,
                skipped_no_sha256=skipped_no_sha,
                dry_run=dry_run,
            )

        # Bulk-query existing catalog state in 4 O(1) SQL round-trips (ZERO N+1!)
        cand_shas = sorted(pre_candidates.keys())
        objs_by_sha = self.store.get_objects_bulk(cand_shas)
        enr_by_sha = self.store.list_enrichments_for_sha256s(cand_shas)
        art_by_sha = self.store.list_artifacts_for_sha256s(cand_shas)
        locs_by_sha = self.store.list_locations_for_sha256s(cand_shas, active_only=True)
        vol_map = {str(v["volume_id"]): v for v in self.store.list_volumes()}

        extract_queue: list[BareosExtractCandidate] = []
        online_jobs_to_enqueue: list[tuple[str, int, str]] = []

        for sha in cand_shas:
            if max_files is not None and len(extract_queue) >= max_files:
                break
            first, disk_segments, rel_norm, size_bytes, mime = pre_candidates[sha]
            decision = self.policy.classify(rel_norm, mime_type=mime)
            existing_obj = objs_by_sha.get(sha)
            eff_tier = (
                PrivacyTier(min(int(existing_obj["privacy_tier"]), int(decision.tier)))
                if existing_obj is not None
                else decision.tier
            )

            # HARD PRIVACY GATE: NEVER unpack Tier 0 secrets into temporary extraction dirs!
            if eff_tier == PrivacyTier.TIER0_BLACKLIST:
                bypassed_tier0 += 1
                continue
            if int(eff_tier) < min_tier:
                bypassed_policy_tier += 1
                continue
            if size_bytes <= 0 or size_bytes > max_file_bytes:
                skipped_too_large += 1
                continue

            applicable = self._applicable_stage1_plugins(
                registry=registry,
                requested_plugins=requested_plugins,
                mime_type=mime,
                size_bytes=size_bytes,
                tier=eff_tier,
            )
            if not applicable:
                bypassed_no_plugins += 1
                continue

            existing_enr_names = {str(e["plugin_name"]) for e in enr_by_sha.get(sha, [])}
            has_artifacts = bool(art_by_sha.get(sha, []))

            # Fast `sha256` Bypass: if Stage 2 understanding exists OR all applicable Stage 1
            # plugins already completed, skip extraction completely!
            missing_plugins: list[str] = []
            if "qwen4_understand" not in existing_enr_names:
                for pname in applicable:
                    if pname == "proxy":
                        if not has_artifacts and pname not in existing_enr_names:
                            missing_plugins.append(pname)
                    elif pname not in existing_enr_names:
                        missing_plugins.append(pname)

            if not missing_plugins:
                bypassed_understood += 1
                # If Stage 1 finished elsewhere but Stage 2 wasn't queued yet, enqueue Stage 2
                if (
                    not dry_run
                    and existing_obj is not None
                    and "qwen4_understand" not in existing_enr_names
                ):
                    stage2_enqueued += self._enqueue_stage2_if_allowed(
                        sha256=sha, tier=eff_tier, registry=registry
                    )
                continue

            # Online Direct Fast-Path: if an online readable hot copy already exists, skip bextract!
            if self._has_local_hot_copy(locs_by_sha.get(sha, []), vol_map):
                enqueued_online += 1
                if not dry_run:
                    for pname in missing_plugins:
                        online_jobs_to_enqueue.append((sha, 1, pname))
                continue

            bsr_segs = tuple(
                BareosBootstrapSegment(
                    volume_name=seg.volume_name,
                    media_type=seg.media_type,
                    vol_session_id=seg.vol_session_id,
                    vol_session_time=seg.vol_session_time,
                    start_file=seg.start_file,
                    end_file=seg.end_file,
                    start_block=seg.start_block,
                    end_block=seg.end_block,
                    vol_index=seg.vol_index,
                )
                for seg in disk_segments
            )
            extract_queue.append(
                BareosExtractCandidate(
                    sha256=sha,
                    job_id=first.job_id,
                    file_index=first.file_index,
                    full_path=first.full_path,
                    rel_norm=rel_norm,
                    client_name=first.client_name,
                    size_bytes=size_bytes,
                    mime_type=mime,
                    privacy_tier=eff_tier,
                    missing_stage1_plugins=tuple(missing_plugins),
                    segments=bsr_segs,
                )
            )

        if online_jobs_to_enqueue and not dry_run:
            self.store.enqueue_jobs_batch(online_jobs_to_enqueue)

        selected_preview = tuple(c.rel_norm for c in extract_queue[:100])
        if dry_run or not extract_queue:
            if owned_registry:
                _close_registry(registry)
            return BareosUnderstandResult(
                sync_result=sync_res,
                rows_inspected=len(raw_rows),
                skipped_tape_media=skipped_tape,
                skipped_no_sha256=skipped_no_sha,
                bypassed_tier0=bypassed_tier0,
                bypassed_policy_tier=bypassed_policy_tier,
                skipped_too_large=skipped_too_large,
                bypassed_no_applicable_plugins=bypassed_no_plugins,
                bypassed_already_understood=bypassed_understood,
                enqueued_online_direct=enqueued_online,
                stage2_jobs_enqueued=stage2_enqueued,
                dry_run=dry_run,
                selected_candidates=selected_preview,
            )

        # Partition extraction queue into sequential bounded-size batches
        ordered_queue = sorted(
            extract_queue,
            key=lambda c: (
                c.segments[0].volume_name,
                c.segments[0].vol_addr_start,
                c.file_index,
            ),
        )
        batches: list[list[BareosExtractCandidate]] = []
        cur_batch: list[BareosExtractCandidate] = []
        cur_bytes = 0
        for cand in ordered_queue:
            if cur_batch and (
                cur_bytes + cand.size_bytes > max_batch_bytes or len(cur_batch) >= max_batch_count
            ):
                batches.append(cur_batch)
                cur_batch = []
                cur_bytes = 0
            cur_batch.append(cand)
            cur_bytes += cand.size_bytes
        if cur_batch:
            batches.append(cur_batch)

        # Build or reuse injected `DiskPoolExtractor` (defaults to Bareos `bextract -b`)
        if self._extractor is not None:
            active_extractor: DiskPoolExtractor = self._extractor
        else:
            bextract_ext = BextractDiskPoolExtractor(
                device_name=resolved_device,
                sd_conf_path=self.config.tape.track1_sd_config_path,
                cmd_runner=self._run_cmd,
            )
            try:
                bextract_ext.ensure_available()
            except RuntimeError:
                if owned_registry:
                    _close_registry(registry)
                raise
            active_extractor = bextract_ext

        ro_roots = collect_readonly_storage_roots(self.config)
        temp_root = assert_not_readonly_storage(
            bcfg.extract_temp_root,
            readonly_roots=ro_roots,
            operation="create Bareos temporary extraction workspace",
        )
        temp_root.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(temp_root, 0o700)

        batches_extracted = 0
        files_extracted = 0
        files_understood = 0
        stage1_completed = 0
        mismatches = 0
        plugin_errors = 0
        projector_shas: set[str] = set()

        try:
            for batch_idx, batch in enumerate(batches, start=1):
                tag = f"j{job_id}" if job_id is not None else "all"
                batch_dir = Path(
                    tempfile.mkdtemp(prefix=f"amber_{tag}_b{batch_idx}_", dir=str(temp_root))
                )
                with contextlib.suppress(OSError):
                    os.chmod(batch_dir, 0o700)
                try:
                    files_dir = batch_dir / "files"
                    files_dir.mkdir(mode=0o700)

                    active_extractor.extract_batch(
                        batch,
                        batch_dir=batch_dir,
                        files_dir=files_dir,
                        allowed_media_types=bcfg.allowed_extract_media_types,
                    )
                    batches_extracted += 1

                    for cand in batch:
                        extracted = _resolve_extracted_file(files_dir, cand.full_path)
                        if extracted is None:
                            logger.warning(
                                "bextract did not produce expected file for sha=%s path=%s",
                                cand.sha256[:12],
                                cand.full_path,
                            )
                            mismatches += 1
                            continue
                        actual_sha = compute_sha256(extracted)
                        if actual_sha != cand.sha256:
                            logger.warning(
                                "Extracted file SHA-256 mismatch for %s: expected=%s got=%s",
                                cand.rel_norm,
                                cand.sha256[:12],
                                actual_sha[:12],
                            )
                            mismatches += 1
                            continue
                        files_extracted += 1

                        # Ensure object exists in SoT before atomic commit
                        if cand.sha256 not in objs_by_sha:
                            purge_t0 = not self.config.privacy.allow_sensitive_on_local
                            self.store.upsert_object(
                                sha256=cand.sha256,
                                size_bytes=cand.size_bytes,
                                mime_type=cand.mime_type,
                                privacy_tier=cand.privacy_tier,
                                purge_existing_tier0=purge_t0,
                            )

                        cand_ran_any = False
                        cand_effective_tier = cand.privacy_tier
                        for pname in cand.missing_stage1_plugins:
                            plugin = registry.get(pname)
                            jid = self._ensure_stage1_job_id(cand.sha256, pname)
                            ctx = ExtractionContext(
                                sha256=cand.sha256,
                                rel_path=cand.rel_norm,
                                mime_type=cand.mime_type,
                                size_bytes=cand.size_bytes,
                                privacy_tier=cand.privacy_tier,
                                artifacts_root=self.config.paths.artifacts_root,
                                config=self.config,
                                policy=self.policy,
                                source_path=extracted,
                            )
                            try:
                                result = plugin.run(ctx)
                            except Exception as exc:
                                logger.warning(
                                    "Stage 1 plugin %s failed on extracted Bareos file %s: %s",
                                    pname,
                                    cand.rel_norm,
                                    exc,
                                )
                                self.store.fail_job(jid, f"{type(exc).__name__}: {exc}")
                                plugin_errors += 1
                                continue

                            if result.skipped:
                                self.store.complete_job(jid, status="skipped")
                                continue

                            art_dicts = [
                                {
                                    "artifact_type": a.artifact_type,
                                    "rel_path": a.rel_path,
                                    "size_bytes": a.size_bytes,
                                    "meta": a.meta,
                                }
                                for a in result.artifacts
                            ]
                            committed, fresh_tier = self.store.commit_job_result(
                                job_id=jid,
                                sha256=cand.sha256,
                                plugin_name=plugin.name,
                                plugin_version=plugin.version,
                                min_allowed_tier=plugin.min_privacy_tier,
                                allow_tier0=False,
                                artifacts=art_dicts,
                                payload=result.payload if result.payload else None,
                                model_id=result.model_id,
                                prompt_hash=result.prompt_hash,
                                token_usage=result.token_usage,
                            )
                            if not committed:
                                if art_dicts:
                                    _unlink_purged_artifacts(
                                        self.config.paths.artifacts_root,
                                        [str(a["rel_path"]) for a in art_dicts],
                                        readonly_roots=ro_roots,
                                    )
                                if fresh_tier is not None:
                                    cand_effective_tier = fresh_tier
                                continue

                            if fresh_tier is not None:
                                cand_effective_tier = fresh_tier
                            stage1_completed += 1
                            cand_ran_any = True

                        if cand_ran_any:
                            files_understood += 1
                            stage2_enqueued += self._enqueue_stage2_if_allowed(
                                sha256=cand.sha256,
                                tier=cand_effective_tier,
                                registry=registry,
                            )
                            projector_shas.add(cand.sha256)
                finally:
                    # MANDATORY shred of temporary extracted files even on failure
                    shutil.rmtree(batch_dir, ignore_errors=True)
        finally:
            if owned_registry:
                _close_registry(registry)

        if projector_shas:
            self.store.enqueue_jobs_batch(
                [(sha, 3, "projector") for sha in sorted(projector_shas)]
            )
            stage3_enqueued = len(projector_shas)

        return BareosUnderstandResult(
            sync_result=sync_res,
            rows_inspected=len(raw_rows),
            skipped_tape_media=skipped_tape,
            skipped_no_sha256=skipped_no_sha,
            bypassed_tier0=bypassed_tier0,
            bypassed_policy_tier=bypassed_policy_tier,
            skipped_too_large=skipped_too_large,
            bypassed_no_applicable_plugins=bypassed_no_plugins,
            bypassed_already_understood=bypassed_understood,
            enqueued_online_direct=enqueued_online,
            batches_extracted=batches_extracted,
            files_extracted=files_extracted,
            files_understood=files_understood,
            stage1_plugins_completed=stage1_completed,
            stage2_jobs_enqueued=stage2_enqueued,
            stage3_jobs_enqueued=stage3_enqueued,
            extraction_mismatches=mismatches,
            plugin_errors=plugin_errors,
            dry_run=dry_run,
            selected_candidates=selected_preview,
        )


def _close_registry(registry: PluginRegistry) -> None:
    for plugin in registry.all_plugins():
        close_fn = getattr(plugin, "close", None)
        if callable(close_fn):
            with contextlib.suppress(Exception):
                close_fn()
