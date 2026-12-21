"""Storage-agnostic `ArchiveTarget` Protocol, shared verified batch flusher, and registry.

Decouples cold archival (batch streaming, page-cache-bypassed SHA-256 readback, catalog checks,
self-healing manifests, and Dual-Copy Eviction Lock) from physical media mechanics so LTO-9 LTFS
tapes, offline USB/SATA cold disks, and future S3/object targets share one verified core.
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from amberindex.catalog import CatalogStore
from amberindex.fs_utils import copy_and_hash
from amberindex.packer import validate_safe_batch_id
from amberindex.policy import normalize_rel_path
from amberindex.scanner import compute_sha256
from amberindex.storage_guard import assert_not_readonly_storage
from amberindex.tape.driver import DiskUsage

if TYPE_CHECKING:
    from amberindex.config import AmberindexConfig


@dataclass(frozen=True, slots=True)
class TargetFlushResult:
    """Outcome of flushing pending staging batches to any cold `ArchiveTarget`."""

    volume_id: str
    pair_id: str
    copy_slot: str
    driver_name: str
    batches_written: tuple[str, ...] = field(default_factory=tuple)
    bytes_written: int = 0
    evicted_batches: tuple[str, ...] = field(default_factory=tuple)
    manifest_sha256: str | None = None


class MediaTarget(Protocol):
    """Common identity metadata shared by every cold/offsite archive target implementation."""

    driver_name: str
    media_class: str


class ArchiveTarget(MediaTarget, Protocol):
    """Batch-flush sequential cold archive contract (LTFS tape, removable cold disk, etc.)."""

    volume_id: str
    pair_id: str

    def capacity_usage(self) -> DiskUsage: ...

    def flush_pending_batches(self, *, copy_slot: str) -> TargetFlushResult: ...

    def restore_root(self) -> Path: ...


class OpticalArchiveTarget(MediaTarget, Protocol):
    """WORM optical disc archive contract (Blu-ray BD-R / BDXL / M-DISC + PAR2 + UDF ISO)."""

    def plan_disc(
        self,
        *,
        volume_id: str,
        media_profile: str = "bdr-25g",
        par2_redundancy_percent: int = 10,
        profile_filter: str | None = None,
    ) -> Any: ...

    def build_iso(
        self,
        plan: Any,
        *,
        work_dir: Path,
        output_iso: Path | None = None,
        generate_par2: bool = True,
        geo_zone: str = "home",
    ) -> Any: ...

    def verify_burned_disc(
        self,
        *,
        volume_id: str,
        mountpoint: Path,
        geo_zone: str | None = None,
    ) -> Any: ...


class RemoteSyncTarget(MediaTarget, Protocol):
    """Offsite / geo-redundant remote storage sync & verification contract."""

    volume_id: str
    geo_zone: str

    def verify_manifest_text(self, manifest_text: str) -> Any: ...

    def verify_via_rclone_hashsum(self) -> Any: ...

    def push_missing_files(
        self,
        *,
        source_volume_id: str = "NAS-HOT",
        profile_filter: str | None = None,
        dry_run: bool = False,
        verify_after: bool = True,
    ) -> Any: ...


def drop_page_cache(path: Path) -> None:
    """Flush file buffers and advise OS kernel to evict page cache before readback."""
    try:
        with path.open("rb") as fh:
            os.fsync(fh.fileno())
            if hasattr(os, "posix_fadvise") and hasattr(os, "POSIX_FADV_DONTNEED"):
                os.posix_fadvise(fh.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
    except OSError:
        pass


def write_and_verify_batch_to_directory(
    *,
    store: CatalogStore,
    staging_root: Path,
    batch_id: str,
    volume_id: str,
    copy_slot: str,
    target_mountpoint: Path,
    config: AmberindexConfig | None = None,
    readonly_roots: Sequence[tuple[str, Path]] = (),
    verified_hashes_out: dict[str, str] | None = None,
) -> int:
    """Sequentially copy a staged batch to any POSIX-mounted cold target (LTFS or HDD),
    drop OS page cache, readback-verify every SHA-256, cross-check against catalog locations,
    and record verified cold locations in PostgreSQL SoT.
    """
    validate_safe_batch_id(batch_id)
    assert_not_readonly_storage(
        target_mountpoint,
        config=config,
        readonly_roots=readonly_roots,
        operation="flush cold archive batch",
    )
    staging_batches_root = (staging_root / "batches").resolve()
    staging_batch_dir = (staging_batches_root / batch_id).resolve()
    if (
        not staging_batch_dir.is_relative_to(staging_batches_root)
        or staging_batch_dir == staging_batches_root
        or not staging_batch_dir.is_dir()
    ):
        raise FileNotFoundError(f"Staging batch directory missing: {staging_batch_dir}")

    staging_locs = store.list_locations_for_batch(
        batch_id, volume_id="STAGING", active_only=True
    )
    if not staging_locs:
        raise RuntimeError(
            f"Refusing to flush batch {batch_id!r}: no active STAGING locations in catalog."
        )

    target_batches_root = (target_mountpoint / "batches").resolve()
    raw_target_batch_dir = target_mountpoint / "batches" / batch_id
    if raw_target_batch_dir.is_symlink():
        raise RuntimeError(f"Refusing symlink cold target batch directory: {raw_target_batch_dir}")
    target_batch_dir = raw_target_batch_dir.resolve()
    if not target_batch_dir.is_relative_to(target_batches_root) or (
        target_batch_dir == target_batches_root
    ):
        raise RuntimeError(f"Unsafe target batch directory escaping mount: {target_batch_dir}")
    target_batch_dir.mkdir(parents=True, exist_ok=True)

    # Collect physical files in staging batch (both `.tar` bundles and loose files)
    files_to_copy: list[tuple[Path, Path, str]] = []
    for dirpath, dirnames, filenames in os.walk(staging_batch_dir):
        dirnames[:] = sorted(dirnames)
        for fname in sorted(filenames):
            src = Path(dirpath) / fname
            if not src.is_symlink() and src.is_file():
                rel_under_batch = src.relative_to(staging_batch_dir)
                target_rel = normalize_rel_path(Path("batches") / batch_id / rel_under_batch)
                dst_candidate = target_batch_dir / rel_under_batch
                if dst_candidate.is_symlink() or not dst_candidate.resolve().is_relative_to(
                    target_batch_dir
                ):
                    raise RuntimeError(
                        f"Refusing unsafe cold target file destination: {dst_candidate}"
                    )
                files_to_copy.append((src, dst_candidate, target_rel))

    # 1. Single-pass 8 MiB stream write + source SHA-256 to cold target (zero double read!)
    written_bytes = 0
    expected_hashes: list[tuple[Path, str, str]] = []
    for src, dst, target_rel in files_to_copy:
        dst.parent.mkdir(parents=True, exist_ok=True)
        expected_sha, copied_bytes = copy_and_hash(src, dst)
        drop_page_cache(dst)
        written_bytes += copied_bytes
        expected_hashes.append((dst, expected_sha, target_rel))

    # 2. Post-write readback SHA-256 verification directly from mounted cold target
    verified_sha_by_rel: dict[str, str] = {}
    for dst, expected_sha, target_rel in expected_hashes:
        actual_sha = compute_sha256(dst)
        if actual_sha != expected_sha:
            raise RuntimeError(
                f"Cold target readback SHA-256 mismatch for {dst}: "
                f"expected={expected_sha}, got={actual_sha}"
            )
        verified_sha_by_rel[target_rel] = actual_sha

    if verified_hashes_out is not None:
        verified_hashes_out.update(verified_sha_by_rel)

    # 3. Cross-check EVERY catalog location in `staging_locs` against verified physical files
    for loc in staging_locs:
        phys_rel = normalize_rel_path(
            str(loc["container_path"]) if loc["container_path"] else str(loc["rel_path"])
        )
        if phys_rel not in verified_sha_by_rel:
            raise RuntimeError(
                f"Staging catalog integrity mismatch in {batch_id!r}: physical file "
                f"{phys_rel!r} was not written/verified on volume {volume_id!r}."
            )
        if not loc["container_path"] and verified_sha_by_rel[phys_rel] != str(loc["sha256"]):
            raise RuntimeError(
                f"Loose file SHA-256 mismatch for {phys_rel!r} in {batch_id!r}: "
                f"catalog={loc['sha256']}, target={verified_sha_by_rel[phys_rel]}"
            )

    # 4. Record verified cold locations in PostgreSQL SoT (preserving tar data_offset!)
    verified_ts = datetime.now(UTC)
    projector_shas: set[str] = set()
    for loc in staging_locs:
        sha = str(loc["sha256"])
        store.upsert_location(
            sha256=sha,
            volume_id=volume_id,
            container_path=str(loc["container_path"] or ""),
            rel_path=str(loc["rel_path"]),
            data_offset=loc["data_offset"],
            data_size=loc["data_size"],
            codec=str(loc["codec"] or "none"),
            mtime=loc["mtime"],
            batch_id=batch_id,
            verified_at=verified_ts,
            state="active",
        )
        projector_shas.add(sha)

    if projector_shas:
        store.enqueue_jobs_batch(
            [(sha, 3, "projector") for sha in sorted(projector_shas)]
        )

    store.record_batch_copy_verified(
        batch_id=batch_id,
        copy_slot=copy_slot,
        volume_id=volume_id,
        verified_at=verified_ts,
    )
    return written_bytes


class TargetRegistry:
    """Registry managing pluggable cold `ArchiveTarget` drivers."""

    def __init__(self) -> None:
        self._targets: dict[str, ArchiveTarget] = {}

    def register(self, target: ArchiveTarget) -> None:
        self._targets[target.volume_id] = target

    def get(self, volume_id: str) -> ArchiveTarget:
        if volume_id not in self._targets:
            raise KeyError(f"ArchiveTarget {volume_id!r} is not registered.")
        return self._targets[volume_id]

    def list_targets(self) -> list[ArchiveTarget]:
        return [self._targets[k] for k in sorted(self._targets.keys())]

    def discover_entry_points(
        self,
        *,
        group: str = "amberindex.targets",
        factory_kwargs: dict[str, Any] | None = None,
    ) -> int:
        loaded = 0
        kwargs = factory_kwargs or {}
        for ep in importlib_metadata.entry_points(group=group):
            obj = ep.load()
            target = obj(**kwargs) if callable(obj) else obj
            self.register(target)
            loaded += 1
        return loaded
