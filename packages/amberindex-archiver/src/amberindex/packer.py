"""Uncompressed `.tar` bundler recording exact `tarinfo.offset_data` for O(1) LTO-9 restores.

Relies on LTO-9 native SLDC hardware compression (`codec = 'none'`) so small files are streamed
sequentially to tape while preserving exact byte offsets for `lseek` -> SCSI `LOCATE` extraction.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import shutil
import tarfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from amberindex.catalog import CatalogStore
from amberindex.fs_utils import copy_and_hash
from amberindex.policy import PrivacyPolicy, PrivacyTier, normalize_rel_path
from amberindex.scanner import (
    DEFAULT_CHUNK_BYTES,
    DEFAULT_STAGE1_PLUGINS,
    _unlink_purged_artifacts,
    detect_mime_type,
    select_stage1_plugins_for_object,
)
from amberindex.storage_guard import (
    ReadOnlyStorageViolation,
    assert_not_readonly_storage,
    paths_overlap,
)

DEFAULT_TAR_TARGET_MAX_BYTES = 50 * 1024 * 1024 * 1024  # 50 GiB
DEFAULT_SMALL_FILE_THRESHOLD_BYTES = 100 * 1024 * 1024  # 100 MiB
SAFE_BATCH_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def validate_safe_batch_id(batch_id: str) -> str:
    """Validate that `batch_id` is a safe single path segment (no traversal or slashes)."""
    if (
        not batch_id
        or batch_id in {".", ".."}
        or "/" in batch_id
        or "\\" in batch_id
        or ".." in batch_id
        or not SAFE_BATCH_ID_RE.match(batch_id)
    ):
        raise ValueError(f"Invalid unsafe batch_id: {batch_id!r}")
    return batch_id


@dataclass(frozen=True, slots=True)
class PackedMember:
    sha256: str
    rel_path: str
    container_path: str
    data_offset: int
    data_size: int
    mtime: datetime
    mime_type: str
    privacy_tier: PrivacyTier


@dataclass(frozen=True, slots=True)
class PackedBundle:
    bundle_rel_path: str
    bundle_abs_path: Path
    bundle_sha256: str
    bundle_size_bytes: int
    members: tuple[PackedMember, ...]
    tree_summary: str = ""


@dataclass(frozen=True, slots=True)
class StagedLooseFile:
    sha256: str
    rel_path: str
    staged_abs_path: Path
    size_bytes: int
    mtime: datetime
    mime_type: str
    privacy_tier: PrivacyTier


@dataclass(frozen=True, slots=True)
class StagingResult:
    batch_id: str
    pair_id: str
    batch_dir: Path
    bundles: tuple[PackedBundle, ...] = field(default_factory=tuple)
    loose_files: tuple[StagedLooseFile, ...] = field(default_factory=tuple)
    total_bytes: int = 0
    stage1_done: bool = False


class _HashingReader:
    """File-like wrapper that computes SHA-256 and counts bytes read during `tarfile.addfile`."""

    def __init__(self, raw_fh: object) -> None:
        self._raw = raw_fh
        self._hasher = hashlib.sha256()
        self.bytes_read = 0

    def read(self, size: int = -1) -> bytes:
        chunk: bytes = self._raw.read(size)  # type: ignore[attr-defined]
        if chunk:
            self._hasher.update(chunk)
            self.bytes_read += len(chunk)
        return chunk

    @property
    def hexdigest(self) -> str:
        return self._hasher.hexdigest()


class _HashingWriter:
    """File-like writer computing `.tar` SHA-256 in-flight (zero post-write re-read)."""

    def __init__(self, raw_fh: object) -> None:
        self._raw = raw_fh
        self._hasher = hashlib.sha256()
        self.bytes_written = 0

    def write(self, data: bytes | bytearray | memoryview) -> int:
        n: int = self._raw.write(data)  # type: ignore[attr-defined]
        if n:
            self._hasher.update(memoryview(data)[:n])
            self.bytes_written += n
        return n

    def tell(self) -> int:
        return self.bytes_written

    def flush(self) -> None:
        self._raw.flush()  # type: ignore[attr-defined]

    @property
    def hexdigest(self) -> str:
        return self._hasher.hexdigest()


class TarPacker:
    """Packs files into uncompressed PAX `.tar` bundles while recording exact `offset_data`."""

    def __init__(
        self,
        policy: PrivacyPolicy,
        *,
        target_max_bytes: int = DEFAULT_TAR_TARGET_MAX_BYTES,
        chunk_size: int = DEFAULT_CHUNK_BYTES,
    ) -> None:
        if target_max_bytes <= 0:
            raise ValueError("target_max_bytes must be > 0")
        self.policy = policy
        self.target_max_bytes = target_max_bytes
        self.chunk_size = chunk_size

    def pack_files(
        self,
        files: Sequence[tuple[Path, str]],
        *,
        output_dir: Path,
        container_prefix: str = "",
        bundle_stem: str = "bundle",
    ) -> list[PackedBundle]:
        """Pack `(source_abs_path, rel_path)` pairs into one or more uncompressed `.tar` bundles.

        Every member records its exact payload `data_offset` and `data_size` so `ElevatorRestorer`
        can extract any member via `fh.seek(data_offset); fh.read(data_size)` without `tarfile`.
        """
        if not files:
            return []

        output_dir.mkdir(parents=True, exist_ok=True)
        normalized_prefix = container_prefix.strip("/")

        # Partition files into bundle groups respecting `target_max_bytes`.
        groups: list[list[tuple[Path, str, os.stat_result]]] = []
        current_group: list[tuple[Path, str, os.stat_result]] = []
        current_bytes = 0

        for src_path, raw_rel in sorted(files, key=lambda item: normalize_rel_path(item[1])):
            st = src_path.stat()
            rel_path = normalize_rel_path(raw_rel)
            if current_group and current_bytes + st.st_size > self.target_max_bytes:
                groups.append(current_group)
                current_group = []
                current_bytes = 0
            current_group.append((src_path, rel_path, st))
            current_bytes += st.st_size

        if current_group:
            groups.append(current_group)

        bundles: list[PackedBundle] = []
        for idx, group in enumerate(groups, start=1):
            tar_filename = f"{bundle_stem}_{idx:03d}.tar"
            tar_abs_path = output_dir / tar_filename
            container_path = (
                f"{normalized_prefix}/{tar_filename}" if normalized_prefix else tar_filename
            )

            members: list[PackedMember] = []
            safe_tree_lines: list[str] = []
            readme_excerpt = ""

            with (
                tar_abs_path.open("wb") as raw_tar_fh,
                tarfile.open(
                    fileobj=(tar_writer := _HashingWriter(raw_tar_fh)),  # type: ignore[arg-type]
                    mode="w",
                    format=tarfile.PAX_FORMAT,
                ) as tf,
            ):
                for src_path, rel_path, st in group:
                    mime_type = detect_mime_type(src_path)
                    decision = self.policy.classify(rel_path, mime_type=mime_type)

                    ti = tarfile.TarInfo(name=rel_path)
                    ti.size = st.st_size
                    ti.mtime = int(st.st_mtime)
                    ti.mode = st.st_mode & 0o777

                    offset_before = tf.offset
                    with src_path.open("rb") as raw_fh:
                        reader = _HashingReader(raw_fh)
                        tf.addfile(ti, reader)  # type: ignore[arg-type]
                        member_sha = reader.hexdigest
                        # Guard against live file size growth/truncation during tar streaming
                        if reader.bytes_read != ti.size or raw_fh.read(1):
                            raise RuntimeError(
                                f"Source file changed size while packing {src_path!r} "
                                f"(expected {ti.size} bytes, read {reader.bytes_read})"
                            )

                    # CPython's `TarFile.addfile` does not populate `ti.offset_data` in write mode;
                    # compute exact payload byte offset from post-write stream offset minus padded
                    # 512-byte data blocks (handles standard 512B and multi-block PAX headers).
                    padded_data_bytes = (
                        (ti.size + tarfile.BLOCKSIZE - 1) // tarfile.BLOCKSIZE
                    ) * tarfile.BLOCKSIZE
                    data_offset = int(tf.offset - padded_data_bytes)
                    if data_offset <= offset_before:
                        raise RuntimeError(
                            f"Invalid computed tar data_offset={data_offset} "
                            f"(offset_before={offset_before}) for {rel_path!r}"
                        )

                    members.append(
                        PackedMember(
                            sha256=member_sha,
                            rel_path=rel_path,
                            container_path=container_path,
                            data_offset=data_offset,
                            data_size=int(ti.size),
                            mtime=datetime.fromtimestamp(st.st_mtime, tz=UTC),
                            mime_type=mime_type,
                            privacy_tier=decision.tier,
                        )
                    )

                    # Build optional bundle directory tree summary excluding Tier 0 paths
                    if decision.tier > PrivacyTier.TIER0_BLACKLIST:
                        safe_tree_lines.append(rel_path)
                        if (
                            not readme_excerpt
                            and decision.tier == PrivacyTier.TIER2_AI_ALLOWED
                            and Path(rel_path).name.lower().startswith("readme")
                            and st.st_size <= 64 * 1024
                        ):
                            with contextlib.suppress(OSError):
                                readme_excerpt = src_path.read_text(
                                    encoding="utf-8", errors="ignore"
                                )[:2000]

            bundle_sha = tar_writer.hexdigest
            bundle_size = tar_writer.bytes_written

            summary_parts: list[str] = []
            if safe_tree_lines:
                summary_parts.append("Files:\n" + "\n".join(safe_tree_lines[:200]))
            if readme_excerpt:
                summary_parts.append("README:\n" + readme_excerpt)

            bundles.append(
                PackedBundle(
                    bundle_rel_path=container_path,
                    bundle_abs_path=tar_abs_path,
                    bundle_sha256=bundle_sha,
                    bundle_size_bytes=bundle_size,
                    members=tuple(members),
                    tree_summary="\n\n".join(summary_parts),
                )
            )

        return bundles


def _generate_batch_id(store: CatalogStore, now: datetime | None = None) -> str:
    ts = now or datetime.now(UTC)
    date_part = ts.strftime("%Y%m%d")
    seq = 1
    while True:
        candidate = f"BATCH-{date_part}-{seq:03d}"
        if store.get_staging_batch(candidate) is None:
            return candidate
        seq += 1


def stage_path(
    *,
    source_path: str | Path,
    staging_root: str | Path,
    pair_id: str,
    store: CatalogStore,
    policy: PrivacyPolicy,
    pack_small: bool = True,
    small_file_threshold_bytes: int = DEFAULT_SMALL_FILE_THRESHOLD_BYTES,
    tar_target_max_bytes: int = DEFAULT_TAR_TARGET_MAX_BYTES,
    circuit_breaker_flag_file: Path | None = None,
    ignore_circuit_breaker: bool = False,
    stage1_plugins: Sequence[str] = DEFAULT_STAGE1_PLUGINS,
    batch_id: str | None = None,
    rel_base: str | Path | None = None,
    allow_sensitive_on_local: bool = False,
    tika_locality: str = "local",
    remote_tier0_policy: str = "block",
    exclude_dir_names: Sequence[str] = (),
    include_top_dirs: Sequence[str] | None = None,
    readonly_roots: Sequence[tuple[str, Path]] = (),
    artifacts_root: Path | None = None,
) -> StagingResult:
    """Stage a file or directory tree into a new staging batch with optional `.tar` packing.

    Strictly READ-ONLY on `source_path`: files are only hashed and copied into `staging_root`,
    never moved, edited, or deleted from the source storage backend.
    """
    if (
        not ignore_circuit_breaker
        and circuit_breaker_flag_file is not None
        and circuit_breaker_flag_file.exists()
    ):
        raise RuntimeError(
            f"Staging intake is paused by watermark circuit breaker ({circuit_breaker_flag_file}). "
            "Flush pending batches to tape copies A and B before staging more data."
        )

    src = Path(source_path).resolve()
    if not src.exists():
        raise FileNotFoundError(f"Source path does not exist: {src}")

    stg_root = Path(staging_root).resolve()
    # Guard against recursive self-packing AND against writing staging into a read-only source.
    if src == stg_root or stg_root in src.parents:
        raise ValueError(
            f"Refusing to stage source_path ({src}) that lies inside staging_root ({stg_root})."
        )
    if src in stg_root.parents or paths_overlap(stg_root, src):
        raise ReadOnlyStorageViolation(
            f"Refusing to write staging_root ({stg_root}) inside read-only source_path ({src})."
        )
    assert_not_readonly_storage(
        stg_root, readonly_roots=readonly_roots, operation="write staging batch"
    )
    stg_root.mkdir(parents=True, exist_ok=True)

    if store.get_volume("STAGING") is None:
        store.register_volume(
            volume_id="STAGING",
            driver="posix",
            tier="staging",
            status="online",
            meta={"root": str(stg_root)},
        )

    resolved_batch_id = validate_safe_batch_id(batch_id or _generate_batch_id(store))
    batches_root = (stg_root / "batches").resolve()
    raw_batch_dir = stg_root / "batches" / resolved_batch_id
    if raw_batch_dir.is_symlink():
        raise ValueError(f"Refusing symlink staging batch directory: {raw_batch_dir}")
    batch_dir = raw_batch_dir.resolve()
    if not batch_dir.is_relative_to(batches_root) or batch_dir == batches_root:
        raise ValueError(f"Refusing staging batch outside staging batches root: {batch_dir}")
    assert_not_readonly_storage(
        batch_dir, readonly_roots=readonly_roots, operation="write staging batch"
    )
    batch_dir.mkdir(parents=True, exist_ok=True)

    # Collect candidate `(abs_path, rel_path)` pairs.
    # If `rel_base` is provided and `src` is inside or equal to `rel_base`, compute paths
    # relative to `rel_base` so privacy policy rules & tar paths match `NAS-HOT` exactly.
    resolved_base: Path | None = None
    if rel_base is not None:
        base_candidate = Path(rel_base).resolve()
        if src == base_candidate or base_candidate in src.parents:
            resolved_base = base_candidate

    all_files: list[tuple[Path, str]] = []
    if src.is_file():
        rel_path = (
            normalize_rel_path(src.relative_to(resolved_base))
            if resolved_base is not None
            else src.name
        )
        all_files.append((src, rel_path))
    else:
        root_name = src.name
        excluded_names = {"_catalog", *exclude_dir_names}
        allowed_top = set(include_top_dirs) if include_top_dirs is not None else None
        for dirpath, dirnames, filenames in os.walk(src):
            cur_dir = Path(dirpath).resolve()
            # Never recurse into `staging_root` if it lives beneath `src`!
            kept: list[str] = []
            for d in sorted(dirnames):
                if d in excluded_names:
                    continue
                if cur_dir == src and allowed_top is not None and d not in allowed_top:
                    continue
                raw_child = cur_dir / d
                if raw_child.is_symlink():
                    continue
                child = raw_child.resolve()
                if child == stg_root:
                    continue
                kept.append(d)
            dirnames[:] = kept
            if cur_dir == src and allowed_top is not None:
                continue
            for fname in sorted(filenames):
                full = Path(dirpath) / fname
                if full.is_symlink() or not full.is_file():
                    continue
                if resolved_base is not None:
                    rel_path = normalize_rel_path(full.relative_to(resolved_base))
                else:
                    rel_under_src = normalize_rel_path(full.relative_to(src))
                    rel_path = f"{root_name}/{rel_under_src}" if root_name else rel_under_src
                all_files.append((full, rel_path))

    small_files: list[tuple[Path, str]] = []
    large_files: list[tuple[Path, str]] = []
    for full, rel_path in all_files:
        if pack_small and full.stat().st_size <= small_file_threshold_bytes:
            small_files.append((full, rel_path))
        else:
            large_files.append((full, rel_path))

    store.create_staging_batch(
        batch_id=resolved_batch_id,
        pair_id=pair_id,
        total_bytes=0,
        stage1_done=False,
    )

    bundles: list[PackedBundle] = []
    loose_files: list[StagedLooseFile] = []
    total_bytes = 0
    pending_jobs: list[tuple[str, int, str]] = []

    def _register_staged_object(
        *,
        sha256: str,
        size_bytes: int,
        mime_type: str,
        privacy_tier: PrivacyTier,
    ) -> None:
        res = store.upsert_object(
            sha256=sha256,
            size_bytes=size_bytes,
            mime_type=mime_type,
            privacy_tier=privacy_tier,
            purge_existing_tier0=not allow_sensitive_on_local,
        )
        if res.purged_artifact_paths and artifacts_root is not None:
            _unlink_purged_artifacts(
                artifacts_root,
                res.purged_artifact_paths,
                readonly_roots=readonly_roots,
            )
        if res.is_new:
            for plugin_name in select_stage1_plugins_for_object(
                policy=policy,
                privacy_tier=res.effective_tier,
                size_bytes=size_bytes,
                stage1_plugins=stage1_plugins,
                allow_sensitive_on_local=allow_sensitive_on_local,
                tika_locality=tika_locality,
                remote_tier0_policy=remote_tier0_policy,
            ):
                pending_jobs.append((sha256, 1, plugin_name))
        pending_jobs.append((sha256, 3, "projector"))

    # 1. Pack small files into uncompressed `.tar` bundle(s) recording `offset_data`.
    if small_files:
        packer = TarPacker(policy, target_max_bytes=tar_target_max_bytes)
        bundles = packer.pack_files(
            small_files,
            output_dir=batch_dir,
            container_prefix=f"batches/{resolved_batch_id}",
            bundle_stem="bundle",
        )
        for bundle in bundles:
            total_bytes += bundle.bundle_size_bytes
            for member in bundle.members:
                _register_staged_object(
                    sha256=member.sha256,
                    size_bytes=member.data_size,
                    mime_type=member.mime_type,
                    privacy_tier=member.privacy_tier,
                )
                store.upsert_location(
                    sha256=member.sha256,
                    volume_id="STAGING",
                    container_path=member.container_path,
                    rel_path=member.rel_path,
                    data_offset=member.data_offset,
                    data_size=member.data_size,
                    codec="none",
                    mtime=member.mtime,
                    batch_id=resolved_batch_id,
                    state="active",
                )

    # 2. Copy large / unpacked loose files into staging batch directory (single-pass hash!).
    for src_file, rel_path in large_files:
        staged_rel = f"batches/{resolved_batch_id}/loose/{rel_path}"
        dest = stg_root / staged_rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        file_sha, file_size = copy_and_hash(src_file, dest)
        with contextlib.suppress(OSError):
            shutil.copystat(src_file, dest)
        st = dest.stat()
        mime_type = detect_mime_type(dest)
        decision = policy.classify(rel_path, mime_type=mime_type)
        mtime_dt = datetime.fromtimestamp(st.st_mtime, tz=UTC)

        _register_staged_object(
            sha256=file_sha,
            size_bytes=file_size,
            mime_type=mime_type,
            privacy_tier=decision.tier,
        )
        store.upsert_location(
            sha256=file_sha,
            volume_id="STAGING",
            container_path="",
            rel_path=staged_rel,
            data_offset=None,
            data_size=file_size,
            codec="none",
            mtime=mtime_dt,
            batch_id=resolved_batch_id,
            state="active",
        )
        total_bytes += file_size
        loose_files.append(
            StagedLooseFile(
                sha256=file_sha,
                rel_path=staged_rel,
                staged_abs_path=dest,
                size_bytes=file_size,
                mtime=mtime_dt,
                mime_type=mime_type,
                privacy_tier=decision.tier,
            )
        )

    if pending_jobs:
        store.enqueue_jobs_batch(pending_jobs)

    stage1_done = not store.has_incomplete_stage1_jobs_for_batch(resolved_batch_id)
    store.create_staging_batch(
        batch_id=resolved_batch_id,
        pair_id=pair_id,
        total_bytes=total_bytes,
        stage1_done=stage1_done,
    )

    return StagingResult(
        batch_id=resolved_batch_id,
        pair_id=pair_id,
        batch_dir=batch_dir,
        bundles=tuple(bundles),
        loose_files=tuple(loose_files),
        total_bytes=total_bytes,
        stage1_done=stage1_done,
    )
