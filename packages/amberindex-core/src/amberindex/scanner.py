"""Incremental content-addressed scanner (`stat_cache` + streaming SHA-256) for NAS-HOT & Staging.

Enforces:
- Invariant 2 (Zero Random Reads on Tape): refuses to scan cold/LTFS volumes.
- Invariant 5 (Default-Deny Privacy): Tier 0 objects never enqueue Stage 1 or Stage 2 jobs;
  if an existing sha256 appears at a Tier 0 path, purges derived artifacts & enrichments.
- Rename/Move zero-recompute: existing sha256 updates `locations` + `stat_cache` without
  re-enqueueing Stage 1 or Stage 2 jobs.
- Modification versioning: changed file content creates a new sha256 while preserving all
  cold tape locations of the prior version.
"""

from __future__ import annotations

import hashlib
import logging
import mimetypes
import os
from collections.abc import Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from amberindex.catalog import CatalogStore
from amberindex.policy import PrivacyPolicy, PrivacyTier, normalize_rel_path

if TYPE_CHECKING:
    from amberindex.config import AmberindexConfig
    from amberindex.plugins.base import PluginRegistry

logger = logging.getLogger(__name__)

DEFAULT_CHUNK_BYTES = 4 * 1024 * 1024  # 4 MiB
DEFAULT_STAGE1_PLUGINS: tuple[str, ...] = ("exiftool", "tika", "proxy")

# OS / NAS / SMB / Syncthing transient metadata & recycle artifacts skipped by default during scans
DEFAULT_EXCLUDED_DIR_NAMES: frozenset[str] = frozenset(
    {
        "@eaDir",
        "#recycle",
        "@Recycle",
        ".Spotlight-V100",
        ".Trashes",
        ".fseventsd",
        ".stfolder",
        ".stversions",
        "@SynologyCloudSync",
    }
)
DEFAULT_EXCLUDED_DIR_PREFIXES: tuple[str, ...] = (".stfolder.",)
DEFAULT_EXCLUDED_FILE_NAMES: frozenset[str] = frozenset(
    {
        ".DS_Store",
        "Thumbs.db",
        "desktop.ini",
        ".stignore",
    }
)
DEFAULT_EXCLUDED_FILE_PREFIXES: tuple[str, ...] = ("._", ".smbdelete", ".sync-conflict-")

_EXTRA_EXTENSION_MIMES: dict[str, str] = {
    ".arw": "image/x-sony-arw",
    ".cr2": "image/x-canon-cr2",
    ".cr3": "image/x-canon-cr3",
    ".dng": "image/x-adobe-dng",
    ".nef": "image/x-nikon-nef",
    ".nrw": "image/x-nikon-nrw",
    ".orf": "image/x-olympus-orf",
    ".pef": "image/x-pentax-pef",
    ".raf": "image/x-fuji-raf",
    ".rw2": "image/x-panasonic-rw2",
    ".heic": "image/heic",
    ".heif": "image/heif",
    ".avif": "image/avif",
    ".webp": "image/webp",
}

_MAGIC_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
    (b"%PDF-", "application/pdf"),
    (b"PK\x03\x04", "application/zip"),
    (b"\x1f\x8b", "application/gzip"),
    (b"\x7fELF", "application/x-executable"),
    (b"\xcf\xfa\xed\xfe", "application/x-executable"),
    (b"\xfe\xed\xfa\xcf", "application/x-executable"),
)


_INT64_MIN = -(1 << 63)
_INT64_MAX = (1 << 63) - 1
_UINT64_MOD = 1 << 64


def normalize_stat_int64(value: int) -> int:
    """Map POSIX/SMB3 unsigned 64-bit inodes or extreme timestamps safely to signed PG BIGINT.

    Normal signed 64-bit integers pass through unchanged; unsigned 64-bit SMB3 `serverino`
    values `[2^63, 2^64-1]` map bijectively via two's-complement wrap (`value - 2^64`), and
    corrupt timestamps outside `[1677, 2262]` clamp safely into `[-2^63, 2^63-1]`.
    """
    if _INT64_MIN <= value <= _INT64_MAX:
        return value
    if 0 <= value < _UINT64_MOD:
        return value - _UINT64_MOD
    return max(_INT64_MIN, min(_INT64_MAX, value))


def _safe_mtime_datetime(st_mtime: float) -> datetime:
    """Convert `st_mtime` to UTC datetime resiliently against corrupt SMB/EXIF timestamps."""
    try:
        return datetime.fromtimestamp(st_mtime, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return datetime(1970, 1, 1, tzinfo=UTC)


def compute_sha256(file_path: Path, *, chunk_size: int = DEFAULT_CHUNK_BYTES) -> str:
    """Compute SHA-256 hex digest using bounded streaming reads."""
    digest = hashlib.sha256()
    with file_path.open("rb") as fh:
        while chunk := fh.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def _detect_mime_from_name_and_head(file_name: str, head: bytes) -> str:
    """Detect MIME type from filename extension with lightweight magic-byte fallback."""
    ext = Path(file_name).suffix.lower()
    if ext in _EXTRA_EXTENSION_MIMES:
        return _EXTRA_EXTENSION_MIMES[ext]
    guessed, _ = mimetypes.guess_type(file_name)
    if guessed:
        return guessed
    if not head:
        return "application/octet-stream"
    if head.startswith(b"RIFF") and len(head) >= 12 and head[8:12] == b"WEBP":
        return "image/webp"
    if len(head) >= 12 and head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand in {b"heic", b"heix", b"mif1", b"msf1"}:
            return "image/heic"
        return "video/mp4"
    for sig, mime in _MAGIC_SIGNATURES:
        if head.startswith(sig):
            return mime
    if b"\x00" not in head:
        try:
            head.decode("utf-8")
            return "text/plain"
        except UnicodeDecodeError:
            pass
    return "application/octet-stream"


def compute_sha256_and_mime(
    file_path: Path, *, chunk_size: int = DEFAULT_CHUNK_BYTES
) -> tuple[str, str]:
    """Compute SHA-256 + MIME type in a SINGLE `open()` syscall (zero double-open on NFS/SMB)."""
    digest = hashlib.sha256()
    head = b""
    with file_path.open("rb") as fh:
        while chunk := fh.read(chunk_size):
            if not head:
                head = chunk[:512]
            digest.update(chunk)
    return digest.hexdigest(), _detect_mime_from_name_and_head(file_path.name, head)


def detect_mime_type(file_path: Path) -> str:
    """Detect MIME type via extension lookup with lightweight magic-byte fallback."""
    ext = file_path.suffix.lower()
    if ext in _EXTRA_EXTENSION_MIMES:
        return _EXTRA_EXTENSION_MIMES[ext]
    guessed, _ = mimetypes.guess_type(file_path.name)
    if guessed:
        return guessed
    try:
        with file_path.open("rb") as fh:
            head = fh.read(512)
    except OSError:
        return "application/octet-stream"
    return _detect_mime_from_name_and_head(file_path.name, head)


def select_stage1_plugins_for_object(
    policy: PrivacyPolicy,
    *,
    privacy_tier: PrivacyTier,
    size_bytes: int,
    mime_type: str | None = None,
    stage1_plugins: Sequence[str] = DEFAULT_STAGE1_PLUGINS,
    allow_sensitive_on_local: bool = False,
    tika_locality: str = "local",
    remote_tier0_policy: str = "block",
    registry: PluginRegistry | None = None,
    config: AmberindexConfig | None = None,
) -> list[str]:
    """Return allowed Stage 1 plugin names for an object under locality, MIME & size guards."""
    from amberindex.plugins.base import mime_matches

    if privacy_tier == PrivacyTier.TIER0_BLACKLIST and not allow_sensitive_on_local:
        return []
    rt0 = (
        "desensitize_text_only"
        if remote_tier0_policy == "desensitize_text_only"
        else "block"
    )
    max_tika_bytes = policy.config.tier2_ai_allowlist.max_file_size_mb_for_tika * 1024 * 1024
    allowed: list[str] = []
    for plugin_name in stage1_plugins:
        if registry is not None:
            try:
                plugin = registry.get(plugin_name)
            except KeyError:
                plugin = None
            if (
                plugin is not None
                and mime_type
                and not mime_matches(mime_type, plugin.mime_prefixes)
            ):
                continue
        if registry is not None and config is not None:
            ep_loc = registry.plugin_locality(plugin_name, config)
        elif plugin_name == "tika":
            ep_loc = "remote" if tika_locality == "remote" else "local"
        else:
            ep_loc = "local"
        decision = policy.evaluate_endpoint(
            privacy_tier,
            locality=ep_loc,
            allow_sensitive_on_local=allow_sensitive_on_local,
            remote_tier0_policy=rt0,
        )
        if not decision.allowed:
            continue
        if plugin_name == "tika" and max_tika_bytes > 0 and size_bytes > max_tika_bytes:
            continue
        allowed.append(plugin_name)
    return allowed


@dataclass(slots=True)
class ScanStats:
    volume_id: str
    scanned_files: int = 0
    cache_hits: int = 0
    hashed_files: int = 0
    new_objects: int = 0
    reused_objects: int = 0
    modified_files: int = 0
    vanished_files: int = 0
    tier0_files: int = 0
    tier0_downgrades: int = 0
    skipped_oversized: int = 0
    enqueued_stage1_jobs: int = 0


def _unlink_purged_artifacts(
    artifacts_root: Path | None,
    rel_paths: Sequence[str],
    *,
    readonly_roots: Sequence[tuple[str, Path]] = (),
) -> None:
    if artifacts_root is None:
        return
    if readonly_roots:
        from amberindex.storage_guard import assert_not_readonly_storage

        assert_not_readonly_storage(
            artifacts_root, readonly_roots=readonly_roots, operation="purge derived artifacts"
        )
    resolved_root = artifacts_root.resolve()
    for rel_path in rel_paths:
        raw_target = resolved_root / rel_path
        if raw_target.is_symlink():
            continue
        try:
            resolved_target = raw_target.resolve()
            if (
                not resolved_target.is_relative_to(resolved_root)
                or resolved_target == resolved_root
            ):
                continue
            if resolved_target.is_file():
                resolved_target.unlink()
        except OSError as exc:
            logger.warning(
                "Failed to unlink purged Tier 0 artifact %s (%s: %s)",
                raw_target,
                type(exc).__name__,
                exc,
            )


class Scanner:
    """Incremental file scanner backing `NAS-HOT` and `STAGING` volumes."""

    def __init__(
        self,
        store: CatalogStore,
        policy: PrivacyPolicy,
        *,
        artifacts_root: Path | None = None,
        chunk_size: int = DEFAULT_CHUNK_BYTES,
        stage1_plugins: Sequence[str] = DEFAULT_STAGE1_PLUGINS,
        allow_sensitive_on_local: bool = False,
        tika_locality: str = "local",
        remote_tier0_policy: str = "block",
        registry: PluginRegistry | None = None,
        config: AmberindexConfig | None = None,
        readonly_roots: Sequence[tuple[str, Path]] = (),
        hash_workers: int = 4,
    ) -> None:
        self.store = store
        self.policy = policy
        self.artifacts_root = artifacts_root
        self.chunk_size = chunk_size
        self.registry = registry
        self.config = config
        self.readonly_roots = tuple(readonly_roots)
        self.hash_workers = max(1, int(hash_workers))
        self.stage1_plugins = (
            tuple(registry.names_for_stage(1)) if registry is not None else tuple(stage1_plugins)
        )
        self.allow_sensitive_on_local = allow_sensitive_on_local
        self.tika_locality = tika_locality
        self.remote_tier0_policy = remote_tier0_policy

    @staticmethod
    def _iter_scandir_files(
        root: Path,
        *,
        excluded_names: set[str],
        allowed_top: set[str] | None,
        skip_os_junk: bool = True,
    ) -> Iterator[tuple[Path, str, os.stat_result]]:
        """Fast recursive `os.scandir()` traversal avoiding redundant `stat()` syscalls."""

        def _walk_dir(current: Path, rel_prefix: str, is_root: bool) -> Iterator[
            tuple[Path, str, os.stat_result]
        ]:
            try:
                entries = sorted(os.scandir(current), key=lambda e: e.name)
            except OSError:
                return
            subdirs: list[tuple[Path, str]] = []
            for entry in entries:
                if entry.is_symlink():
                    continue
                name = entry.name
                try:
                    is_dir = entry.is_dir(follow_symlinks=False)
                except OSError:
                    continue
                if is_dir:
                    if name in excluded_names or (
                        skip_os_junk and name.startswith(DEFAULT_EXCLUDED_DIR_PREFIXES)
                    ):
                        continue
                    if is_root and allowed_top is not None and name not in allowed_top:
                        continue
                    child_rel = f"{rel_prefix}/{name}" if rel_prefix else name
                    subdirs.append((Path(entry.path), child_rel))
                    continue
                if is_root and allowed_top is not None:
                    # Only traverse selected top-level directories (skip loose root files)
                    continue
                if skip_os_junk and (
                    name in DEFAULT_EXCLUDED_FILE_NAMES
                    or name.startswith(DEFAULT_EXCLUDED_FILE_PREFIXES)
                ):
                    continue
                try:
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                rel_path = normalize_rel_path(f"{rel_prefix}/{name}" if rel_prefix else name)
                yield Path(entry.path), rel_path, st

            for sub_path, sub_rel in subdirs:
                yield from _walk_dir(sub_path, sub_rel, False)

        yield from _walk_dir(root, "", True)

    def _hash_one_file(self, full_path: Path) -> tuple[str, str] | None:
        """Compute streaming SHA-256 + MIME in one open(); returns None if file vanished."""
        try:
            return compute_sha256_and_mime(full_path, chunk_size=self.chunk_size)
        except OSError as exc:
            logger.warning(
                "Skipping unreadable/vanished file during scan: %s (%s: %s)",
                full_path,
                type(exc).__name__,
                exc,
            )
            return None

    def _flush_hash_chunk(
        self,
        chunk: list[tuple[Path, str, os.stat_result, dict[str, Any] | None]],
        *,
        volume_id: str,
        root: Path,
        batch_id: str | None,
        purge_existing: bool,
        stats: ScanStats,
        pool: ThreadPoolExecutor | None,
        seen_paths: set[str],
    ) -> None:
        if not chunk:
            return
        if pool is not None and len(chunk) > 1:
            hashed_results = list(pool.map(lambda item: self._hash_one_file(item[0]), chunk))
        else:
            hashed_results = [self._hash_one_file(item[0]) for item in chunk]

        jobs_to_enqueue: list[tuple[str, int, str]] = []
        for (_full_path, rel_path, st, cached), hashed in zip(
            chunk, hashed_results, strict=True
        ):
            if hashed is None:
                seen_paths.discard(rel_path)
                continue
            sha256, mime_type = hashed
            mtime_dt = _safe_mtime_datetime(st.st_mtime)
            norm_ino = normalize_stat_int64(int(st.st_ino))
            norm_mtime_ns = normalize_stat_int64(int(st.st_mtime_ns))
            stats.hashed_files += 1
            decision = self.policy.classify(rel_path, mime_type=mime_type)
            if decision.tier == PrivacyTier.TIER0_BLACKLIST:
                stats.tier0_files += 1

            if cached is not None and str(cached["sha256"]) != sha256:
                stats.modified_files += 1

            upsert_res = self.store.upsert_object(
                sha256=sha256,
                size_bytes=int(st.st_size),
                mime_type=mime_type,
                privacy_tier=decision.tier,
                purge_existing_tier0=purge_existing,
            )
            if upsert_res.downgraded_to_tier0:
                stats.tier0_downgrades += 1
            if upsert_res.purged_artifact_paths:
                _unlink_purged_artifacts(
                    self.artifacts_root,
                    upsert_res.purged_artifact_paths,
                    readonly_roots=self.readonly_roots + ((volume_id, root),),
                )

            self.store.upsert_location(
                sha256=sha256,
                volume_id=volume_id,
                rel_path=rel_path,
                container_path="",
                data_offset=None,
                data_size=int(st.st_size),
                codec="none",
                mtime=mtime_dt,
                batch_id=batch_id,
                state="active",
            )
            self.store.upsert_stat_cache(
                volume_id=volume_id,
                rel_path=rel_path,
                inode=norm_ino,
                size_bytes=int(st.st_size),
                mtime_ns=norm_mtime_ns,
                sha256=sha256,
            )

            if upsert_res.is_new:
                stats.new_objects += 1
                stage1_plugins = select_stage1_plugins_for_object(
                    self.policy,
                    privacy_tier=upsert_res.effective_tier,
                    size_bytes=int(st.st_size),
                    mime_type=mime_type,
                    stage1_plugins=self.stage1_plugins,
                    allow_sensitive_on_local=self.allow_sensitive_on_local,
                    tika_locality=self.tika_locality,
                    remote_tier0_policy=self.remote_tier0_policy,
                    registry=self.registry,
                    config=self.config,
                )
                for pname in stage1_plugins:
                    jobs_to_enqueue.append((sha256, 1, pname))
                    stats.enqueued_stage1_jobs += 1
                jobs_to_enqueue.append((sha256, 3, "projector"))
            else:
                stats.reused_objects += 1
                jobs_to_enqueue.append((sha256, 3, "projector"))

        if jobs_to_enqueue:
            self.store.enqueue_jobs_batch(jobs_to_enqueue)

    def scan_volume(
        self,
        *,
        volume_id: str,
        root_dir: str | Path,
        tier: str = "hot",
        batch_id: str | None = None,
        mark_missing_deleted: bool = True,
        exclude_dir_names: Sequence[str] = (),
        include_top_dirs: Sequence[str] | None = None,
        skip_os_junk: bool = True,
        empty_mount_guard_threshold: int = 10,
        allow_empty_wipe: bool = False,
        max_file_bytes: int | None = None,
    ) -> ScanStats:
        """Walk `root_dir`, update `objects`/`locations`/`stat_cache`, and enqueue Stage 1 jobs.

        Performance-tuned for large NAS mounts:
        - Preloads the volume's entire `stat_cache` and known object tiers in 2 bulk SQL queries
          so unchanged cache-hit files execute ZERO per-file SQL queries.
        - Uses recursive `os.scandir()` to avoid duplicate `stat()` calls over NFS/SMB.
        - Hashes new/modified files concurrently via `ThreadPoolExecutor` (GIL-free OpenSSL C).
        """
        if tier == "cold":
            raise ValueError(
                "Invariant 2 violation: Scanner MUST NOT scan cold/LTFS tape volumes. "
                "Scan only online disk volumes (`hot` or `staging`)."
            )

        existing_vol = self.store.get_volume(volume_id)
        if existing_vol is not None and (
            existing_vol["driver"] == "ltfs" or existing_vol["tier"] == "cold"
        ):
            raise ValueError(
                f"Invariant 2 violation: Volume {volume_id!r} is a cold/LTFS tape volume."
            )

        root = Path(root_dir).resolve()
        if not root.is_dir():
            raise FileNotFoundError(f"Scan root directory does not exist: {root}")

        if existing_vol is None:
            self.store.register_volume(
                volume_id=volume_id,
                driver="posix",
                tier=tier,
                status="online",
                meta={"root": str(root)},
            )

        stats = ScanStats(volume_id=volume_id)
        # Single SQL JOIN preload avoids unbounded `ANY(%s)` array on 1M+ file volumes
        stat_cache_map = self.store.get_stat_cache_with_objects(volume_id)
        previous_paths = set(stat_cache_map.keys())

        seen_paths: set[str] = set()
        excluded_names = {"_catalog", *exclude_dir_names}
        if skip_os_junk:
            excluded_names.update(DEFAULT_EXCLUDED_DIR_NAMES)
        allowed_top = (
            {d.strip("/") for d in include_top_dirs if d.strip("/")}
            if include_top_dirs is not None
            else None
        )
        if allowed_top is not None:
            top_prefixes = tuple(f"{d}/" for d in allowed_top)
            previous_paths = {p for p in previous_paths if p.startswith(top_prefixes)}
        purge_existing = not self.allow_sensitive_on_local
        pending_chunk: list[tuple[Path, str, os.stat_result, dict[str, Any] | None]] = []
        chunk_limit = 256

        pool = (
            ThreadPoolExecutor(max_workers=self.hash_workers) if self.hash_workers > 1 else None
        )
        try:
            for full_path, rel_path, st in self._iter_scandir_files(
                root,
                excluded_names=excluded_names,
                allowed_top=allowed_top,
                skip_os_junk=skip_os_junk,
            ):
                seen_paths.add(rel_path)
                if max_file_bytes is not None and int(st.st_size) > max_file_bytes:
                    stats.skipped_oversized += 1
                    logger.info(
                        "Skipping oversized file (> %d bytes): %s (%d bytes)",
                        max_file_bytes,
                        rel_path,
                        int(st.st_size),
                    )
                    continue
                stats.scanned_files += 1
                cached = stat_cache_map.get(rel_path)

                if (
                    cached is not None
                    and int(cached["inode"]) == normalize_stat_int64(int(st.st_ino))
                    and int(cached["size_bytes"]) == int(st.st_size)
                    and int(cached["mtime_ns"]) == normalize_stat_int64(int(st.st_mtime_ns))
                ):
                    stats.cache_hits += 1
                    sha256 = str(cached["sha256"])
                    cached_mime = cached.get("mime_type")
                    cached_tier = cached.get("privacy_tier")
                    mime_type = str(cached_mime) if cached_mime else detect_mime_type(full_path)
                    decision = self.policy.classify(rel_path, mime_type=mime_type)
                    if decision.tier == PrivacyTier.TIER0_BLACKLIST:
                        stats.tier0_files += 1
                    has_derived = bool(cached.get("has_derived_data", True))
                    needs_tier_update = (
                        cached_tier is None
                        or int(decision.tier) < int(cached_tier)
                        or (
                            decision.tier == PrivacyTier.TIER0_BLACKLIST
                            and purge_existing
                            and has_derived
                        )
                    )
                    if needs_tier_update:
                        upsert_res = self.store.upsert_object(
                            sha256=sha256,
                            size_bytes=int(st.st_size),
                            mime_type=mime_type,
                            privacy_tier=decision.tier,
                            purge_existing_tier0=purge_existing,
                        )
                        cached["privacy_tier"] = int(upsert_res.effective_tier)
                        if upsert_res.downgraded_to_tier0:
                            stats.tier0_downgrades += 1
                        if upsert_res.purged_artifact_paths:
                            _unlink_purged_artifacts(
                                self.artifacts_root,
                                upsert_res.purged_artifact_paths,
                                readonly_roots=self.readonly_roots + ((volume_id, root),),
                            )
                        if (
                            upsert_res.downgraded_to_tier0
                            or upsert_res.purged_artifact_paths
                            or (
                                decision.tier == PrivacyTier.TIER0_BLACKLIST
                                and purge_existing
                                and has_derived
                            )
                        ):
                            cached["has_derived_data"] = False
                            self.store.enqueue_job(sha256=sha256, stage=3, plugin_name="projector")
                    continue

                pending_chunk.append((full_path, rel_path, st, cached))
                if len(pending_chunk) >= chunk_limit:
                    self._flush_hash_chunk(
                        pending_chunk,
                        volume_id=volume_id,
                        root=root,
                        batch_id=batch_id,
                        purge_existing=purge_existing,
                        stats=stats,
                        pool=pool,
                        seen_paths=seen_paths,
                    )
                    pending_chunk.clear()

            if pending_chunk:
                self._flush_hash_chunk(
                    pending_chunk,
                    volume_id=volume_id,
                    root=root,
                    batch_id=batch_id,
                    purge_existing=purge_existing,
                    stats=stats,
                    pool=pool,
                    seen_paths=seen_paths,
                )
        finally:
            if pool is not None:
                pool.shutdown(wait=True)

        if mark_missing_deleted:
            # Disconnected NFS/SMB mount safeguard: if a populated volume suddenly appears
            # completely empty (0 files found while >= threshold existed), refuse to bulk-delete
            # locations & stat_cache so a dropped mount never wipes the catalog!
            if (
                not allow_empty_wipe
                and not seen_paths
                and len(previous_paths) >= empty_mount_guard_threshold
            ):
                raise RuntimeError(
                    f"Empty-mount safeguard triggered for volume {volume_id!r} ({root}): "
                    f"found 0 files while {len(previous_paths)} cached paths exist. "
                    "Verify the NAS/NFS/SMB mount is online before retrying "
                    "(or pass allow_empty_wipe=True if deletion was intentional)."
                )
            vanished_projector_jobs: list[tuple[str, int, str]] = []
            for missing_rel_path in sorted(previous_paths - seen_paths):
                self.store.mark_location_state(
                    volume_id=volume_id,
                    rel_path=missing_rel_path,
                    container_path="",
                    state="deleted",
                )
                self.store.delete_stat_cache(volume_id, missing_rel_path)
                missing_row = stat_cache_map.get(missing_rel_path)
                if missing_row is not None and missing_row.get("sha256"):
                    vanished_projector_jobs.append((str(missing_row["sha256"]), 3, "projector"))
                stats.vanished_files += 1
            if vanished_projector_jobs:
                self.store.enqueue_jobs_batch(vanished_projector_jobs)

        return stats
