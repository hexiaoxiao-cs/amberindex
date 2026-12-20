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

DEFAULT_CHUNK_BYTES = 4 * 1024 * 1024  # 4 MiB
DEFAULT_STAGE1_PLUGINS: tuple[str, ...] = ("exiftool", "tika", "proxy")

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


def compute_sha256(file_path: Path, *, chunk_size: int = DEFAULT_CHUNK_BYTES) -> str:
    """Compute SHA-256 hex digest using bounded streaming reads."""
    digest = hashlib.sha256()
    with file_path.open("rb") as fh:
        while chunk := fh.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def detect_mime_type(file_path: Path) -> str:
    """Detect MIME type via extension lookup with lightweight magic-byte fallback."""
    guessed, _ = mimetypes.guess_type(file_path.name)
    if guessed:
        return guessed

    try:
        with file_path.open("rb") as fh:
            head = fh.read(512)
    except OSError:
        return "application/octet-stream"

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
        except OSError:
            pass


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

    def _enqueue_stage1_for_object(
        self,
        *,
        sha256: str,
        privacy_tier: PrivacyTier,
        size_bytes: int,
    ) -> int:
        if privacy_tier == PrivacyTier.TIER0_BLACKLIST and not self.allow_sensitive_on_local:
            return 0

        enqueued = 0
        rt0 = (
            "desensitize_text_only"
            if self.remote_tier0_policy == "desensitize_text_only"
            else "block"
        )
        for plugin_name in self.stage1_plugins:
            if self.registry is not None and self.config is not None:
                ep_loc = self.registry.plugin_locality(plugin_name, self.config)
            elif plugin_name == "tika":
                ep_loc = "remote" if self.tika_locality == "remote" else "local"
            else:
                ep_loc = "local"

            decision = self.policy.evaluate_endpoint(
                privacy_tier,
                locality=ep_loc,
                allow_sensitive_on_local=self.allow_sensitive_on_local,
                remote_tier0_policy=rt0,
            )
            if not decision.allowed:
                continue
            if plugin_name == "tika":
                max_bytes = (
                    self.policy.config.tier2_ai_allowlist.max_file_size_mb_for_tika * 1024 * 1024
                )
                if max_bytes > 0 and size_bytes > max_bytes:
                    continue
            job_id = self.store.enqueue_job(sha256=sha256, stage=1, plugin_name=plugin_name)
            if job_id is not None:
                enqueued += 1
        return enqueued

    @staticmethod
    def _iter_scandir_files(
        root: Path,
        *,
        excluded_names: set[str],
        allowed_top: set[str] | None,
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
                    if name in excluded_names:
                        continue
                    if is_root and allowed_top is not None and name not in allowed_top:
                        continue
                    child_rel = f"{rel_prefix}/{name}" if rel_prefix else name
                    subdirs.append((Path(entry.path), child_rel))
                    continue
                if is_root and allowed_top is not None:
                    # Only traverse selected top-level directories (skip loose root files)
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

    def _hash_one_file(self, full_path: Path) -> tuple[str, str]:
        """Compute streaming SHA-256 + MIME type (releases Python GIL during I/O & OpenSSL)."""
        sha256 = compute_sha256(full_path, chunk_size=self.chunk_size)
        mime_type = detect_mime_type(full_path)
        return sha256, mime_type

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
        empty_mount_guard_threshold: int = 10,
        allow_empty_wipe: bool = False,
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
        stat_cache_map = self.store.get_stat_cache_map(volume_id)
        previous_paths = set(stat_cache_map.keys())
        cached_objects = self.store.get_objects_bulk(
            list({str(row["sha256"]) for row in stat_cache_map.values()})
        )

        seen_paths: set[str] = set()
        excluded_names = {"_catalog", *exclude_dir_names}
        allowed_top = set(include_top_dirs) if include_top_dirs is not None else None
        purge_existing = not self.allow_sensitive_on_local
        to_hash: list[tuple[Path, str, os.stat_result, dict[str, Any] | None]] = []

        for full_path, rel_path, st in self._iter_scandir_files(
            root, excluded_names=excluded_names, allowed_top=allowed_top
        ):
            seen_paths.add(rel_path)
            stats.scanned_files += 1
            cached = stat_cache_map.get(rel_path)

            if (
                cached is not None
                and int(cached["inode"]) == int(st.st_ino)
                and int(cached["size_bytes"]) == int(st.st_size)
                and int(cached["mtime_ns"]) == int(st.st_mtime_ns)
            ):
                stats.cache_hits += 1
                sha256 = str(cached["sha256"])
                obj = cached_objects.get(sha256)
                mime_type = str(obj["mime_type"]) if obj else detect_mime_type(full_path)
                decision = self.policy.classify(rel_path, mime_type=mime_type)
                if decision.tier == PrivacyTier.TIER0_BLACKLIST:
                    stats.tier0_files += 1
                # Zero-SQL fast path: skip DB write if object already exists at <= tier
                needs_tier_update = (
                    obj is None
                    or int(decision.tier) < int(obj["privacy_tier"])
                    or (decision.tier == PrivacyTier.TIER0_BLACKLIST and purge_existing)
                )
                if needs_tier_update:
                    upsert_res = self.store.upsert_object(
                        sha256=sha256,
                        size_bytes=int(st.st_size),
                        mime_type=mime_type,
                        privacy_tier=decision.tier,
                        purge_existing_tier0=purge_existing,
                    )
                    if obj is not None:
                        obj["privacy_tier"] = int(upsert_res.effective_tier)
                    if upsert_res.downgraded_to_tier0:
                        stats.tier0_downgrades += 1
                        _unlink_purged_artifacts(
                            self.artifacts_root,
                            upsert_res.purged_artifact_paths,
                            readonly_roots=self.readonly_roots + ((volume_id, root),),
                        )
                        self.store.enqueue_job(sha256=sha256, stage=3, plugin_name="projector")
                continue

            to_hash.append((full_path, rel_path, st, cached))

        # Compute streaming SHA-256 + MIME for new/modified/moved files (parallel when >1 file)
        if len(to_hash) > 1 and self.hash_workers > 1:
            workers = min(self.hash_workers, len(to_hash))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                hashed_results = list(
                    pool.map(lambda item: self._hash_one_file(item[0]), to_hash)
                )
        else:
            hashed_results = [self._hash_one_file(item[0]) for item in to_hash]

        for (_full_path, rel_path, st, cached), (sha256, mime_type) in zip(
            to_hash, hashed_results, strict=True
        ):
            mtime_dt = datetime.fromtimestamp(st.st_mtime, tz=UTC)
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
                inode=int(st.st_ino),
                size_bytes=int(st.st_size),
                mtime_ns=int(st.st_mtime_ns),
                sha256=sha256,
            )

            if upsert_res.is_new:
                stats.new_objects += 1
                stats.enqueued_stage1_jobs += self._enqueue_stage1_for_object(
                    sha256=sha256,
                    privacy_tier=upsert_res.effective_tier,
                    size_bytes=int(st.st_size),
                )
                self.store.enqueue_job(sha256=sha256, stage=3, plugin_name="projector")
            else:
                # Existing content moved/renamed/duplicated: ZERO Stage 1/2 re-extraction!
                stats.reused_objects += 1
                self.store.enqueue_job(sha256=sha256, stage=3, plugin_name="projector")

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
            for missing_rel_path in sorted(previous_paths - seen_paths):
                self.store.mark_location_state(
                    volume_id=volume_id,
                    rel_path=missing_rel_path,
                    container_path="",
                    state="deleted",
                )
                self.store.delete_stat_cache(volume_id, missing_rel_path)
                stats.vanished_files += 1

        return stats
