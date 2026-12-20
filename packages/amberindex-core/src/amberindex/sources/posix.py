"""Generic POSIX/NAS directory `BackupSource` implementation (e.g., `NAS-HOT`)."""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from amberindex.catalog import CatalogStore
from amberindex.config import AmberindexConfig
from amberindex.policy import PrivacyPolicy
from amberindex.scanner import Scanner, ScanStats
from amberindex.sources.base import SourceInspection
from amberindex.storage_guard import collect_readonly_storage_roots

if TYPE_CHECKING:
    from amberindex.packer import StagingResult


def compute_volume_cold_coverage(
    store: CatalogStore, volume_id: str
) -> tuple[int, int, int, int]:
    """Return `(total_tracked, dual_verified, single_verified, hot_only)` via single SQL CTE."""
    return store.get_volume_cold_coverage(volume_id)


class PosixDirectorySource:
    """Read-only POSIX/NAS directory `BackupSource` (default: `nas-hot` -> `NAS-HOT`)."""

    kind: str = "posix"

    def __init__(
        self,
        *,
        name: str,
        volume_id: str,
        root_dir: Path,
        store: CatalogStore,
        config: AmberindexConfig,
        policy: PrivacyPolicy,
        default_pair_id: str = "ARC-001",
        exclude_dir_names: Sequence[str] = (),
        label: str = "",
    ) -> None:
        self.name = name
        self.volume_id = volume_id
        self.root_dir = Path(root_dir)
        self.store = store
        self.config = config
        self.policy = policy
        self.default_pair_id = default_pair_id
        self.exclude_dir_names = tuple(exclude_dir_names)
        self.label = label

    def inspect(self, *, scan_disk: bool = True) -> SourceInspection:
        root = self.root_dir.resolve()
        total_tracked, dual, single, hot_only = compute_volume_cold_coverage(
            self.store, self.volume_id
        )
        if not root.is_dir():
            return SourceInspection(
                name=self.name,
                kind=self.kind,
                volume_id=self.volume_id,
                root_path=root,
                exists=False,
                included_files=0,
                included_bytes=0,
                total_tracked_files=total_tracked,
                dual_copy_verified=dual,
                single_copy_verified=single,
                hot_only_unarchived=hot_only,
                warnings=(f"Source root directory does not exist: {root}",),
            )

        if not scan_disk:
            inc_files, inc_bytes = self.store.get_volume_summary_stats(self.volume_id)
            return SourceInspection(
                name=self.name,
                kind=self.kind,
                volume_id=self.volume_id,
                root_path=root,
                exists=True,
                included_files=inc_files,
                included_bytes=inc_bytes,
                total_tracked_files=total_tracked,
                dual_copy_verified=dual,
                single_copy_verified=single,
                hot_only_unarchived=hot_only,
                extra={"label": self.label} if self.label else {},
            )

        excluded = {"_catalog", *self.exclude_dir_names}
        inc_files = 0
        inc_bytes = 0
        stack: list[Path] = [root]
        while stack:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        try:
                            if entry.is_symlink():
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                if entry.name not in excluded:
                                    stack.append(Path(entry.path))
                            elif entry.is_file(follow_symlinks=False):
                                inc_files += 1
                                inc_bytes += int(entry.stat(follow_symlinks=False).st_size)
                        except OSError:
                            continue
            except OSError:
                continue

        return SourceInspection(
            name=self.name,
            kind=self.kind,
            volume_id=self.volume_id,
            root_path=root,
            exists=True,
            included_files=inc_files,
            included_bytes=inc_bytes,
            total_tracked_files=total_tracked,
            dual_copy_verified=dual,
            single_copy_verified=single,
            hot_only_unarchived=hot_only,
            extra={"label": self.label} if self.label else {},
        )

    def scan(self) -> ScanStats:
        if self.label:
            existing = self.store.get_volume(self.volume_id)
            meta = dict(existing.get("meta") or {}) if existing else {}
            meta["root"] = str(self.root_dir.resolve())
            meta["label"] = self.label
            self.store.register_volume(
                volume_id=self.volume_id,
                driver="posix",
                tier="hot",
                status="online",
                meta=meta,
            )
        priv = self.config.privacy
        scanner = Scanner(
            self.store,
            self.policy,
            artifacts_root=self.config.paths.artifacts_root,
            chunk_size=self.config.worker.scanner_chunk_bytes,
            allow_sensitive_on_local=priv.allow_sensitive_on_local,
            tika_locality=self.config.tika.locality,
            remote_tier0_policy=priv.remote_tier0_policy,
            readonly_roots=collect_readonly_storage_roots(self.config),
            hash_workers=self.config.worker.scanner_hash_workers,
        )
        return scanner.scan_volume(
            volume_id=self.volume_id,
            root_dir=self.root_dir,
            tier="hot",
            exclude_dir_names=self.exclude_dir_names,
        )

    def sync_metadata(self) -> dict[str, Any]:
        return {"source": self.name, "supported": False, "synced": 0}

    def stage_backup(
        self,
        *,
        pair_id: str | None = None,
        pack_small: bool = True,
    ) -> StagingResult:
        try:
            from amberindex.packer import stage_path
        except ModuleNotFoundError as exc:
            raise RuntimeError(
                "Staging cold archive batches requires the `amberindex-archiver` package."
            ) from exc
        cfg = self.config
        return stage_path(
            source_path=self.root_dir,
            staging_root=cfg.paths.staging_root,
            pair_id=pair_id or self.default_pair_id,
            store=self.store,
            policy=self.policy,
            pack_small=pack_small,
            small_file_threshold_bytes=cfg.tape.small_file_threshold_mb * 1024 * 1024,
            tar_target_max_bytes=cfg.tape.tar_target_max_gb * 1024 * 1024 * 1024,
            circuit_breaker_flag_file=cfg.paths.circuit_breaker_flag_file,
            rel_base=self.root_dir,
            allow_sensitive_on_local=cfg.privacy.allow_sensitive_on_local,
            tika_locality=cfg.tika.locality,
            remote_tier0_policy=cfg.privacy.remote_tier0_policy,
            exclude_dir_names=self.exclude_dir_names,
            readonly_roots=collect_readonly_storage_roots(cfg),
        )
