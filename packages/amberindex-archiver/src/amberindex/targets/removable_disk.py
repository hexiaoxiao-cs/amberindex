"""Offline removable disk / cold HDD `ArchiveTarget` (USB/SATA dock, ZFS cold pool, remote NAS).

Enables true media-agnostic 3-2-1 archiving: e.g., Copy A on LTO-9 tape (`ARC-001A`) + Copy B
on an offline cold HDD (`DISK-001B`), or dual offline disks (`DISK-001A` + `DISK-001B`), sharing
the exact same Dual-Copy Eviction Lock, self-healing `_catalog/` manifest, and O(1) seek restore.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from amberindex.catalog import CatalogStore
from amberindex.config import AmberindexConfig
from amberindex.notify import Notifier
from amberindex.storage_guard import (
    ReadOnlyStorageViolation,
    assert_not_readonly_storage,
    paths_overlap,
)
from amberindex.tape.driver import DiskUsage, get_filesystem_usage
from amberindex.tape.manifest import export_tape_manifest
from amberindex.tape.watermark import EvictionEngine
from amberindex.targets.base import TargetFlushResult, write_and_verify_batch_to_directory

VOLUME_MARKER_FILENAME = ".amberindex_volume.json"
_BENIGN_EMPTY_DISK_ENTRIES = frozenset(
    {"lost+found", "System Volume Information", "$RECYCLE.BIN", ".DS_Store"}
)


class RemovableDiskTarget:
    """POSIX-mounted offline/removable cold disk implementing `ArchiveTarget`."""

    driver_name: str = "disk"
    media_class: str = "hdd_offline"

    def __init__(
        self,
        *,
        volume_id: str,
        pair_id: str,
        mountpoint: str | Path,
        store: CatalogStore,
        config: AmberindexConfig,
        notifier: Notifier | None = None,
        max_usage_ratio: float = 0.95,
        usage_provider: Callable[[Path], DiskUsage] = get_filesystem_usage,
    ) -> None:
        self.volume_id = volume_id
        self.pair_id = pair_id
        self.mountpoint = Path(mountpoint)
        self.store = store
        self.config = config
        self.notifier = notifier
        self.max_usage_ratio = max_usage_ratio
        self._usage_provider = usage_provider

    def capacity_usage(self) -> DiskUsage:
        return self._usage_provider(self.mountpoint)

    def restore_root(self) -> Path:
        return self.mountpoint

    def _assert_safe_mountpoint(self, root: Path, *, operation: str) -> None:
        assert_not_readonly_storage(root, config=self.config, operation=operation)
        for label, internal_dir in (
            ("STAGING", self.config.paths.staging_root),
            ("ARTIFACTS", self.config.paths.artifacts_root),
        ):
            if paths_overlap(root, internal_dir):
                raise ReadOnlyStorageViolation(
                    f"Refusing to {operation} at {root}: overlaps internal {label} directory "
                    f"({internal_dir})."
                )

    def init_volume(
        self,
        *,
        capacity_bytes: int | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        """Initialize a mounted removable disk as a registered cold `ArchiveTarget` volume."""
        root = self.mountpoint.resolve()
        if not root.is_dir():
            raise FileNotFoundError(f"Removable disk mountpoint does not exist: {root}")
        self._assert_safe_mountpoint(root, operation="initialize cold disk")

        marker = root / VOLUME_MARKER_FILENAME
        if marker.is_file() and not force:
            existing_meta = json.loads(marker.read_text(encoding="utf-8"))
            if existing_meta.get("volume_id") != self.volume_id:
                raise RuntimeError(
                    f"Mountpoint {root} is already initialized as volume "
                    f"{existing_meta.get('volume_id')!r}; pass force=True only if intentional."
                )
        elif not marker.is_file() and not force:
            # Data-safety guard matching `tape init`: refuse initializing a non-empty disk
            non_trivial = [
                p.name for p in root.iterdir() if p.name not in _BENIGN_EMPTY_DISK_ENTRIES
            ]
            if non_trivial:
                raise RuntimeError(
                    f"Refusing to initialize non-empty mountpoint {root} as cold volume "
                    f"{self.volume_id!r} (contains {len(non_trivial)} existing item(s), e.g. "
                    f"{non_trivial[0]!r}). Use a dedicated empty cold disk or pass force=True."
                )

        existing_vol = self.store.get_volume(self.volume_id)
        if existing_vol is not None and not force:
            active_locs = self.store.list_locations_for_volume(self.volume_id, active_only=True)
            if active_locs or existing_vol.get("status") == "sealed":
                raise RuntimeError(
                    f"Volume {self.volume_id!r} already exists in catalog "
                    f"(status={existing_vol['status']}, active_files={len(active_locs)}). "
                    "Refusing to overwrite; pass force=True only if intentional."
                )

        usage = self.capacity_usage()
        cap = capacity_bytes if capacity_bytes is not None else usage.total_bytes
        vol = self.store.register_volume(
            volume_id=self.volume_id,
            pair_id=self.pair_id,
            driver=self.driver_name,
            tier="cold",
            status="open",
            capacity_bytes=cap,
            meta={"mountpoint": str(root)},
        )
        marker.write_text(
            json.dumps(
                {
                    "volume_id": self.volume_id,
                    "pair_id": self.pair_id,
                    "driver": self.driver_name,
                    "initialized_at": datetime.now(UTC).isoformat(),
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        return vol

    def flush_pending_batches(self, *, copy_slot: str) -> TargetFlushResult:
        """Flush all pending Stage-1-complete batches for `pair_id` to this removable cold disk."""
        slot = copy_slot.upper()
        if slot not in {"A", "B"}:
            raise ValueError(f"copy_slot must be 'A' or 'B', got {copy_slot!r}")

        root = self.mountpoint.resolve()
        if not root.is_dir():
            raise FileNotFoundError(f"Removable disk mountpoint does not exist: {root}")
        self._assert_safe_mountpoint(root, operation="flush to cold disk")

        vol = self.store.get_volume(self.volume_id)
        if vol is None:
            raise RuntimeError(
                f"Cold disk volume {self.volume_id!r} is not registered. "
                f"Run `amberctl target init-disk {self.volume_id} --pair {self.pair_id} "
                f"--mount {root}` first."
            )
        if vol["status"] == "sealed":
            raise RuntimeError(f"Volume {self.volume_id!r} is SEALED (read-only); refusing write.")

        marker = root / VOLUME_MARKER_FILENAME
        if not marker.is_file():
            raise RuntimeError(
                f"Missing {VOLUME_MARKER_FILENAME} on {root}; refusing write to unverified disk "
                f"(expected volume {self.volume_id!r}). Run `amberctl target init-disk` first."
            )
        meta = json.loads(marker.read_text(encoding="utf-8"))
        if meta.get("volume_id") != self.volume_id:
            raise RuntimeError(
                f"Mounted disk label mismatch: expected {self.volume_id!r}, "
                f"found {meta.get('volume_id')!r} at {root}."
            )

        copy_col = "copy_a_verified" if slot == "A" else "copy_b_verified"
        other_vol_col = "copy_b_volume" if slot == "A" else "copy_a_volume"
        pending_batches = [
            b
            for b in self.store.list_staging_batches(pair_id=self.pair_id, unevicted_only=True)
            if b["stage1_done"] and b[copy_col] is None
        ]
        if not pending_batches:
            return TargetFlushResult(
                volume_id=self.volume_id,
                pair_id=self.pair_id,
                copy_slot=slot,
                driver_name=self.driver_name,
            )

        for batch in pending_batches:
            if batch.get(other_vol_col) == self.volume_id:
                raise RuntimeError(
                    f"Refusing to write copy slot {slot} of batch {batch['batch_id']!r} "
                    f"to {self.volume_id!r}: that volume already holds the other copy."
                )

        pending_bytes = sum(int(b["total_bytes"]) for b in pending_batches)
        usage = self.capacity_usage()
        projected = (
            (usage.used_bytes + pending_bytes) / usage.total_bytes
            if usage.total_bytes > 0
            else 0.0
        )
        if projected > self.max_usage_ratio:
            raise RuntimeError(
                f"Refusing overflow on {self.volume_id!r}: projected usage "
                f"{projected * 100:.1f}% exceeds {self.max_usage_ratio * 100:.0f}% limit."
            )

        written_ids: list[str] = []
        total_written = 0
        session_verified_hashes: dict[str, str] = {}
        for batch in pending_batches:
            bid = str(batch["batch_id"])
            total_written += write_and_verify_batch_to_directory(
                store=self.store,
                staging_root=self.config.paths.staging_root,
                batch_id=bid,
                volume_id=self.volume_id,
                copy_slot=slot,
                target_mountpoint=root,
                config=self.config,
                verified_hashes_out=session_verified_hashes,
            )
            written_ids.append(bid)

        post_usage = self.capacity_usage()
        self.store.update_volume_used_bytes(self.volume_id, post_usage.used_bytes)

        manifest_res = export_tape_manifest(
            self.store,
            volume_id=self.volume_id,
            ltfs_mountpoint=root,
            verified_batch_hashes=session_verified_hashes,
        )

        evicted_ids: tuple[str, ...] = ()
        if self.notifier is not None:
            eviction = EvictionEngine(
                self.store, self.config, self.notifier, usage_provider=self._usage_provider
            ).evict_eligible_batches()
            evicted_ids = eviction.evicted_batches
        else:
            from amberindex.notify import RecordingNotifier

            eviction = EvictionEngine(
                self.store, self.config, RecordingNotifier(), usage_provider=self._usage_provider
            ).evict_eligible_batches()
            evicted_ids = eviction.evicted_batches

        return TargetFlushResult(
            volume_id=self.volume_id,
            pair_id=self.pair_id,
            copy_slot=slot,
            driver_name=self.driver_name,
            batches_written=tuple(written_ids),
            bytes_written=total_written,
            evicted_batches=evicted_ids,
            manifest_sha256=manifest_res.manifest_sha256,
        )
