"""LTO-9 LTFS tape `ArchiveTarget` adapter wrapping `TapeAgent` & `TapeDriver`."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from amberindex.catalog import CatalogStore
from amberindex.config import AmberindexConfig
from amberindex.notify import Notifier
from amberindex.tape.driver import DiskUsage, TapeDriver
from amberindex.targets.base import TargetFlushResult

if TYPE_CHECKING:
    from amberindex.tape.agent import TapeAgent


class LtfsTapeTarget:
    """First-class LTO-9 LTFS hardware tape target conforming to `ArchiveTarget`."""

    driver_name: str = "ltfs"
    media_class: str = "tape_ltfs"

    def __init__(
        self,
        *,
        volume_id: str,
        store: CatalogStore,
        driver: TapeDriver,
        config: AmberindexConfig,
        notifier: Notifier,
    ) -> None:
        from amberindex.tape.agent import TapeAgent, parse_ltfs_copy_slot

        self.volume_id = volume_id
        self.pair_id, self._slot = parse_ltfs_copy_slot(volume_id)
        self.store = store
        self.driver = driver
        self.config = config
        self.notifier = notifier
        self.agent: TapeAgent = TapeAgent(store, driver, config, notifier)

    def capacity_usage(self) -> DiskUsage:
        return self.driver.get_mount_usage(self.config.paths.ltfs_mountpoint)

    def restore_root(self) -> Path:
        return self.config.paths.ltfs_mountpoint

    def flush_pending_batches(self, *, copy_slot: str | None = None) -> TargetFlushResult:
        res = self.agent.handle_tape_insertion()
        if res.action == "error":
            raise RuntimeError(res.error or "LTFS tape flush failed")
        return TargetFlushResult(
            volume_id=res.volume_id or self.volume_id,
            pair_id=self.pair_id,
            copy_slot=(copy_slot or self._slot).upper(),
            driver_name=self.driver_name,
            batches_written=res.batches_written,
            bytes_written=res.bytes_written,
            evicted_batches=res.evicted_batches,
        )
