"""Immich `BackupSource` adapter wrapping `ImmichBackupManager` into the unified source contract."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from amberindex.catalog import CatalogStore
from amberindex.config import AmberindexConfig
from amberindex.immich import ImmichBackupManager
from amberindex.notify import Notifier
from amberindex.policy import PrivacyPolicy
from amberindex.scanner import ScanStats
from amberindex.sources.base import SourceInspection

if TYPE_CHECKING:
    from amberindex.packer import StagingResult


class ImmichSource:
    """Read-only Immich library & DB dump `BackupSource` plugin."""

    name: str = "immich"
    kind: str = "immich"

    def __init__(
        self,
        *,
        store: CatalogStore,
        config: AmberindexConfig,
        policy: PrivacyPolicy,
        notifier: Notifier | None = None,
    ) -> None:
        self.volume_id = config.immich.volume_id
        self.manager = ImmichBackupManager(store, config, policy, notifier)
        self.config = config

    def inspect(self, *, scan_disk: bool = True) -> SourceInspection:
        insp = self.manager.inspect(scan_disk=scan_disk)
        db_b = insp.latest_db_backup
        extra: dict[str, Any] = {
            "enabled": self.config.immich.enabled,
            "present_include_dirs": list(insp.present_include_dirs),
            "db_backup_count": insp.db_backup_count,
            "latest_db_backup": (
                {
                    "rel_path": db_b.rel_path,
                    "size_bytes": db_b.size_bytes,
                    "mtime": db_b.mtime.isoformat(),
                    "age_hours": db_b.age_hours,
                    "is_fresh": db_b.is_fresh,
                }
                if db_b is not None
                else None
            ),
        }
        return SourceInspection(
            name=self.name,
            kind=self.kind,
            volume_id=self.volume_id,
            root_path=insp.upload_location,
            exists=insp.exists,
            included_files=insp.included_files,
            included_bytes=insp.included_bytes,
            excluded_cache_files=insp.excluded_cache_files,
            excluded_cache_bytes=insp.excluded_cache_bytes,
            total_tracked_files=insp.coverage.total_tracked_files,
            dual_copy_verified=insp.coverage.dual_copy_verified,
            single_copy_verified=insp.coverage.single_copy_verified,
            hot_only_unarchived=insp.coverage.hot_only_unarchived,
            warnings=insp.warnings,
            extra=extra,
        )

    def scan(self) -> ScanStats:
        return self.manager.scan()

    def sync_metadata(self) -> dict[str, Any]:
        res = self.manager.sync_metadata()
        return {
            "source": self.name,
            "supported": True,
            "albums_fetched": res.albums_fetched,
            "people_fetched": res.people_fetched,
            "assets_matched": res.assets_matched,
            "assets_unmatched": res.assets_unmatched,
            "enrichments_written": res.enrichments_written,
            "projector_jobs_enqueued": res.projector_jobs_enqueued,
        }

    def stage_backup(
        self,
        *,
        pair_id: str | None = None,
        pack_small: bool = True,
    ) -> StagingResult:
        res = self.manager.stage_backup(pair_id=pair_id, pack_small=pack_small)
        return res.staging_result


def create_immich_source(
    *,
    store: CatalogStore,
    config: AmberindexConfig,
    policy: PrivacyPolicy,
    notifier: Notifier | None = None,
) -> ImmichSource:
    """Entry-point factory for `amberindex.sources` (`immich`)."""
    return ImmichSource(store=store, config=config, policy=policy, notifier=notifier)
