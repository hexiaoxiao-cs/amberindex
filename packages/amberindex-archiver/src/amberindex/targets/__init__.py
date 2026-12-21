"""Storage-agnostic cold archive targets (LTFS tape, cold HDD, Blu-ray WORM, remote NAS)."""

from amberindex.targets.base import (
    ArchiveTarget,
    MediaTarget,
    OpticalArchiveTarget,
    RemoteSyncTarget,
    TargetFlushResult,
    TargetRegistry,
    drop_page_cache,
    write_and_verify_batch_to_directory,
)
from amberindex.targets.ltfs_tape import LtfsTapeTarget
from amberindex.targets.optical_disc import (
    OPTICAL_MEDIA_PROFILES,
    OpticalBuildResult,
    OpticalDiscPlan,
    OpticalDiscTarget,
    OpticalPlannedFile,
    OpticalVerifyResult,
)
from amberindex.targets.remote_nas import (
    RemoteNasTarget,
    RemotePushResult,
    RemoteVerifyResult,
    parse_sha256sums_lines,
)
from amberindex.targets.removable_disk import VOLUME_MARKER_FILENAME, RemovableDiskTarget

__all__ = [
    "OPTICAL_MEDIA_PROFILES",
    "VOLUME_MARKER_FILENAME",
    "ArchiveTarget",
    "LtfsTapeTarget",
    "MediaTarget",
    "OpticalArchiveTarget",
    "OpticalBuildResult",
    "OpticalDiscPlan",
    "OpticalDiscTarget",
    "OpticalPlannedFile",
    "OpticalVerifyResult",
    "RemoteNasTarget",
    "RemotePushResult",
    "RemoteSyncTarget",
    "RemoteVerifyResult",
    "RemovableDiskTarget",
    "TargetFlushResult",
    "TargetRegistry",
    "drop_page_cache",
    "parse_sha256sums_lines",
    "write_and_verify_batch_to_directory",
]
