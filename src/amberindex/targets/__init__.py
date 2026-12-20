"""Storage-agnostic cold archive targets (LTFS tape, removable disk, registry)."""

from amberindex.targets.base import (
    ArchiveTarget,
    TargetFlushResult,
    TargetRegistry,
    drop_page_cache,
    write_and_verify_batch_to_directory,
)
from amberindex.targets.ltfs_tape import LtfsTapeTarget
from amberindex.targets.removable_disk import VOLUME_MARKER_FILENAME, RemovableDiskTarget

__all__ = [
    "VOLUME_MARKER_FILENAME",
    "ArchiveTarget",
    "LtfsTapeTarget",
    "RemovableDiskTarget",
    "TargetFlushResult",
    "TargetRegistry",
    "drop_page_cache",
    "write_and_verify_batch_to_directory",
]
