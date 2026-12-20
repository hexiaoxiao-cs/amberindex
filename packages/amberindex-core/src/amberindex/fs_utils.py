"""Lightweight filesystem usage & Track 1 summary types shared across AmberIndex packages."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class DiskUsage:
    """POSIX filesystem usage snapshot."""

    total_bytes: int
    used_bytes: int
    free_bytes: int

    @property
    def usage_ratio(self) -> float:
        if self.total_bytes <= 0:
            return 0.0
        return self.used_bytes / self.total_bytes

    @property
    def usage_percent(self) -> float:
        return self.usage_ratio * 100.0


def get_filesystem_usage(path: str | Path) -> DiskUsage:
    """Query POSIX filesystem disk usage via `os.statvfs`."""
    st = os.statvfs(str(path))
    total = int(st.f_frsize * st.f_blocks)
    free = int(st.f_frsize * st.f_bavail)
    used = max(0, total - int(st.f_frsize * st.f_bfree))
    return DiskUsage(total_bytes=total, used_bytes=used, free_bytes=free)


@dataclass(frozen=True, slots=True)
class BaculaUncopiedSummary:
    """Read-only summary of uncopied Bareos/Bacula DiskPool backup jobs."""

    job_count: int = 0
    total_bytes: int = 0
    oldest_job_age_days: float = 0.0


__all__ = [
    "BaculaUncopiedSummary",
    "DiskUsage",
    "get_filesystem_usage",
]
