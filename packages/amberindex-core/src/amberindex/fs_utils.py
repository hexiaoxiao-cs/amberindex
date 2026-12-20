"""Lightweight filesystem, streaming I/O & Track 1 helpers shared across AmberIndex packages."""

from __future__ import annotations

import hashlib
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

DEFAULT_COPY_CHUNK_BYTES = 8 * 1024 * 1024  # 8 MiB tape-friendly sequential streaming buffer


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


def copy_and_hash(
    src: str | Path,
    dst: str | Path,
    *,
    chunk_size: int = DEFAULT_COPY_CHUNK_BYTES,
) -> tuple[str, int]:
    """Copy `src` -> `dst` sequentially in one pass while computing SHA-256 (zero double-read).

    Uses an 8 MiB default buffer to maximize LTO-9 LTFS / HDD sequential throughput and avoid
    tape drive shoe-shining while eliminating a second full read of staging media.
    """
    src_path = Path(src)
    dst_path = Path(dst)
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    total = 0
    with src_path.open("rb") as in_fh, dst_path.open("wb") as out_fh:
        while chunk := in_fh.read(chunk_size):
            out_fh.write(chunk)
            digest.update(chunk)
            total += len(chunk)
    return digest.hexdigest(), total


@dataclass(frozen=True, slots=True)
class BaculaUncopiedSummary:
    """Read-only summary of uncopied Bareos/Bacula DiskPool backup jobs."""

    job_count: int = 0
    total_bytes: int = 0
    oldest_job_age_days: float = 0.0


_TRACK1_CACHE_LOCK = threading.Lock()
_TRACK1_CACHE: dict[tuple[str, str | None], tuple[float, BaculaUncopiedSummary]] = {}
_TRACK1_CACHE_TTL_SECONDS = 30.0


def query_bareos_uncopied_jobs(
    catalog_dsn: str,
    *,
    disk_pool: str | None = None,
    connect_timeout: int = 3,
    use_cache: bool = True,
) -> BaculaUncopiedSummary:
    """Query Bareos/Bacula PostgreSQL Catalog strictly read-only with timeout & short TTL cache."""
    cache_key = (catalog_dsn, disk_pool)
    if use_cache:
        now = time.monotonic()
        with _TRACK1_CACHE_LOCK:
            cached = _TRACK1_CACHE.get(cache_key)
            if cached is not None and now - cached[0] < _TRACK1_CACHE_TTL_SECONDS:
                return cached[1]

    with psycopg.connect(
        catalog_dsn,
        row_factory=dict_row,
        connect_timeout=max(1, int(connect_timeout)),
        options="-c default_transaction_read_only=on -c statement_timeout=5000",
    ) as conn:
        conn.read_only = True
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    COUNT(*) AS job_count,
                    COALESCE(SUM(j.jobbytes), 0) AS total_bytes,
                    EXTRACT(EPOCH FROM (now() - MIN(j.endtime))) / 86400.0 AS oldest_age_days
                FROM job j
                JOIN pool p ON p.poolid = j.poolid
                WHERE j.type = 'B'
                  AND j.jobstatus IN ('T', 'W')
                  AND (%(disk_pool)s::text IS NULL OR p.name = %(disk_pool)s)
                  AND j.jobid NOT IN (
                      SELECT priorjobid FROM job WHERE priorjobid IS NOT NULL AND priorjobid > 0
                  )
                """,
                {"disk_pool": disk_pool},
            )
            row = cur.fetchone()
            summary = (
                BaculaUncopiedSummary(
                    job_count=int(row["job_count"] or 0),
                    total_bytes=int(row["total_bytes"] or 0),
                    oldest_job_age_days=float(row["oldest_age_days"] or 0.0),
                )
                if row
                else BaculaUncopiedSummary()
            )
    if use_cache:
        with _TRACK1_CACHE_LOCK:
            _TRACK1_CACHE[cache_key] = (time.monotonic(), summary)
    return summary


query_bacula_uncopied_jobs = query_bareos_uncopied_jobs


__all__ = [
    "DEFAULT_COPY_CHUNK_BYTES",
    "BaculaUncopiedSummary",
    "DiskUsage",
    "copy_and_hash",
    "get_filesystem_usage",
    "query_bacula_uncopied_jobs",
    "query_bareos_uncopied_jobs",
]
