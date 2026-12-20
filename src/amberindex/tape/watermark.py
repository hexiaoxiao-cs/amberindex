"""Dynamic 90% staging watermark monitor & Dual-Copy Eviction Lock engine (Invariant 3)."""

from __future__ import annotations

import shutil
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import psycopg
from psycopg.rows import dict_row

from amberindex.catalog import CatalogStore
from amberindex.config import AmberindexConfig
from amberindex.notify import Notifier
from amberindex.packer import validate_safe_batch_id
from amberindex.storage_guard import ReadOnlyStorageViolation, assert_not_readonly_storage
from amberindex.tape.driver import DiskUsage, get_filesystem_usage

WatermarkLevel = Literal["green", "warn", "high", "circuit_breaker"]


@dataclass(frozen=True, slots=True)
class BaculaUncopiedSummary:
    job_count: int = 0
    total_bytes: int = 0
    oldest_job_age_days: float = 0.0


@dataclass(frozen=True, slots=True)
class WatermarkStatus:
    usage_percent: float
    used_bytes: int
    total_bytes: int
    level: WatermarkLevel
    circuit_breaker_active: bool
    oldest_uncopied_batch_age_days: float
    bacula_summary: BaculaUncopiedSummary | None = None


@dataclass(frozen=True, slots=True)
class EvictionResult:
    evicted_batches: tuple[str, ...] = field(default_factory=tuple)
    blocked_batches: dict[str, str] = field(default_factory=dict)
    freed_bytes: int = 0


def query_bareos_uncopied_jobs(
    catalog_dsn: str,
    *,
    disk_pool: str | None = None,
) -> BaculaUncopiedSummary:
    """Query Bareos/Bacula PostgreSQL Catalog for uncopied DiskPool backup jobs (`Type='B'`)."""
    with psycopg.connect(
        catalog_dsn,
        row_factory=dict_row,
        options="-c default_transaction_read_only=on",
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
            if not row:
                return BaculaUncopiedSummary()
            return BaculaUncopiedSummary(
                job_count=int(row["job_count"] or 0),
                total_bytes=int(row["total_bytes"] or 0),
                oldest_job_age_days=float(row["oldest_age_days"] or 0.0),
            )


# Backward-compatible alias
query_bacula_uncopied_jobs = query_bareos_uncopied_jobs


def _format_gb(num_bytes: int) -> str:
    return f"{num_bytes / (1024**3):.2f} GB"


class WatermarkMonitor:
    """Monitors dynamic staging disk usage (70% / 85% / 90% circuit breaker) & Bacula queue."""

    def __init__(
        self,
        store: CatalogStore,
        config: AmberindexConfig,
        notifier: Notifier,
        *,
        usage_provider: Callable[[Path], DiskUsage] = get_filesystem_usage,
        bacula_provider: Callable[[], BaculaUncopiedSummary] | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self.store = store
        self.config = config
        self.notifier = notifier
        self._usage_provider = usage_provider
        self._bacula_provider = bacula_provider
        self._now = now_fn or (lambda: datetime.now(UTC))

    def _oldest_uncopied_batch(self) -> tuple[str | None, float]:
        batches = self.store.list_staging_batches(unevicted_only=True)
        now = self._now()
        oldest_pair: str | None = None
        oldest_days = 0.0
        for batch in batches:
            if batch["copy_a_verified"] is not None and batch["copy_b_verified"] is not None:
                continue
            created = batch["created_at"]
            if isinstance(created, datetime):
                age_days = max(0.0, (now - created).total_seconds() / 86400.0)
                if age_days >= oldest_days:
                    oldest_days = age_days
                    oldest_pair = str(batch["pair_id"])
        return oldest_pair, oldest_days

    def check(self) -> WatermarkStatus:
        """Evaluate staging watermark, toggle 90% circuit breaker, and emit `ntfy` signals."""
        staging_root = self.config.paths.staging_root
        usage = self._usage_provider(staging_root)
        pct = usage.usage_percent
        wm = self.config.watermark
        cb_flag = self.config.paths.circuit_breaker_flag_file

        oldest_pair, oldest_days = self._oldest_uncopied_batch()
        next_tape_hint = f"{oldest_pair}A" if oldest_pair else "ARC-xxxA"

        if pct >= wm.circuit_breaker_percent:
            level: WatermarkLevel = "circuit_breaker"
            cb_flag.parent.mkdir(parents=True, exist_ok=True)
            cb_flag.write_text(f"paused_at={self._now().isoformat()} usage={pct:.1f}%\n")
            self.notifier.send(
                f"Staging reached {pct:.1f}% (>= {wm.circuit_breaker_percent:.0f}% cap). "
                f"Auto-staging intake PAUSED. Insert {next_tape_hint} immediately.",
                title="AmberIndex Staging Circuit Breaker Triggered",
                priority="urgent",
                tags=("rotating_light", "floppy_disk"),
            )
        elif pct >= wm.high_percent:
            level = "high"
            cb_flag.unlink(missing_ok=True)
            self.notifier.send(
                f"Staging at {pct:.1f}% (approaching {wm.circuit_breaker_percent:.0f}% cap) — "
                f"flush to {next_tape_hint} recommended.",
                title="AmberIndex Staging High Watermark",
                priority="high",
                tags=("warning",),
            )
        elif pct >= wm.warn_percent or oldest_days > wm.max_uncopied_batch_age_days:
            level = "warn"
            cb_flag.unlink(missing_ok=True)
            reason = (
                f"Staging at {pct:.1f}%"
                if pct >= wm.warn_percent
                else f"Oldest uncopied batch is {oldest_days:.1f} days old"
            )
            self.notifier.send(
                f"{reason} — ready to insert {next_tape_hint}.",
                title="AmberIndex Tape Flush Ready",
                priority="default",
                tags=("tape",),
            )
        else:
            level = "green"
            cb_flag.unlink(missing_ok=True)

        # Optional Track 1 (Bareos / Bacula) uncopied DiskPool monitor
        bacula_summary: BaculaUncopiedSummary | None = None
        if self._bacula_provider is not None:
            bacula_summary = self._bacula_provider()
        elif self.config.database.track1_catalog_dsn:
            bacula_summary = query_bareos_uncopied_jobs(
                self.config.database.track1_catalog_dsn,
                disk_pool=self.config.tape.track1_disk_pool,
            )

        engine_name = self.config.tape.track1_engine.capitalize()
        if bacula_summary is not None and bacula_summary.job_count > 0 and (
            bacula_summary.oldest_job_age_days >= wm.max_bacula_uncopied_age_days
        ):
            self.notifier.send(
                f"{engine_name} DiskPool has {bacula_summary.job_count} uncopied job(s) "
                f"({_format_gb(bacula_summary.total_bytes)}, oldest "
                f"{bacula_summary.oldest_job_age_days:.1f} days). Insert Track 1 tape.",
                title=f"{engine_name} Track 1 Flush Reminder",
                priority="default",
                tags=("floppy_disk",),
            )

        return WatermarkStatus(
            usage_percent=pct,
            used_bytes=usage.used_bytes,
            total_bytes=usage.total_bytes,
            level=level,
            circuit_breaker_active=cb_flag.exists(),
            oldest_uncopied_batch_age_days=oldest_days,
            bacula_summary=bacula_summary,
        )


class EvictionEngine:
    """Enforces Invariant 3 (Dual-Copy Eviction Lock) before deleting any staged batch."""

    def __init__(
        self,
        store: CatalogStore,
        config: AmberindexConfig,
        notifier: Notifier,
        *,
        usage_provider: Callable[[Path], DiskUsage] = get_filesystem_usage,
    ) -> None:
        self.store = store
        self.config = config
        self.notifier = notifier
        self._usage_provider = usage_provider

    def evaluate_batch_eviction(self, batch_id: str) -> tuple[bool, str]:
        """Return `(can_evict, reason)` strictly verifying Invariant 3."""
        batch = self.store.get_staging_batch(batch_id)
        if batch is None:
            return False, "batch_not_found"
        if batch["evicted_at"] is not None:
            return False, "already_evicted"
        if batch["copy_a_volume"] is None or batch["copy_a_verified"] is None:
            return False, "missing_verified_copy_a"
        if batch["copy_b_volume"] is None or batch["copy_b_verified"] is None:
            return False, "missing_verified_copy_b"
        if batch["copy_a_volume"] == batch["copy_b_volume"]:
            return False, "copy_a_and_b_same_volume"

        # Refuse evicting an empty/orphaned batch that has no tracked staging locations
        staging_locs = self.store.list_locations_for_batch(
            batch_id, volume_id="STAGING", active_only=True
        )
        if not staging_locs:
            return False, "no_active_staging_locations"

        # Non-negotiable per-file SQL check: 0 files may have < 2 verified active cold copies!
        under_replicated = self.store.count_under_replicated_files_in_batch(batch_id)
        if under_replicated > 0:
            return False, f"under_replicated_files:{under_replicated}"

        return True, "dual_copy_verified"

    def evict_eligible_batches(self) -> EvictionResult:
        """Scan unevicted staging batches and safely evict ONLY those passing the Dual-Copy Lock."""
        evicted: list[str] = []
        blocked: dict[str, str] = {}
        freed_bytes = 0
        raw_staging = self.config.paths.staging_root
        if raw_staging.is_symlink() or (raw_staging / "batches").is_symlink():
            raise ReadOnlyStorageViolation(
                f"Refusing eviction: staging root or batches directory is a symlink ({raw_staging})"
            )
        assert_not_readonly_storage(
            raw_staging, config=self.config, operation="evict staging batch"
        )
        batches_root = (raw_staging / "batches").resolve()

        for batch in self.store.list_staging_batches(unevicted_only=True):
            batch_id = str(batch["batch_id"])
            try:
                validate_safe_batch_id(batch_id)
            except ValueError:
                blocked[batch_id] = "invalid_batch_id"
                continue
            can_evict, reason = self.evaluate_batch_eviction(batch_id)
            if not can_evict:
                blocked[batch_id] = reason
                continue

            raw_batch_dir = raw_staging / "batches" / batch_id
            if raw_batch_dir.is_symlink():
                blocked[batch_id] = "refused_symlink_batch_dir"
                continue
            batch_dir = raw_batch_dir.resolve()
            if not batch_dir.is_relative_to(batches_root) or batch_dir == batches_root:
                blocked[batch_id] = "unsafe_batch_dir_outside_staging"
                continue
            try:
                assert_not_readonly_storage(
                    batch_dir, config=self.config, operation="evict staging batch"
                )
            except ReadOnlyStorageViolation:
                blocked[batch_id] = "refused_readonly_storage_overlap"
                continue
            if batch_dir.exists():
                shutil.rmtree(batch_dir)

            self.store.mark_staging_batch_evicted_locations(batch_id)
            self.store.mark_batch_evicted(batch_id)
            evicted.append(batch_id)
            freed_bytes += int(batch["total_bytes"])

        if evicted:
            # Release circuit breaker if staging usage dropped below threshold
            cb_flag = self.config.paths.circuit_breaker_flag_file
            if cb_flag.exists() and self.config.paths.staging_root.exists():
                usage = self._usage_provider(self.config.paths.staging_root)
                if usage.usage_percent < self.config.watermark.circuit_breaker_percent:
                    cb_flag.unlink(missing_ok=True)

            self.notifier.send(
                f"Safely evicted {len(evicted)} dual-copy verified staging batch(es): "
                f"{', '.join(evicted)} ({_format_gb(freed_bytes)} freed).",
                title="AmberIndex Staging Evicted",
                priority="default",
                tags=("white_check_mark",),
            )

        return EvictionResult(
            evicted_batches=tuple(evicted),
            blocked_batches=blocked,
            freed_bytes=freed_bytes,
        )
