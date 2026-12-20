"""Strictly read-only Bareos PostgreSQL catalog file-hash -> physical tape volume sync.

Verified directly against official Bareos C++ source (`base64.cc`, `catreq.cc`, `migrate.cc`):
- `File.Md5` stores `BinToBase64(..., use_standard_encoding=true)` — standard RFC 4648 Base64
  WITHOUT trailing `=` padding. For `Signature = SHA256` (32 bytes), this is uniquely 43 chars
  (vs. 22 for MD5/XXH128, 27 for SHA-1, 86 for SHA-512), giving an exact 1-to-1 match with
  AmberIndex's 64-char hex `objects.sha256`.
- Copy Jobs create a copied job (`Job.Type = 'C'`, `PriorJobId = orig_jobid`) with its own `File`
  and `JobMedia` rows pointing directly to destination TapePool `Media` volumes (`BAR-xxx`).
- Joining `File.FileIndex BETWEEN JobMedia.FirstIndex AND JobMedia.LastIndex` ordered by
  `JobMedia.VolIndex` accurately captures single-tape AND multi-tape spanning files along with
  physical tape file marks (`StartFile..EndFile`).
- PostgreSQL connections enforce session-level read-only (`default_transaction_read_only=on`).
- Synced Bareos locations carry `driver = 'bareos'` and NEVER satisfy Track 2's immutable
  Dual-Copy Eviction Lock (since Bareos volumes may be pruned/recycled by retention policy).
"""

from __future__ import annotations

import base64
import binascii
import re
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

import psycopg
from psycopg.rows import dict_row

from amberindex.catalog import CatalogStore
from amberindex.config import AmberindexConfig
from amberindex.fs_utils import BaculaUncopiedSummary
from amberindex.location_fmt import (
    format_bareos_container_path,
    format_bareos_restore_command,
    parse_bareos_container_path,
)
from amberindex.policy import PrivacyPolicy, normalize_rel_path
from amberindex.scanner import detect_mime_type

# Bareos custom integer Base64 alphabet from `core/src/lib/base64.cc` (`FromBase64`)
_BAREOS_B64_ALPHABET = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)
_BAREOS_B64_MAP: dict[str, int] = {ch: idx for idx, ch in enumerate(_BAREOS_B64_ALPHABET)}
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def decode_bareos_sha256(raw_md5_col: str | None) -> str | None:
    """Decode Bareos `File.Md5` (`BinToBase64(..., true)`) to 64-hex `sha256` if SHA-256.

    Returns `None` for `'0'`, empty strings, or non-SHA256 digests (MD5/XXH128/SHA1/SHA512).
    """
    if not raw_md5_col:
        return None
    cleaned = raw_md5_col.strip()
    if not cleaned or cleaned == "0":
        return None
    unpadded = cleaned.rstrip("=")
    # Unpadded RFC 4648 Base64 length for 32-byte SHA-256 is uniquely 43 characters.
    if len(unpadded) != 43:
        return None
    padded = unpadded + "="
    try:
        raw_bytes = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw_bytes) != 32:
        return None
    return raw_bytes.hex()


def encode_bareos_sha256(hex_sha256: str) -> str:
    """Encode 64-char hex `sha256` into Bareos unpadded 43-char Base64 (`BinToBase64`)."""
    if not _HEX64_RE.match(hex_sha256):
        raise ValueError(f"Expected 64-char hex sha256, got {hex_sha256!r}")
    return base64.b64encode(bytes.fromhex(hex_sha256)).decode("ascii").rstrip("=")


def bareos_from_base64_int(token: str) -> int:
    """Port of Bareos `FromBase64()` (`core/src/lib/base64.cc`) used in `File.LStat`."""
    if not token:
        return 0
    neg = False
    pos = 0
    if token[0] == "-":
        neg = True
        pos = 1
    val = 0
    for ch in token[pos:]:
        digit = _BAREOS_B64_MAP.get(ch)
        if digit is None:
            break
        val = (val << 6) + digit
    return -val if neg else val


def bareos_to_base64_int(value: int) -> str:
    """Port of Bareos `ToBase64()` (`core/src/lib/base64.cc`) for testing `LStat` strings."""
    if value == 0:
        return "A"
    neg = value < 0
    n = -value if neg else value
    chars: list[str] = []
    while n > 0:
        chars.append(_BAREOS_B64_ALPHABET[n & 0x3F])
        n >>= 6
    out = "".join(reversed(chars))
    return f"-{out}" if neg else out


@dataclass(frozen=True, slots=True)
class BareosLStat:
    """Decoded POSIX stat fields from Bareos space-separated `File.LStat`."""

    st_dev: int = 0
    st_ino: int = 0
    st_mode: int = 0
    st_nlink: int = 0
    st_uid: int = 0
    st_gid: int = 0
    st_rdev: int = 0
    st_size: int = 0
    st_blksize: int = 0
    st_blocks: int = 0
    st_atime: int = 0
    st_mtime: int = 0
    st_ctime: int = 0


def decode_bareos_lstat(lstat: str | None) -> BareosLStat:
    """Parse Bareos `File.LStat` (13+ space-separated `ToBase64` integers)."""
    if not lstat:
        return BareosLStat()
    parts = lstat.strip().split()

    def _get(idx: int) -> int:
        return bareos_from_base64_int(parts[idx]) if idx < len(parts) else 0

    return BareosLStat(
        st_dev=_get(0),
        st_ino=_get(1),
        st_mode=_get(2),
        st_nlink=_get(3),
        st_uid=_get(4),
        st_gid=_get(5),
        st_rdev=_get(6),
        st_size=max(0, _get(7)),
        st_blksize=_get(8),
        st_blocks=_get(9),
        st_atime=_get(10),
        st_mtime=_get(11),
        st_ctime=_get(12),
    )


def query_bareos_uncopied_jobs(
    catalog_dsn: str,
    *,
    disk_pool: str | None = None,
) -> BaculaUncopiedSummary:
    """Query Bareos/Bacula PostgreSQL Catalog read-only for uncopied DiskPool backup jobs."""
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


query_bacula_uncopied_jobs = query_bareos_uncopied_jobs


# Re-exported from `amberindex.location_fmt` for backward compatibility.
__all_formatters__ = (
    format_bareos_container_path,
    parse_bareos_container_path,
    format_bareos_restore_command,
)


@dataclass(frozen=True, slots=True)
class BareosCatalogRow:
    """One file-to-volume segment returned from the Bareos PostgreSQL catalog."""

    file_id: int
    job_id: int
    file_index: int
    md5: str
    lstat: str
    full_path: str
    job_name: str
    job_type: str
    job_level: str
    prior_job_id: int
    job_end_time: datetime | None
    client_name: str
    pool_name: str
    volume_name: str
    media_type: str
    slot: int
    vol_status: str
    vol_index: int
    start_file: int
    end_file: int


@dataclass(frozen=True, slots=True)
class BareosVolumeStatus:
    """Current volume status from Bareos `Media` table for pruning stale locations."""

    volume_name: str
    media_type: str
    pool_name: str
    vol_status: str
    enabled: bool
    slot: int = 0


@dataclass(frozen=True, slots=True)
class BareosSyncResult:
    """Summary of one read-only Bareos catalog sync pass."""

    rows_scanned: int = 0
    matched_by_sha256: int = 0
    matched_by_lstat_path: int = 0
    offline_objects_created: int = 0
    locations_upserted: int = 0
    spanning_files_mapped: int = 0
    volumes_registered: int = 0
    stale_volumes_evicted: tuple[str, ...] = field(default_factory=tuple)
    skipped_unmatched: int = 0
    projector_jobs_enqueued: int = 0


class BareosCatalogReader(Protocol):
    """Read-only abstraction over Bareos PostgreSQL catalog (enables hardware-free tests)."""

    def fetch_file_volume_rows(
        self, *, min_job_id: int = 0, limit: int = 50_000
    ) -> list[BareosCatalogRow]: ...

    def fetch_volume_statuses(self) -> list[BareosVolumeStatus]: ...


class PostgresBareosCatalogReader:
    """Strictly read-only PostgreSQL reader for Bareos/Bacula catalogs (`amberindex_ro`)."""

    def __init__(self, catalog_dsn: str) -> None:
        self.catalog_dsn = catalog_dsn

    def _connect_readonly(self) -> psycopg.Connection[dict[str, Any]]:
        conn = psycopg.connect(
            self.catalog_dsn,
            row_factory=dict_row,
            options="-c default_transaction_read_only=on",
        )
        conn.read_only = True
        return conn

    def _has_modern_file_name_column(self, cur: psycopg.Cursor[dict[str, Any]]) -> bool:
        """Detect Bareos >= 20 schema (`file.name`) vs. legacy Bacula/Bareos (`filename.name`)."""
        cur.execute(
            """
            SELECT 1
            FROM information_schema.columns
            WHERE table_name = 'file' AND column_name = 'name'
            LIMIT 1
            """
        )
        return cur.fetchone() is not None

    def fetch_file_volume_rows(
        self, *, min_job_id: int = 0, limit: int = 50_000
    ) -> list[BareosCatalogRow]:
        with self._connect_readonly() as conn, conn.cursor() as cur:
            modern = self._has_modern_file_name_column(cur)
            if modern:
                name_expr = "p.path || f.name"
                filename_join = ""
                name_filter = "AND f.name <> ''"
            else:
                name_expr = "p.path || fn.name"
                filename_join = "JOIN filename fn ON fn.filenameid = f.filenameid"
                name_filter = "AND fn.name <> ''"

            cur.execute(
                f"""
                SELECT
                    f.fileid,
                    f.jobid,
                    f.fileindex,
                    f.md5,
                    f.lstat,
                    {name_expr} AS full_path,
                    j.name       AS job_name,
                    j.type       AS job_type,
                    j.level      AS job_level,
                    COALESCE(j.priorjobid, 0) AS prior_job_id,
                    j.endtime    AS job_end_time,
                    c.name       AS client_name,
                    pl.name      AS pool_name,
                    m.volumename AS volume_name,
                    m.mediatype  AS media_type,
                    COALESCE(m.slot, 0) AS slot,
                    m.volstatus  AS vol_status,
                    COALESCE(jm.volindex, 0)  AS vol_index,
                    COALESCE(jm.startfile, 0) AS start_file,
                    COALESCE(jm.endfile, 0)   AS end_file
                FROM file f
                JOIN path p ON p.pathid = f.pathid
                {filename_join}
                JOIN job j ON j.jobid = f.jobid
                JOIN client c ON c.clientid = j.clientid
                JOIN jobmedia jm
                  ON jm.jobid = f.jobid
                 AND f.fileindex BETWEEN jm.firstindex AND jm.lastindex
                JOIN media m ON m.mediaid = jm.mediaid
                JOIN pool pl ON pl.poolid = m.poolid
                WHERE j.jobid > %(min_job_id)s
                  AND j.type IN ('B', 'C', 'A')
                  AND j.jobstatus IN ('T', 'W')
                  AND f.fileindex > 0
                  {name_filter}
                  AND m.enabled = 1
                  AND m.volstatus NOT IN ('Purged', 'Recycle')
                ORDER BY f.jobid ASC, f.fileindex ASC, jm.volindex ASC
                LIMIT %(limit)s
                """,
                {"min_job_id": min_job_id, "limit": limit},
            )
            rows = cur.fetchall()

        return [
            BareosCatalogRow(
                file_id=int(r["fileid"]),
                job_id=int(r["jobid"]),
                file_index=int(r["fileindex"]),
                md5=str(r["md5"] or ""),
                lstat=str(r["lstat"] or ""),
                full_path=str(r["full_path"] or ""),
                job_name=str(r["job_name"] or ""),
                job_type=str(r["job_type"] or "B"),
                job_level=str(r["job_level"] or ""),
                prior_job_id=int(r["prior_job_id"] or 0),
                job_end_time=r["job_end_time"],
                client_name=str(r["client_name"] or ""),
                pool_name=str(r["pool_name"] or ""),
                volume_name=str(r["volume_name"] or ""),
                media_type=str(r["media_type"] or ""),
                slot=int(r["slot"] or 0),
                vol_status=str(r["vol_status"] or ""),
                vol_index=int(r["vol_index"] or 0),
                start_file=int(r["start_file"] or 0),
                end_file=int(r["end_file"] or 0),
            )
            for r in rows
        ]

    def fetch_volume_statuses(self) -> list[BareosVolumeStatus]:
        with self._connect_readonly() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    m.volumename AS volume_name,
                    m.mediatype  AS media_type,
                    pl.name      AS pool_name,
                    m.volstatus  AS vol_status,
                    m.enabled    AS enabled,
                    COALESCE(m.slot, 0) AS slot
                FROM media m
                LEFT JOIN pool pl ON pl.poolid = m.poolid
                ORDER BY m.volumename ASC
                """
            )
            rows = cur.fetchall()
        return [
            BareosVolumeStatus(
                volume_name=str(r["volume_name"]),
                media_type=str(r["media_type"] or ""),
                pool_name=str(r["pool_name"] or ""),
                vol_status=str(r["vol_status"] or ""),
                enabled=bool(r["enabled"]),
                slot=int(r["slot"] or 0),
            )
            for r in rows
        ]


class BareosCatalogSyncer:
    """Syncs Bareos file-hash -> physical tape/disk volume locations into AmberIndex SoT."""

    def __init__(
        self,
        store: CatalogStore,
        config: AmberindexConfig,
        policy: PrivacyPolicy,
        reader: BareosCatalogReader | None = None,
    ) -> None:
        self.store = store
        self.config = config
        self.policy = policy
        if reader is not None:
            self.reader: BareosCatalogReader = reader
        else:
            dsn = config.bareos.catalog_dsn or config.database.track1_catalog_dsn
            if not dsn:
                raise ValueError(
                    "Bareos catalog DSN not configured (`bareos.catalog_dsn` or "
                    "`database.bareos_dsn`)."
                )
            self.reader = PostgresBareosCatalogReader(dsn)

    def _is_tape_media(self, media_type: str, pool_name: str) -> bool:
        mt_lower = media_type.lower()
        pl_lower = pool_name.lower()
        if any(t.lower() in mt_lower for t in self.config.bareos.tape_media_types):
            return True
        return any(p.lower() == pl_lower for p in self.config.bareos.tape_pool_names)

    def _normalize_client_rel_path(self, client_name: str, full_path: str) -> str:
        raw = full_path.replace("\\", "/")
        prefix = self.config.bareos.client_path_prefixes.get(client_name, "")
        if prefix:
            norm_prefix = prefix.replace("\\", "/").rstrip("/") + "/"
            if raw.startswith(norm_prefix):
                raw = raw[len(norm_prefix) :]
        return normalize_rel_path(raw)

    def _build_existing_fallback_index(self) -> dict[tuple[str, int], str]:
        """Build `(normalized_rel_path, size_bytes) -> sha256` index for non-SHA256 Bareos jobs."""
        fallback: dict[tuple[str, int], str] = {}
        for vol in self.store.list_volumes():
            if vol.get("driver") in {"bareos", "bacula"}:
                continue
            vid = str(vol["volume_id"])
            for loc in self.store.list_locations_for_volume(vid, active_only=True):
                sha = str(loc["sha256"])
                obj = self.store.get_object(sha)
                if obj is None:
                    continue
                rel = normalize_rel_path(str(loc["rel_path"]))
                fallback[(rel, int(obj["size_bytes"]))] = sha
        return fallback

    def _evict_purged_bareos_volumes(
        self, volume_statuses: Sequence[BareosVolumeStatus]
    ) -> tuple[list[str], set[str]]:
        """Mark AmberIndex locations on Purged/Recycled/disabled Bareos volumes as evicted."""
        status_by_vol = {v.volume_name: v for v in volume_statuses}
        evicted_vols: list[str] = []
        affected_shas: set[str] = set()

        for vol in self.store.list_volumes():
            if vol.get("driver") != "bareos":
                continue
            vid = str(vol["volume_id"])
            bstatus = status_by_vol.get(vid)
            is_expired = (
                bstatus is not None
                and (not bstatus.enabled or bstatus.vol_status in {"Purged", "Recycle"})
            )
            if not is_expired:
                continue
            active_locs = self.store.list_locations_for_volume(vid, active_only=True)
            for loc in active_locs:
                self.store.mark_location_state(
                    volume_id=vid,
                    rel_path=str(loc["rel_path"]),
                    container_path=str(loc["container_path"] or ""),
                    state="evicted",
                )
                affected_shas.add(str(loc["sha256"]))
            if active_locs:
                evicted_vols.append(vid)
            self.store.register_volume(
                volume_id=vid,
                driver="bareos",
                tier=str(vol["tier"]),
                status="retired",
                meta={
                    **dict(vol.get("meta") or {}),
                    "volstatus": bstatus.vol_status if bstatus else "Purged",
                },
            )
        return evicted_vols, affected_shas

    def sync(self, *, min_job_id: int = 0) -> BareosSyncResult:
        """Execute a read-only sync pass mapping Bareos file hashes to physical tape volumes."""
        vol_statuses = self.reader.fetch_volume_statuses()
        evicted_vols, dirty_shas = self._evict_purged_bareos_volumes(vol_statuses)

        rows = self.reader.fetch_file_volume_rows(
            min_job_id=min_job_id,
            limit=self.config.bareos.sync_batch_limit,
        )
        if not rows:
            for sha in sorted(dirty_shas):
                self.store.enqueue_job(sha256=sha, stage=3, plugin_name="projector")
            return BareosSyncResult(
                stale_volumes_evicted=tuple(evicted_vols),
                projector_jobs_enqueued=len(dirty_shas),
            )

        # Group segments by `(job_id, file_index)` to detect multi-tape spanning files cleanly
        grouped: dict[tuple[int, int], list[BareosCatalogRow]] = defaultdict(list)
        for row in rows:
            grouped[(row.job_id, row.file_index)].append(row)

        fallback_index = self._build_existing_fallback_index()
        registered_vols: set[str] = set()
        matched_sha = 0
        matched_fallback = 0
        offline_created = 0
        locations_upserted = 0
        spanning_files = 0
        skipped_unmatched = 0

        for (_job_id, _file_idx), segments in grouped.items():
            # Deduplicate repeated media segments on the same volume while keeping VolIndex order
            ordered = sorted(segments, key=lambda r: (r.vol_index, r.start_file))
            first = ordered[0]
            lstat = decode_bareos_lstat(first.lstat)
            rel_norm = self._normalize_client_rel_path(first.client_name, first.full_path)

            sha256 = decode_bareos_sha256(first.md5)
            if sha256 is not None:
                if self.store.get_object(sha256) is None:
                    if not self.config.bareos.index_offline_files:
                        skipped_unmatched += 1
                        continue
                    mime = detect_mime_type(Path(rel_norm))
                    decision = self.policy.classify(rel_norm, mime_type=mime)
                    self.store.upsert_object(
                        sha256=sha256,
                        size_bytes=lstat.st_size,
                        mime_type=mime,
                        privacy_tier=decision.tier,
                    )
                    offline_created += 1
                matched_sha += 1
            else:
                sha256 = fallback_index.get((rel_norm, lstat.st_size))
                if sha256 is None:
                    skipped_unmatched += 1
                    continue
                matched_fallback += 1

            # Collapse contiguous segments on the same volume into `(volume, min_start, max_end)`
            per_volume: list[tuple[BareosCatalogRow, int, int]] = []
            for seg in ordered:
                if per_volume and per_volume[-1][0].volume_name == seg.volume_name:
                    prev_seg, prev_start, prev_end = per_volume[-1]
                    per_volume[-1] = (
                        prev_seg,
                        min(prev_start, seg.start_file),
                        max(prev_end, seg.end_file),
                    )
                else:
                    per_volume.append((seg, seg.start_file, seg.end_file))

            total_parts = len(per_volume)
            if total_parts > 1:
                spanning_files += 1

            mtime_dt = (
                datetime.fromtimestamp(lstat.st_mtime, tz=UTC)
                if lstat.st_mtime > 0
                else first.job_end_time
            )
            verified_ts = first.job_end_time or datetime.now(UTC)

            for part_idx, (seg, start_f, end_f) in enumerate(per_volume, start=1):
                if seg.volume_name not in registered_vols:
                    is_tape = self._is_tape_media(seg.media_type, seg.pool_name)
                    self.store.register_volume(
                        volume_id=seg.volume_name,
                        driver="bareos",
                        tier="cold" if is_tape else "staging",
                        status="offline" if is_tape else "online",
                        meta={
                            "media_type": seg.media_type,
                            "pool": seg.pool_name,
                            "slot": seg.slot,
                            "volstatus": seg.vol_status,
                            "label": f"Bareos {seg.media_type} ({seg.pool_name})",
                        },
                    )
                    registered_vols.add(seg.volume_name)

                container_path = format_bareos_container_path(
                    job_id=seg.job_id,
                    client_name=seg.client_name,
                    start_file=start_f,
                    end_file=end_f,
                    part_index=part_idx,
                    total_parts=total_parts,
                    job_type=seg.job_type,
                    pool_name=seg.pool_name,
                )
                self.store.upsert_location(
                    sha256=sha256,
                    volume_id=seg.volume_name,
                    container_path=container_path,
                    rel_path=first.full_path,
                    data_offset=start_f,
                    data_size=lstat.st_size,
                    codec="bareos",
                    mtime=mtime_dt,
                    verified_at=verified_ts,
                    state="active",
                )
                locations_upserted += 1
                dirty_shas.add(sha256)

        for sha in sorted(dirty_shas):
            self.store.enqueue_job(sha256=sha, stage=3, plugin_name="projector")

        return BareosSyncResult(
            rows_scanned=len(rows),
            matched_by_sha256=matched_sha,
            matched_by_lstat_path=matched_fallback,
            offline_objects_created=offline_created,
            locations_upserted=locations_upserted,
            spanning_files_mapped=spanning_files,
            volumes_registered=len(registered_vols),
            stale_volumes_evicted=tuple(evicted_vols),
            skipped_unmatched=skipped_unmatched,
            projector_jobs_enqueued=len(dirty_shas),
        )
