"""O(1) single-pass elevator-sorted tape restore engine.

Groups requested files by `volume_id`, sorts strictly by `(container_path ASC, data_offset ASC)`,
and extracts `.tar` members via direct `fh.seek(data_offset); fh.read(data_size)` (triggering
LTFS `lseek` -> SCSI `LOCATE`) without reading or parsing `.tar` headers sequentially.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import time
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from amberindex.catalog import CatalogStore
from amberindex.scanner import DEFAULT_CHUNK_BYTES
from amberindex.storage_guard import (
    ReadOnlyStorageViolation,
    assert_not_readonly_storage,
    paths_overlap,
)


class RestoreError(RuntimeError):
    """Base error raised during restore planning or extraction."""


class RestoreChecksumError(RestoreError):
    """Raised when extracted file bytes fail SHA-256 verification."""


@dataclass(frozen=True, slots=True)
class RestorePlanItem:
    sha256: str
    volume_id: str
    container_path: str
    rel_path: str
    data_offset: int | None
    data_size: int


@dataclass(frozen=True, slots=True)
class RestoredFileResult:
    sha256: str
    output_path: Path
    volume_id: str
    container_path: str
    data_offset: int | None
    bytes_written: int
    verified: bool


@dataclass(frozen=True, slots=True)
class RestoreReport:
    items: tuple[RestoredFileResult, ...]
    total_bytes: int
    elapsed_seconds: float

    @property
    def throughput_mb_s(self) -> float:
        if self.elapsed_seconds <= 0:
            return 0.0
        return (self.total_bytes / (1024 * 1024)) / self.elapsed_seconds


def _safe_contained_path(root: Path, raw_rel: str, *, label: str) -> Path:
    """Resolve `root / raw_rel` strictly inside `root`, rejecting traversal and absolute paths."""
    if not raw_rel or "\x00" in raw_rel:
        raise RestoreError(f"Unsafe empty/NUL {label}: {raw_rel!r}")
    posix = raw_rel.replace("\\", "/")
    if posix.startswith("/"):
        raise RestoreError(f"Refusing absolute {label}: {raw_rel!r}")
    parts = PurePosixPath(posix).parts
    if not parts or any(part in ("..", "") for part in parts):
        raise RestoreError(f"Refusing path traversal in {label}: {raw_rel!r}")
    resolved_root = root.resolve()
    raw_candidate = resolved_root / Path(*parts)
    if raw_candidate.is_symlink():
        raise RestoreError(f"Refusing to overwrite symlink at {label}: {raw_rel!r}")
    candidate = raw_candidate.resolve()
    if not candidate.is_relative_to(resolved_root) or candidate == resolved_root:
        raise RestoreError(
            f"Refusing {label} escaping root ({resolved_root}): {raw_rel!r}"
        )
    return candidate


_NON_POSIX_RESTORE_DRIVERS = frozenset({"bareos", "bacula", "remote_nas"})


def elevator_sort_key(item: RestorePlanItem) -> tuple[str, int, str]:
    """Single-pass elevator sort key: `(container_path ASC, data_offset ASC, rel_path ASC)`."""
    offset = -1 if item.data_offset is None else item.data_offset
    return (item.container_path, offset, item.rel_path)


class ElevatorRestorer:
    """Plans and executes O(1) seek-based elevator-sorted restores with SHA-256 verification."""

    def __init__(
        self,
        store: CatalogStore,
        *,
        chunk_size: int = DEFAULT_CHUNK_BYTES,
    ) -> None:
        self.store = store
        self.chunk_size = chunk_size

    def _select_location(
        self,
        sha256: str,
        *,
        preferred_volume: str | None = None,
        locs: list[dict[str, Any]] | None = None,
        vol_map: dict[str, dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        active_locs = (
            locs
            if locs is not None
            else self.store.list_locations_for_sha256(sha256, active_only=True)
        )
        if not active_locs:
            raise RestoreError(f"No active location found for sha256={sha256}")

        if preferred_volume is not None:
            matching = [loc for loc in active_locs if loc["volume_id"] == preferred_volume]
            if not matching:
                raise RestoreError(
                    f"sha256={sha256} has no active location on requested volume "
                    f"{preferred_volume!r}"
                )
            return matching[0]

        def _vol_for(loc: dict[str, Any]) -> dict[str, Any] | None:
            vid = str(loc["volume_id"])
            return vol_map.get(vid) if vol_map is not None else self.store.get_volume(vid)

        extractable = [
            loc
            for loc in active_locs
            if str((_vol_for(loc) or {}).get("driver") or "") not in _NON_POSIX_RESTORE_DRIVERS
        ]
        if not extractable:
            vols = ", ".join(sorted({str(loc["volume_id"]) for loc in active_locs}))
            raise RestoreError(
                f"sha256={sha256} only exists on non-POSIX volumes ({vols}); "
                f"use `amberctl locate {sha256}` for Bareos/rclone restore instructions."
            )

        # Prefer online hot/staging volumes if available, otherwise verified cold volumes.
        def _priority(loc: dict[str, Any]) -> tuple[int, int, str]:
            vid = str(loc["volume_id"])
            vol = _vol_for(loc)
            tier = str(vol["tier"]) if vol else "cold"
            tier_rank = {"hot": 0, "staging": 1, "cold": 2}.get(tier, 3)
            unverified_rank = 0 if loc.get("verified_at") is not None else 1
            return (tier_rank, unverified_rank, vid)

        return sorted(extractable, key=_priority)[0]

    def plan_restore(
        self,
        sha256_list: Sequence[str],
        *,
        preferred_volume: str | None = None,
    ) -> dict[str, list[RestorePlanItem]]:
        """Group requested sha256s by `volume_id` and elevator-sort each volume's restore queue."""
        unique_shas: list[str] = []
        seen: set[str] = set()
        for sha256 in sha256_list:
            if sha256 not in seen:
                seen.add(sha256)
                unique_shas.append(sha256)

        if not unique_shas:
            return {}

        objs_by_sha = self.store.get_objects_bulk(unique_shas)
        locs_by_sha = self.store.list_locations_for_sha256s(unique_shas, active_only=True)
        vol_map = {str(v["volume_id"]): v for v in self.store.list_volumes()}

        grouped: dict[str, list[RestorePlanItem]] = defaultdict(list)
        for sha256 in unique_shas:
            obj = objs_by_sha.get(sha256)
            if obj is None:
                raise RestoreError(f"Unknown object sha256={sha256}")

            loc = self._select_location(
                sha256,
                preferred_volume=preferred_volume,
                locs=locs_by_sha.get(sha256, []),
                vol_map=vol_map,
            )
            data_size = loc["data_size"] if loc["data_size"] is not None else obj["size_bytes"]
            grouped[str(loc["volume_id"])].append(
                RestorePlanItem(
                    sha256=sha256,
                    volume_id=str(loc["volume_id"]),
                    container_path=str(loc["container_path"] or ""),
                    rel_path=str(loc["rel_path"]),
                    data_offset=(
                        int(loc["data_offset"]) if loc["data_offset"] is not None else None
                    ),
                    data_size=int(data_size),
                )
            )

        return {
            vol_id: sorted(items, key=elevator_sort_key)
            for vol_id, items in sorted(grouped.items())
        }

    def restore_volume_items(
        self,
        *,
        volume_root: str | Path,
        items: Sequence[RestorePlanItem],
        out_dir: str | Path,
        preserve_rel_path: bool = True,
        readonly_roots: Sequence[tuple[str, Path]] = (),
    ) -> RestoreReport:
        """Extract elevator-sorted items from a mounted volume root and verify every SHA-256.

        For `.tar` members (`container_path != ''`), performs raw `fh.seek(data_offset)` and
        reads exactly `data_size` bytes without instantiating `tarfile`.
        Refuses writing into `volume_root` or any configured read-only storage backend.
        """
        vol_root = Path(volume_root).resolve()
        destination_root = assert_not_readonly_storage(
            out_dir, readonly_roots=readonly_roots, operation="restore files"
        )
        if paths_overlap(destination_root, vol_root):
            raise ReadOnlyStorageViolation(
                f"Refusing to restore into {destination_root}: overlaps source volume root "
                f"({vol_root}). Restore to a separate recovery directory."
            )
        destination_root.mkdir(parents=True, exist_ok=True)

        sorted_items = sorted(items, key=elevator_sort_key)
        started = time.perf_counter()

        results: list[RestoredFileResult] = []
        total_bytes = 0

        open_container_path: Path | None = None
        open_container_fh = None

        try:
            for item in sorted_items:
                if preserve_rel_path:
                    out_path = _safe_contained_path(
                        destination_root, item.rel_path, label="restore output path"
                    )
                else:
                    basename = PurePosixPath(item.rel_path.replace("\\", "/")).name
                    out_path = _safe_contained_path(
                        destination_root, basename, label="restore output filename"
                    )
                if out_path.is_symlink():
                    raise RestoreError(
                        f"Refusing to overwrite symlink at restore target: {out_path}"
                    )
                out_path.parent.mkdir(parents=True, exist_ok=True)
                # Write to a sibling temp file and atomically replace ONLY after SHA-256 passes
                # so a failed restore NEVER corrupts or deletes an existing file at `out_path`.
                tmp_path = out_path.with_name(f".{out_path.name}.{item.sha256[:12]}.amber.tmp")

                hasher = hashlib.sha256()
                bytes_written = 0

                try:
                    if item.container_path:
                        if item.data_offset is None or item.data_offset < 0:
                            raise RestoreError(
                                f"Container entry {item.rel_path!r} in {item.container_path!r} "
                                "has missing or negative data_offset."
                            )
                        container_abs = _safe_contained_path(
                            vol_root, item.container_path, label="container_path"
                        )
                        if open_container_path != container_abs:
                            if open_container_fh is not None:
                                open_container_fh.close()
                            open_container_fh = container_abs.open("rb")
                            open_container_path = container_abs

                        assert open_container_fh is not None
                        open_container_fh.seek(item.data_offset)
                        remaining = item.data_size
                        with tmp_path.open("wb") as out_fh:
                            while remaining > 0:
                                chunk = open_container_fh.read(min(self.chunk_size, remaining))
                                if not chunk:
                                    break
                                out_fh.write(chunk)
                                hasher.update(chunk)
                                bytes_written += len(chunk)
                                remaining -= len(chunk)
                    else:
                        src_file = _safe_contained_path(
                            vol_root, item.rel_path, label="volume rel_path"
                        )
                        with src_file.open("rb") as src_fh, tmp_path.open("wb") as out_fh:
                            while chunk := src_fh.read(self.chunk_size):
                                out_fh.write(chunk)
                                hasher.update(chunk)
                                bytes_written += len(chunk)

                    actual_sha = hasher.hexdigest()
                    if actual_sha != item.sha256 or bytes_written != item.data_size:
                        raise RestoreChecksumError(
                            f"Restore verification failed for {item.rel_path!r}: "
                            f"expected sha256={item.sha256} ({item.data_size} bytes), "
                            f"got sha256={actual_sha} ({bytes_written} bytes)."
                        )

                    os.replace(tmp_path, out_path)
                except Exception:
                    with contextlib.suppress(OSError):
                        tmp_path.unlink(missing_ok=True)
                    raise

                total_bytes += bytes_written
                results.append(
                    RestoredFileResult(
                        sha256=item.sha256,
                        output_path=out_path,
                        volume_id=item.volume_id,
                        container_path=item.container_path,
                        data_offset=item.data_offset,
                        bytes_written=bytes_written,
                        verified=True,
                    )
                )
        finally:
            if open_container_fh is not None:
                open_container_fh.close()

        elapsed = time.perf_counter() - started
        return RestoreReport(
            items=tuple(results),
            total_bytes=total_bytes,
            elapsed_seconds=elapsed,
        )
