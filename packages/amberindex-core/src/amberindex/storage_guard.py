"""Defense-in-depth read-only storage backend guard.

Guarantees at the application layer (complementing OS/container `:ro` mounts and systemd
`ProtectSystem=strict` + `ReadOnlyPaths=`) that AmberIndex NEVER writes, edits, moves,
formats, restores into, or deletes files inside any primary storage backend
(`NAS-HOT`, `IMMICH`, `BACULA_BACKUP`, or user-specified `paths.readonly_storage_roots`).
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from amberindex.config import AmberindexConfig


class ReadOnlyStorageViolation(PermissionError):
    """Raised when any mutating filesystem operation targets a read-only storage backend."""


def _normalize_path(path: str | Path) -> Path:
    return Path(path).expanduser().resolve(strict=False)


def paths_overlap(a: str | Path, b: str | Path) -> bool:
    """Return True if two paths are equal or either is nested inside the other.

    Checks both lexical/expanded forms AND symlink-resolved forms so a symlink pointing into
    a read-only storage backend is caught even before traversing into it.
    """
    raw_a = Path(a).expanduser()
    raw_b = Path(b).expanduser()
    res_a = _normalize_path(raw_a)
    res_b = _normalize_path(raw_b)

    pairs: list[tuple[Path, Path]] = [(res_a, res_b)]
    if raw_a.is_absolute() and raw_b.is_absolute():
        pairs.append((raw_a, raw_b))

    return any(pa == pb or pa.is_relative_to(pb) or pb.is_relative_to(pa) for pa, pb in pairs)


def collect_readonly_storage_roots(
    config: AmberindexConfig,
) -> tuple[tuple[str, Path], ...]:
    """Return every configured primary/source storage backend root that MUST stay read-only."""
    roots: list[tuple[str, Path]] = [
        ("NAS-HOT", config.paths.nas_hot_root),
        (config.immich.volume_id or "IMMICH", config.immich.upload_location),
        ("BACULA_BACKUP", config.paths.bacula_backup_root),
    ]
    for nas_vol in config.nas_volumes:
        roots.append((nas_vol.volume_id, nas_vol.path))
    for idx, extra in enumerate(config.paths.readonly_storage_roots, start=1):
        roots.append((f"READONLY-{idx}", extra))
    return tuple(roots)


def assert_not_readonly_storage(
    target: str | Path,
    *,
    config: AmberindexConfig | None = None,
    readonly_roots: Sequence[tuple[str, Path]] = (),
    operation: str = "write",
) -> Path:
    """Raise `ReadOnlyStorageViolation` if `target` overlaps ANY read-only storage backend.

    Rejects:
    - `target == readonly_root`
    - `target` inside `readonly_root` (would create/modify/delete inside storage backend)
    - `readonly_root` inside `target` (e.g., `rmtree`/format on a parent containing storage)
    - symlinks whose target resolves inside a read-only storage backend
    """
    protected: list[tuple[str, Path]] = list(readonly_roots)
    if config is not None:
        protected.extend(collect_readonly_storage_roots(config))

    resolved_target = _normalize_path(target)
    for label, root in protected:
        if paths_overlap(target, root):
            raise ReadOnlyStorageViolation(
                f"Refusing to {operation} at {resolved_target}: overlaps read-only storage "
                f"backend {label!r} ({_normalize_path(root)}). "
                "AmberIndex is strictly read-only on primary storage backends."
            )
    return resolved_target


def assert_config_paths_disjoint(config: AmberindexConfig) -> None:
    """Verify no AmberIndex writable path overlaps any read-only storage backend."""
    readonly_roots = collect_readonly_storage_roots(config)
    writable_fields: tuple[tuple[str, Path], ...] = (
        ("paths.staging_root", config.paths.staging_root),
        ("paths.artifacts_root", config.paths.artifacts_root),
        ("paths.ltfs_mountpoint", config.paths.ltfs_mountpoint),
        ("paths.abort_flag_file", config.paths.abort_flag_file),
        ("paths.drive_lock_file", config.paths.drive_lock_file),
        ("paths.circuit_breaker_flag_file", config.paths.circuit_breaker_flag_file),
    )
    for field_name, writable_path in writable_fields:
        for label, ro_root in readonly_roots:
            if paths_overlap(writable_path, ro_root):
                raise ValueError(
                    f"Unsafe path overlap: writable `{field_name}` ({writable_path}) overlaps "
                    f"read-only storage backend {label!r} ({ro_root}). "
                    "Writable AmberIndex directories must remain strictly separate from "
                    "read-only storage backends."
                )
