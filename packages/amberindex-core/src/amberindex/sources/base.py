"""Unified plug-and-play `BackupSource` Protocol and `SourceRegistry`."""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from amberindex.scanner import ScanStats

if TYPE_CHECKING:
    from amberindex.packer import StagingResult


@dataclass(frozen=True, slots=True)
class SourceInspection:
    """Uniform health, storage, cache-savings, and 3-2-1 coverage snapshot for any BackupSource."""

    name: str
    kind: str
    volume_id: str
    root_path: Path
    exists: bool
    included_files: int
    included_bytes: int
    excluded_cache_files: int = 0
    excluded_cache_bytes: int = 0
    total_tracked_files: int = 0
    dual_copy_verified: int = 0
    single_copy_verified: int = 0
    hot_only_unarchived: int = 0
    warnings: tuple[str, ...] = field(default_factory=tuple)
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def dual_copy_percent(self) -> float:
        if self.total_tracked_files <= 0:
            return 0.0
        return round((self.dual_copy_verified / self.total_tracked_files) * 100.0, 2)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "volume_id": self.volume_id,
            "root_path": str(self.root_path),
            "exists": self.exists,
            "included_files": self.included_files,
            "included_bytes": self.included_bytes,
            "excluded_cache_files": self.excluded_cache_files,
            "excluded_cache_bytes": self.excluded_cache_bytes,
            "coverage": {
                "total_tracked_files": self.total_tracked_files,
                "dual_copy_verified": self.dual_copy_verified,
                "single_copy_verified": self.single_copy_verified,
                "hot_only_unarchived": self.hot_only_unarchived,
                "dual_copy_percent": self.dual_copy_percent,
            },
            "warnings": list(self.warnings),
            "extra": dict(self.extra),
        }


class BackupSource(Protocol):
    """Plug-and-play contract implemented by NAS directories, Immich, Paperless, Nextcloud, etc."""

    name: str
    kind: str
    volume_id: str

    def inspect(self, *, scan_disk: bool = True) -> SourceInspection: ...

    def scan(self) -> ScanStats: ...

    def sync_metadata(self) -> dict[str, Any]: ...

    def stage_backup(
        self,
        *,
        pair_id: str | None = None,
        pack_small: bool = True,
    ) -> StagingResult: ...


class SourceRegistry:
    """Registry managing all configured `BackupSource` plugins."""

    def __init__(self) -> None:
        self._sources: dict[str, BackupSource] = {}

    def register(self, source: BackupSource) -> None:
        self._sources[source.name.lower()] = source

    def get(self, name: str) -> BackupSource:
        key = name.lower()
        if key not in self._sources:
            available = ", ".join(sorted(self._sources.keys())) or "none"
            raise KeyError(f"BackupSource {name!r} is not registered (available: {available}).")
        return self._sources[key]

    def list_sources(self) -> list[BackupSource]:
        return [self._sources[k] for k in sorted(self._sources.keys())]

    def names(self) -> list[str]:
        return sorted(self._sources.keys())

    def discover_entry_points(
        self,
        *,
        group: str = "amberindex.sources",
        factory_kwargs: dict[str, Any] | None = None,
    ) -> int:
        loaded = 0
        kwargs = factory_kwargs or {}
        for ep in importlib_metadata.entry_points(group=group):
            obj = ep.load()
            source = obj(**kwargs) if callable(obj) else obj
            self.register(source)
            loaded += 1
        return loaded
