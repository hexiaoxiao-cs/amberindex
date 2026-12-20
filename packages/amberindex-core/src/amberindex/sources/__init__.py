"""Plug-and-play backup sources (`nas-hot`, NAS volumes & entry-point connector plugins)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from amberindex.catalog import CatalogStore
from amberindex.config import AmberindexConfig
from amberindex.notify import Notifier
from amberindex.policy import PrivacyPolicy
from amberindex.sources.base import BackupSource, SourceInspection, SourceRegistry
from amberindex.sources.posix import PosixDirectorySource

try:
    from amberindex.connectors.immich_source import ImmichSource as _ImmichSource
except ModuleNotFoundError:
    _ImmichSource = None  # type: ignore[assignment,misc]

ImmichSource: Any = _ImmichSource


def build_default_source_registry(
    *,
    store: CatalogStore,
    config: AmberindexConfig,
    policy: PrivacyPolicy,
    notifier: Notifier | None = None,
    volume_roots: dict[str, Path] | None = None,
    discover_entry_points: bool = True,
) -> SourceRegistry:
    """Create a `SourceRegistry` populated with POSIX NAS sources plus installed connectors."""
    registry = SourceRegistry()
    nas_root = (volume_roots or {}).get("NAS-HOT", config.paths.nas_hot_root)
    registry.register(
        PosixDirectorySource(
            name="nas-hot",
            volume_id="NAS-HOT",
            root_dir=nas_root,
            store=store,
            config=config,
            policy=policy,
        )
    )
    for nas_vol in config.nas_volumes:
        vol_root = (volume_roots or {}).get(nas_vol.volume_id, nas_vol.path)
        registry.register(
            PosixDirectorySource(
                name=nas_vol.name,
                volume_id=nas_vol.volume_id,
                root_dir=vol_root,
                store=store,
                config=config,
                policy=policy,
                default_pair_id=nas_vol.default_pair_id,
                exclude_dir_names=nas_vol.exclude_dirs,
                label=nas_vol.label,
            )
        )
    if discover_entry_points:
        registry.discover_entry_points(
            factory_kwargs={
                "store": store,
                "config": config,
                "policy": policy,
                "notifier": notifier,
            }
        )
    # Fallback when `amberindex-connectors` is on PYTHONPATH without installed entry-point dist-info
    if "immich" not in registry.names() and _ImmichSource is not None:
        registry.register(
            _ImmichSource(
                store=store,
                config=config,
                policy=policy,
                notifier=notifier,
            )
        )
    return registry


__all__ = [
    "BackupSource",
    "ImmichSource",
    "PosixDirectorySource",
    "SourceInspection",
    "SourceRegistry",
    "build_default_source_registry",
]
