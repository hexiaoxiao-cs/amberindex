"""Strictly read-only external catalog and backup source connectors (Immich, Bareos)."""

from __future__ import annotations

from amberindex.connectors.immich_source import ImmichSource, create_immich_source

__all__ = [
    "ImmichSource",
    "create_immich_source",
]
