"""Strictly read-only external catalog & source connectors (Immich, Bareos, Remote NAS verify)."""

from __future__ import annotations

from amberindex.connectors.immich_source import ImmichSource, create_immich_source
from amberindex.remote_nas_observer import RemoteNasObserver, RemoteVerifyResult

__all__ = [
    "ImmichSource",
    "RemoteNasObserver",
    "RemoteVerifyResult",
    "create_immich_source",
]
