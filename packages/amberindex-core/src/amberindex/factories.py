"""Centralized swappable provider factories for Catalog, Search, and Notification backends.

Every core infrastructure dependency in AmberIndex sits behind a `typing.Protocol`:
- `CatalogStore` (`entry_points` group `amberindex.catalog_stores`, default `"postgres"`)
- `SearchIndexClient` (`entry_points` group `amberindex.search_clients`, default `"meilisearch"`)
- `Notifier` (`entry_points` group `amberindex.notifiers`, default `"ntfy"` | `"null"`)

Third-party packages can register drop-in replacements via `[project.entry-points."..."]`
and select them purely in `amberindex.yaml` (`database.provider`, `meilisearch.provider`,
`ntfy.provider`) with zero changes to CLI, Web UI, or Worker code.
"""

from __future__ import annotations

from importlib import metadata as importlib_metadata
from typing import Any

from amberindex.catalog import CatalogStore, PostgresCatalogStore
from amberindex.config import AmberindexConfig
from amberindex.db import Database
from amberindex.notify import Notifier, NtfyNotifier, NullNotifier
from amberindex.projector import MeilisearchAdapter, SearchIndexClient


def _load_provider_entry_point(group: str, provider_name: str) -> Any | None:
    """Resolve a named provider factory from `importlib.metadata.entry_points`."""
    target = provider_name.strip().lower()
    for ep in importlib_metadata.entry_points(group=group):
        if ep.name.strip().lower() == target:
            return ep.load()
    return None


def build_catalog_store(
    config: AmberindexConfig,
    *,
    db: Database | None = None,
    open_pool: bool = True,
    provider: str | None = None,
) -> tuple[CatalogStore, Database | None]:
    """Instantiate the configured `CatalogStore` and optional owned `Database` handle."""
    selected = (provider or config.database.provider or "postgres").strip().lower()
    if selected == "postgres":
        owned_db = (
            db if db is not None else Database.from_config(config.database, open_pool=open_pool)
        )
        return PostgresCatalogStore(owned_db), (None if db is not None else owned_db)

    factory = _load_provider_entry_point("amberindex.catalog_stores", selected)
    if factory is None:
        raise ValueError(
            f"Unknown catalog store provider {selected!r}. Register an entry point under "
            "`amberindex.catalog_stores` or use 'postgres'."
        )
    store = factory(config=config) if callable(factory) else factory
    return store, None


def build_search_client(
    config: AmberindexConfig,
    *,
    provider: str | None = None,
) -> SearchIndexClient:
    """Instantiate the configured `SearchIndexClient` (default: `MeilisearchAdapter`)."""
    selected = (provider or config.meilisearch.provider or "meilisearch").strip().lower()
    if selected == "meilisearch":
        return MeilisearchAdapter(config.meilisearch.url, config.meilisearch.api_key)

    factory = _load_provider_entry_point("amberindex.search_clients", selected)
    if factory is None:
        raise ValueError(
            f"Unknown search client provider {selected!r}. Register an entry point under "
            "`amberindex.search_clients` or use 'meilisearch'."
        )
    return factory(config=config) if callable(factory) else factory


def build_notifier(
    config: AmberindexConfig,
    *,
    provider: str | None = None,
) -> Notifier:
    """Instantiate the configured `Notifier` (default: `NtfyNotifier`, or `'null'`)."""
    selected = (provider or config.ntfy.provider or "ntfy").strip().lower()
    if selected == "null" or not config.ntfy.enabled:
        return NullNotifier()
    if selected == "ntfy":
        return NtfyNotifier(
            config.ntfy,
            desensitize_remote=config.privacy.desensitize_remote_requests,
            custom_redact_patterns=config.privacy.custom_redact_patterns,
            privacy_config=config.privacy,
        )

    factory = _load_provider_entry_point("amberindex.notifiers", selected)
    if factory is None:
        raise ValueError(
            f"Unknown notifier provider {selected!r}. Register an entry point under "
            "`amberindex.notifiers` or use 'ntfy' / 'null'."
        )
    return factory(config=config) if callable(factory) else factory


__all__ = [
    "build_catalog_store",
    "build_notifier",
    "build_search_client",
]
