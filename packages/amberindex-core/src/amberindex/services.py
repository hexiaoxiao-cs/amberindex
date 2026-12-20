"""Shared application service layer unifying CLI and Web UI orchestration.

Eliminates duplicated wiring across `cli.py` and `web/` by centralizing:
- Component factories (`build_scanner`, `build_projector`, `build_eviction_engine`)
- Locality-aware query embedding and Meilisearch search + live PostgreSQL SoT enrichment
- Unified policy evaluation across all configured endpoints (`config.iter_endpoints()`)
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from amberindex.catalog import CatalogStore
from amberindex.config import AmberindexConfig
from amberindex.desensitize import build_desensitizer, get_desensitizer_status
from amberindex.fs_utils import DiskUsage, get_filesystem_usage
from amberindex.notify import Notifier
from amberindex.policy import PrivacyDecision, PrivacyPolicy, PrivacyTier
from amberindex.projector import MeilisearchProjector, SearchIndexClient
from amberindex.scanner import Scanner
from amberindex.sources import SourceRegistry, build_default_source_registry
from amberindex.storage_guard import collect_readonly_storage_roots

_EMBED_CLIENT_LOCK = threading.Lock()
_EMBED_CLIENT_CACHE: dict[tuple[str | None, float, bool], httpx.Client] = {}


def _get_pooled_embed_client(cfg: AmberindexConfig) -> httpx.Client:
    from amberindex.plugins.qwen4_plugin import build_ai_http_client

    ca_path = cfg.ai.embedding_ca_cert_file or cfg.ai.ca_cert_file
    timeout = min(15.0, float(cfg.ai.timeout_seconds))
    key = (str(ca_path) if ca_path is not None else None, timeout, bool(cfg.ai.trust_env))
    with _EMBED_CLIENT_LOCK:
        client = _EMBED_CLIENT_CACHE.get(key)
        if client is None:
            client = build_ai_http_client(cfg.ai, for_embeddings=True, timeout=timeout)
            _EMBED_CLIENT_CACHE[key] = client
        return client


def embed_query_via_ai(
    cfg: AmberindexConfig, query: str, *, _already_desensitized: bool = False
) -> list[float] | None:
    """Call configured OpenAI-compatible embeddings endpoint using a pooled HTTP client."""
    if not cfg.ai.embedding_enabled:
        return None
    try:
        q_text = query
        if (
            not _already_desensitized
            and cfg.ai.locality == "remote"
            and cfg.privacy.desensitize_remote_requests
        ):
            q_text = build_desensitizer(privacy_config=cfg.privacy).desensitize_text(q_text)
        embed_base = (cfg.ai.embedding_base_url or cfg.ai.base_url).rstrip("/")
        embed_key = cfg.ai.embedding_api_key or cfg.ai.api_key
        url = embed_base + "/embeddings"
        headers = {
            "Authorization": f"Bearer {embed_key}",
            "Content-Type": "application/json",
        }
        client = _get_pooled_embed_client(cfg)
        resp = client.post(
            url,
            json={"model": cfg.ai.embedding_model, "input": q_text},
            headers=headers,
        )
        if resp.status_code in {404, 501}:
            return None
        resp.raise_for_status()
        return [float(x) for x in resp.json()["data"][0]["embedding"]]
    except Exception:
        return None


@dataclass(slots=True)
class AmberindexServices:
    """Shared dependency-injected application facade backing CLI and Web UI."""

    config: AmberindexConfig
    policy: PrivacyPolicy
    store: CatalogStore
    search_client: SearchIndexClient
    notifier: Notifier
    volume_roots: dict[str, Path] = field(default_factory=dict)
    usage_provider: Callable[[Path], DiskUsage] = get_filesystem_usage
    embed_query_fn: Callable[[str], list[float] | None] | None = None

    def build_scanner(self) -> Scanner:
        priv = self.config.privacy
        return Scanner(
            self.store,
            self.policy,
            artifacts_root=self.config.paths.artifacts_root,
            chunk_size=self.config.worker.scanner_chunk_bytes,
            allow_sensitive_on_local=priv.allow_sensitive_on_local,
            tika_locality=self.config.tika.locality,
            remote_tier0_policy=priv.remote_tier0_policy,
            readonly_roots=collect_readonly_storage_roots(self.config),
            hash_workers=self.config.worker.scanner_hash_workers,
        )

    def build_projector(self) -> MeilisearchProjector:
        cfg = self.config
        priv = cfg.privacy
        return MeilisearchProjector(
            self.store,
            self.search_client,
            index_name=cfg.meilisearch.index_name,
            embedding_dimensions=cfg.meilisearch.embedding_dimensions,
            locality=cfg.meilisearch.locality,
            allow_sensitive_on_local=priv.allow_sensitive_on_local,
            desensitize_remote_requests=priv.desensitize_remote_requests,
            remote_tier0_policy=priv.remote_tier0_policy,
            custom_redact_patterns=priv.custom_redact_patterns,
            privacy_config=priv,
        )

    def build_eviction_engine(self) -> Any:
        try:
            from amberindex.tape.watermark import EvictionEngine
        except ModuleNotFoundError as exc:
            raise RuntimeError(
                "EvictionEngine requires the `amberindex-archiver` package "
                "(not installed on read-only search nodes)."
            ) from exc
        return EvictionEngine(
            self.store,
            self.config,
            self.notifier,
            usage_provider=self.usage_provider,
        )

    def build_source_registry(self) -> SourceRegistry:
        return build_default_source_registry(
            store=self.store,
            config=self.config,
            policy=self.policy,
            notifier=self.notifier,
            volume_roots=self.volume_roots,
        )

    def embed_query(self, query: str) -> list[float] | None:
        q_text = query
        desensitized = False
        if self.config.ai.locality == "remote" and self.config.privacy.desensitize_remote_requests:
            q_text = build_desensitizer(privacy_config=self.config.privacy).desensitize_text(q_text)
            desensitized = True
        if self.embed_query_fn is not None:
            return self.embed_query_fn(q_text)
        return embed_query_via_ai(self.config, q_text, _already_desensitized=desensitized)

    def search_raw(
        self,
        query: str,
        *,
        filters: dict[str, Any] | None = None,
        hybrid: bool = False,
        limit: int = 20,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Run locality-safe Meilisearch search returning `(hits, used_hybrid)`."""
        query_vec: list[float] | None = None
        used_hybrid = False
        if hybrid and query.strip():
            query_vec = self.embed_query(query)
            used_hybrid = query_vec is not None

        search_q = query
        if (
            self.config.meilisearch.locality == "remote"
            and self.config.privacy.desensitize_remote_requests
        ):
            search_q = build_desensitizer(privacy_config=self.config.privacy).desensitize_text(
                query
            )

        hits = self.search_client.search(
            self.config.meilisearch.index_name,
            search_q,
            filters=filters or None,
            vector=query_vec,
            hybrid=used_hybrid,
            limit=limit,
        )
        return hits, used_hybrid

    def reindex(self, *, full: bool = True) -> int:
        return self.build_projector().reindex_all(full=full)

    def describe_endpoints(self) -> dict[str, Any]:
        """Build the unified configured endpoint locality matrix + desensitizer status."""
        priv = self.config.privacy
        rows: list[dict[str, Any]] = []
        for ep in self.config.iter_endpoints():
            if ep.is_notification:
                t0_mode = "allow" if ep.locality == "local" else "desensitize"
            elif ep.key == "web":
                t0_mode = (
                    ("allow" if priv.allow_sensitive_on_local else "block")
                    if ep.locality == "local"
                    else "block"
                )
            else:
                t0_mode = (
                    ("allow" if priv.allow_sensitive_on_local else "block")
                    if ep.locality == "local"
                    else priv.remote_tier0_policy
                )
            rows.append(
                {
                    "key": ep.key,
                    "name": ep.name,
                    "target": ep.target,
                    "locality": ep.locality,
                    "desensitize_outbound": (
                        ep.locality == "remote" and priv.desensitize_remote_requests
                    ),
                    "sensitive_tier0": t0_mode,
                }
            )
        return {
            "privacy": {
                "allow_sensitive_on_local": priv.allow_sensitive_on_local,
                "desensitize_remote_requests": priv.desensitize_remote_requests,
                "remote_tier0_policy": priv.remote_tier0_policy,
                "custom_redact_patterns_count": len(priv.custom_redact_patterns),
            },
            "desensitizer": get_desensitizer_status(priv),
            "endpoints": rows,
        }

    def evaluate_policy(
        self,
        path: str,
        *,
        mime_type: str | None = None,
        is_dir: bool = False,
    ) -> tuple[PrivacyDecision, dict[str, dict[str, Any]]]:
        """Classify a path and evaluate locality-aware decisions for every configured endpoint."""
        decision = self.policy.classify(
            path,
            mime_type=mime_type,
            root=self.config.paths.nas_hot_root,
            is_dir=is_dir,
        )
        priv = self.config.privacy
        ep_results: dict[str, dict[str, Any]] = {}
        for ep in self.config.iter_endpoints():
            if ep.is_notification:
                continue
            ep_dec = self.policy.evaluate_endpoint(
                decision.tier,
                locality=ep.locality,
                requires_tier2=ep.requires_tier2,
                allow_sensitive_on_local=priv.allow_sensitive_on_local,
                desensitize_remote_requests=priv.desensitize_remote_requests,
                remote_tier0_policy=priv.remote_tier0_policy,
            )
            mode = (
                "deny"
                if not ep_dec.allowed
                else ("desensitize" if ep_dec.must_desensitize else "allow_local")
            )
            ep_results[ep.key] = {
                "locality": ep.locality,
                "allowed": ep_dec.allowed,
                "must_desensitize": ep_dec.must_desensitize,
                "mode": mode,
                "reason": ep_dec.reason,
            }
        return decision, ep_results

    def can_expose_tier0_on_web(self) -> bool:
        return (
            self.config.web.locality == "local"
            and self.config.privacy.allow_sensitive_on_local
        )

    def must_desensitize_web(self) -> bool:
        return (
            self.config.web.locality == "remote"
            and self.config.privacy.desensitize_remote_requests
        )

    def sanitize_object_tier(self, tier: int) -> PrivacyTier:
        return PrivacyTier(tier)
