"""ExtractorPlugin protocol, self-describing metadata hooks, context guardrails & registry."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import Any, Literal, Protocol

from amberindex.config import AmberindexConfig, EndpointLocality
from amberindex.policy import PrivacyPolicy, PrivacyTier

SearchFieldMapper = Callable[[dict[str, Any]], dict[str, Any]]


@dataclass(frozen=True, slots=True)
class ArtifactOutput:
    """Online proxy artifact produced by a Stage 1 plugin."""

    artifact_type: str
    rel_path: str
    size_bytes: int
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ExtractionResult:
    """Structured output returned by an `ExtractorPlugin`."""

    payload: dict[str, Any] = field(default_factory=dict)
    artifacts: tuple[ArtifactOutput, ...] = field(default_factory=tuple)
    model_id: str | None = None
    prompt_hash: str | None = None
    token_usage: dict[str, Any] | None = None
    embedding: tuple[float, ...] | None = None
    embedding_model_id: str | None = None
    skipped: bool = False
    skip_reason: str | None = None


@dataclass(slots=True)
class ExtractionContext:
    """Runtime context passed to every plugin, enforcing Invariant 2 (Zero Random Reads on Tape)."""

    sha256: str
    rel_path: str
    mime_type: str
    size_bytes: int
    privacy_tier: PrivacyTier
    artifacts_root: Path
    config: AmberindexConfig
    policy: PrivacyPolicy
    source_path: Path | None = None
    existing_artifacts: dict[str, Path] = field(default_factory=dict)
    existing_enrichments: dict[str, dict[str, Any]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.source_path is not None:
            ltfs_root = self.config.paths.ltfs_mountpoint.resolve()
            resolved_src = self.source_path.resolve()
            if resolved_src == ltfs_root or ltfs_root in resolved_src.parents:
                raise ValueError(
                    "Invariant 2 violation: Extractors MUST NEVER read files from mounted LTFS "
                    f"tape path {resolved_src} (ltfs_mountpoint={ltfs_root})."
                )


class ExtractorPlugin(Protocol):
    """Self-describing plug-and-play extractor contract for Stage 1 and Stage 2 plugins.

    Plugins may also optionally implement:
    - `depends_on: tuple[str, ...]` for intra-stage DAG ordering (e.g. `("qwen4_understand",)`).
    - `endpoint_locality(config: AmberindexConfig) -> EndpointLocality` (defaults to `"local"`).
    - `to_search_fields(payload: dict[str, Any]) -> dict[str, Any]` for Meilisearch projection.
    """

    name: str
    version: int
    stage: Literal[1, 2]
    min_privacy_tier: int
    mime_prefixes: tuple[str, ...]

    def run(self, ctx: ExtractionContext) -> ExtractionResult: ...


def mime_matches(mime_type: str, prefixes: tuple[str, ...]) -> bool:
    if not prefixes or "" in prefixes or "*" in prefixes:
        return True
    norm = mime_type.split(";", 1)[0].strip().lower()
    return any(norm.startswith(p.lower()) for p in prefixes)


def immich_search_fields(payload: dict[str, Any]) -> dict[str, Any]:
    """Map `immich` enrichment payload into Meilisearch searchable fields."""
    fields: dict[str, Any] = {}
    if payload.get("description"):
        fields["summary"] = str(payload["description"])
    people = [str(p) for p in (payload.get("people") or []) if p]
    if people:
        fields["entities"] = people
    tags = [str(a) for a in (payload.get("albums") or []) if a]
    if payload.get("is_favorite") and "favorite" not in tags:
        tags.append("favorite")
    if tags:
        fields["tags"] = tags
    return fields


class PluginRegistry:
    """Self-describing registry driving Stage 1/2 DAG scheduling and Stage 3 search projection."""

    def __init__(self) -> None:
        self._plugins: dict[str, ExtractorPlugin] = {}
        self._search_mappers: dict[str, SearchFieldMapper] = {}

    def register(self, plugin: ExtractorPlugin) -> None:
        self._plugins[plugin.name] = plugin
        mapper = getattr(plugin, "to_search_fields", None)
        if callable(mapper):
            self._search_mappers[plugin.name] = mapper

    def register_search_mapper(self, plugin_name: str, mapper: SearchFieldMapper) -> None:
        """Register a search-field mapper for external enrichment sources (e.g. `immich`)."""
        self._search_mappers[plugin_name] = mapper

    def discover_entry_points(self, group: str = "amberindex.plugins") -> int:
        """Load third-party plugins exposed via Python package `entry_points`."""
        loaded = 0
        for ep in importlib_metadata.entry_points(group=group):
            obj = ep.load()
            plugin = obj() if callable(obj) else obj
            self.register(plugin)
            loaded += 1
        return loaded

    def get(self, name: str) -> ExtractorPlugin:
        if name not in self._plugins:
            raise KeyError(f"Plugin {name!r} is not registered.")
        return self._plugins[name]

    def list_by_stage(self, stage: Literal[1, 2]) -> list[ExtractorPlugin]:
        return [p for p in self._plugins.values() if p.stage == stage]

    def names_for_stage(self, stage: Literal[1, 2]) -> list[str]:
        return [p.name for p in self.list_by_stage(stage)]

    def all_plugins(self) -> list[ExtractorPlugin]:
        return list(self._plugins.values())

    def plugin_depends_on(self, plugin_name: str) -> tuple[str, ...]:
        plugin = self._plugins.get(plugin_name)
        if plugin is None:
            return ()
        deps = getattr(plugin, "depends_on", ())
        return tuple(str(d) for d in deps)

    def stage_root_plugins(self, stage: Literal[1, 2]) -> list[ExtractorPlugin]:
        """Return plugins in `stage` with no intra-stage dependencies (`depends_on == ()`)."""
        return [p for p in self.list_by_stage(stage) if not self.plugin_depends_on(p.name)]

    def downstream_plugins(
        self,
        completed_plugin: str,
        *,
        stage: Literal[1, 2],
        completed_names: set[str] | None = None,
    ) -> list[ExtractorPlugin]:
        """Return plugins in `stage` that depend on `completed_plugin` and are now unblocked."""
        done = set(completed_names or ()) | {completed_plugin}
        ready: list[ExtractorPlugin] = []
        for plugin in self.list_by_stage(stage):
            deps = self.plugin_depends_on(plugin.name)
            if completed_plugin in deps and all(d in done for d in deps):
                ready.append(plugin)
        return ready

    def plugin_locality(
        self,
        plugin_name: str,
        config: AmberindexConfig,
    ) -> EndpointLocality:
        """Query the plugin's own `endpoint_locality(config)` hook (defaults to `'local'`)."""
        plugin = self._plugins.get(plugin_name)
        if plugin is not None:
            loc_fn = getattr(plugin, "endpoint_locality", None)
            if callable(loc_fn):
                res = loc_fn(config)
                return "remote" if res == "remote" else "local"
        return "local"

    def merge_search_fields(
        self, enrichments_by_plugin: dict[str, dict[str, Any]]
    ) -> dict[str, Any]:
        """Project versioned plugin enrichments into a merged Meilisearch field dictionary."""
        merged: dict[str, Any] = {}
        entities: list[str] = []
        tags: list[str] = []

        # Run registered plugin mappers (deterministic order: qwen4/primary AI first for summaries)
        ordered_names = sorted(
            enrichments_by_plugin.keys(),
            key=lambda n: (0 if n == "qwen4_understand" else 1, n),
        )
        for pname in ordered_names:
            payload = enrichments_by_plugin[pname]
            mapper = self._search_mappers.get(pname)
            if mapper is None:
                continue
            contrib = mapper(payload)
            if not isinstance(contrib, dict):
                continue
            for key, val in contrib.items():
                if val is None or val == "" or val == []:
                    continue
                if key == "entities" and isinstance(val, list):
                    for item in val:
                        s = str(item)
                        if s and s not in entities:
                            entities.append(s)
                elif key == "tags" and isinstance(val, list):
                    for item in val:
                        s = str(item)
                        if s and s not in tags:
                            tags.append(s)
                elif key == "text_content":
                    prev = str(merged.get("text_content") or "")
                    merged["text_content"] = f"{prev}\n{val}".strip() if prev else str(val)
                elif key not in merged:
                    merged[key] = val

        if entities:
            merged["entities"] = entities
        if tags:
            merged["tags"] = tags
        return merged
