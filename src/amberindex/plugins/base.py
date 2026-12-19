"""ExtractorPlugin protocol, context guardrails, and plugin registry."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol

from amberindex.config import AmberindexConfig
from amberindex.policy import PrivacyPolicy, PrivacyTier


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
    """Plug-and-play extractor contract for Stage 1 and Stage 2 plugins."""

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


class PluginRegistry:
    """Registry storing Stage 1 and Stage 2 `ExtractorPlugin` instances."""

    def __init__(self) -> None:
        self._plugins: dict[str, ExtractorPlugin] = {}

    def register(self, plugin: ExtractorPlugin) -> None:
        self._plugins[plugin.name] = plugin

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
