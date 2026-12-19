"""Plug-and-play Stage 1 (deterministic) and Stage 2 (local AI) extractor plugins."""

from amberindex.plugins.base import (
    ArtifactOutput,
    ExtractionContext,
    ExtractionResult,
    ExtractorPlugin,
    PluginRegistry,
)

__all__ = [
    "ArtifactOutput",
    "ExtractionContext",
    "ExtractionResult",
    "ExtractorPlugin",
    "PluginRegistry",
]
