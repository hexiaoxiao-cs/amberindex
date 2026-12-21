"""Plug-and-play Stage 1 and Stage 2 extractor plugins and default registry builder."""

from amberindex.plugins.base import (
    ArtifactOutput,
    ExtractionContext,
    ExtractionResult,
    ExtractorPlugin,
    PluginRegistry,
    immich_search_fields,
)
from amberindex.plugins.exiftool_plugin import ExifToolPlugin
from amberindex.plugins.proxy_plugin import ProxyPlugin
from amberindex.plugins.qwen4_plugin import Qwen4EmbedderPlugin, Qwen4UnderstandPlugin
from amberindex.plugins.tika_plugin import TikaPlugin


def build_default_registry(*, discover_entry_points: bool = True) -> PluginRegistry:
    """Build a `PluginRegistry` with all built-in extractors plus installed entry-point plugins."""
    registry = PluginRegistry()
    registry.register(ExifToolPlugin())
    registry.register(TikaPlugin())
    registry.register(ProxyPlugin())
    registry.register(Qwen4UnderstandPlugin())
    registry.register(Qwen4EmbedderPlugin())
    registry.register_search_mapper("immich", immich_search_fields)
    if discover_entry_points:
        registry.discover_entry_points()
    return registry


__all__ = [
    "ArtifactOutput",
    "ExifToolPlugin",
    "ExtractionContext",
    "ExtractionResult",
    "ExtractorPlugin",
    "PluginRegistry",
    "ProxyPlugin",
    "Qwen4EmbedderPlugin",
    "Qwen4UnderstandPlugin",
    "TikaPlugin",
    "build_default_registry",
    "immich_search_fields",
]
