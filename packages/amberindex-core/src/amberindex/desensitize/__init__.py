"""Modular outbound desensitization package (deterministic secrets + Microsoft Presidio NER)."""

from amberindex.desensitize.base import (
    DEFAULT_PRESIDIO_ENTITIES,
    SENSITIVE_METADATA_KEYS,
    DesensitizationReport,
    RedactionBackend,
)
from amberindex.desensitize.pipeline import (
    Desensitizer,
    build_desensitizer,
    discover_redaction_entry_points,
    get_desensitizer_status,
)
from amberindex.desensitize.presidio_http import PresidioHttpBackend
from amberindex.desensitize.presidio_local import PresidioLocalBackend
from amberindex.desensitize.regex_backend import DeterministicRegexBackend

__all__ = [
    "DEFAULT_PRESIDIO_ENTITIES",
    "SENSITIVE_METADATA_KEYS",
    "DesensitizationReport",
    "Desensitizer",
    "DeterministicRegexBackend",
    "PresidioHttpBackend",
    "PresidioLocalBackend",
    "RedactionBackend",
    "build_desensitizer",
    "discover_redaction_entry_points",
    "get_desensitizer_status",
]
