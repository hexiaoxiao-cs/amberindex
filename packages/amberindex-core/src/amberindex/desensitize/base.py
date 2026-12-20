"""Shared protocols, report types, and protected-span utilities for outbound desensitization."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Protocol

# Keys in metadata/EXIF dicts whose values are unconditionally redacted before remote transit.
SENSITIVE_METADATA_KEYS: frozenset[str] = frozenset(
    {
        "gps_latitude",
        "gps_longitude",
        "gpslatitude",
        "gpslongitude",
        "gpsposition",
        "gpsaltitude",
        "serialnumber",
        "internalserialnumber",
        "ownername",
        "artist",
        "author",
        "tika_author",
        "creator",
        "password",
        "secret",
        "token",
        "api_key",
        "apikey",
        "private_key",
        "ssn",
    }
)

DEFAULT_PRESIDIO_ENTITIES: tuple[str, ...] = (
    "PERSON",
    "LOCATION",
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "CREDIT_CARD",
    "IBAN_CODE",
    "US_SSN",
    "US_PASSPORT",
    "US_DRIVER_LICENSE",
    "US_BANK_NUMBER",
    "US_ITIN",
    "MEDICAL_LICENSE",
    "CRYPTO",
    "IP_ADDRESS",
    "NRP",
)

# Chunk size for Presidio/spaCy to prevent Vocab memory growth on long extracted documents.
PRESIDIO_MAX_CHUNK_CHARS = 8_000

# Spans that NER backends MUST NEVER overwrite (our placeholders + 64-hex SHA-256 file IDs).
PROTECTED_SPAN_RE = re.compile(
    r"\[REDACTED(?:_[A-Z0-9]+)*\]|(?<![0-9A-Fa-f])[0-9a-fA-F]{64}(?![0-9A-Fa-f])"
)
CJK_RE = re.compile(r"[\u4e00-\u9fff]")
LATIN_RE = re.compile(r"[A-Za-z]")


@dataclass(slots=True)
class DesensitizationReport:
    """Tracks redaction counts by category for auditability and UI previews."""

    counts: dict[str, int] = field(default_factory=dict)

    def add(self, category: str, count: int = 1) -> None:
        if count > 0:
            self.counts[category] = self.counts.get(category, 0) + count

    @property
    def total_redactions(self) -> int:
        return sum(self.counts.values())


class RedactionBackend(Protocol):
    """Plug-and-play text redaction stage invoked sequentially by `Desensitizer`."""

    name: str

    def redact_text(
        self,
        text: str,
        *,
        report: DesensitizationReport | None = None,
    ) -> str: ...


def split_chunks(text: str, max_chars: int = PRESIDIO_MAX_CHUNK_CHARS) -> list[str]:
    """Split large text into <= `max_chars` slices on newline boundaries (preserving exact text)."""
    if len(text) <= max_chars:
        return [text]
    chunks: list[str] = []
    start = 0
    n = len(text)
    while start < n:
        end = min(start + max_chars, n)
        if end < n:
            nl = text.rfind("\n", start, end)
            if nl > start:
                end = nl + 1
        chunks.append(text[start:end])
        start = end
    return chunks


def overlaps_any(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    return any(start < s_end and end > s_start for s_start, s_end in spans)


def select_languages_for_chunk(chunk: str, languages: Sequence[str]) -> list[str]:
    """Choose active Presidio/spaCy languages for a text chunk based on CJK/Latin scripts."""
    selected: list[str] = []
    has_cjk = bool(CJK_RE.search(chunk))
    has_latin = bool(LATIN_RE.search(chunk))
    if has_cjk and "zh" in languages:
        selected.append("zh")
    for lang in languages:
        if lang == "zh":
            continue
        if has_latin or not selected:
            selected.append(lang)
    if not selected and languages:
        selected.append(languages[0])
    return selected


def apply_span_redactions(
    text: str,
    detections: list[tuple[int, int, str, float]],
    *,
    report: DesensitizationReport | None = None,
    category_prefix: str = "presidio",
) -> str:
    """Resolve overlapping spans (highest score, then longest) and substitute placeholders."""
    if not detections:
        return text

    protected = [(m.start(), m.end()) for m in PROTECTED_SPAN_RE.finditer(text)]
    candidates = [
        d for d in detections if d[0] < d[1] and not overlaps_any(d[0], d[1], protected)
    ]
    if not candidates:
        return text

    candidates.sort(key=lambda item: (-item[3], -(item[1] - item[0]), item[0]))
    accepted: list[tuple[int, int, str, float]] = []
    accepted_spans: list[tuple[int, int]] = []
    for start, end, entity_type, score in candidates:
        if not overlaps_any(start, end, accepted_spans):
            accepted.append((start, end, entity_type, score))
            accepted_spans.append((start, end))

    accepted.sort(key=lambda item: item[0])
    out_parts: list[str] = []
    cursor = 0
    for start, end, entity_type, _score in accepted:
        out_parts.append(text[cursor:start])
        norm_entity = re.sub(r"[^A-Z0-9]+", "_", entity_type.upper()).strip("_") or "PII"
        out_parts.append(f"[REDACTED_{norm_entity}]")
        if report is not None:
            report.add(f"{category_prefix}:{norm_entity}", 1)
        cursor = end
    out_parts.append(text[cursor:])
    return "".join(out_parts)
