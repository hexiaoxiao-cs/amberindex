"""Outbound desensitization (PII, credential, GPS, and sensitive-path redaction) engine.

Whenever any AmberIndex component targets an endpoint configured with `locality: remote`,
all outbound text, metadata dictionaries, prompts, search documents, and notifications pass
through this module BEFORE leaving the local host.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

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

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_GENERIC_API_KEY_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
)
_KV_SECRET_RE = re.compile(
    r"(?i)(\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|"
    r"private[_-]?key|seedphrase|recovery[_-]?code)\b\s*[:=]\s*)([^\s,;\"']{4,})"
)
_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_CN_ID_RE = re.compile(
    r"\b[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b"
)
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\w)"
    r"|\b1[3-9]\d{9}\b"
)
_CARD_CANDIDATE_RE = re.compile(r"(?<!\w)(?:\d[ -]?){13,19}(?!\w)")
_SENSITIVE_PATH_SEGMENT_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(tax|taxes|finance|bank|banking|id_docs|passport|medical|health|legal|"
    r"private|secrets|ssn|password|secret|recovery|seedphrase)(?![A-Za-z0-9])"
)


def _passes_luhn(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    parity = len(digits) % 2
    for idx, ch in enumerate(digits):
        d = int(ch)
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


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


class Desensitizer:
    """Redacts PII, secrets, GPS coordinates, and sensitive path segments for remote endpoints."""

    def __init__(self, *, custom_patterns: Sequence[str] = ()) -> None:
        self._custom_res = tuple(re.compile(p) for p in custom_patterns if p.strip())

    def desensitize_text(
        self,
        text: str,
        *,
        report: DesensitizationReport | None = None,
    ) -> str:
        """Redact sensitive secrets & PII patterns from free-form text."""
        if not text:
            return text

        out = text

        def _sub(pattern: re.Pattern[str], replacement: str, category: str) -> None:
            nonlocal out
            out, n = pattern.subn(replacement, out)
            if report is not None and n:
                report.add(category, n)

        # 1. Cryptographic & credential secrets first (longest/multi-line patterns)
        _sub(_PEM_PRIVATE_KEY_RE, "[REDACTED_PRIVATE_KEY]", "private_key")
        _sub(_JWT_RE, "[REDACTED_JWT]", "jwt")
        _sub(_AWS_KEY_RE, "[REDACTED_AWS_KEY]", "api_key")
        _sub(_GENERIC_API_KEY_RE, "[REDACTED_API_KEY]", "api_key")

        out, n_kv = _KV_SECRET_RE.subn(r"\1[REDACTED_SECRET]", out)
        if report is not None and n_kv:
            report.add("credential", n_kv)

        # 2. Government IDs & financial identifiers
        _sub(_SSN_RE, "[REDACTED_SSN]", "ssn")
        _sub(_CN_ID_RE, "[REDACTED_NATIONAL_ID]", "national_id")
        _sub(_IBAN_RE, "[REDACTED_IBAN]", "iban")

        # 3. Payment card numbers verified via Luhn check to avoid false positives on timestamps
        def _card_repl(match: re.Match[str]) -> str:
            raw = match.group(0)
            digits = re.sub(r"[ -]", "", raw)
            if _passes_luhn(digits):
                if report is not None:
                    report.add("payment_card", 1)
                return "[REDACTED_CARD]"
            return raw

        out = _CARD_CANDIDATE_RE.sub(_card_repl, out)

        # 4. Contact identifiers
        _sub(_EMAIL_RE, "[REDACTED_EMAIL]", "email")
        _sub(_PHONE_RE, "[REDACTED_PHONE]", "phone")

        # 5. User-defined custom regex rules
        for idx, custom_re in enumerate(self._custom_res, start=1):
            _sub(custom_re, "[REDACTED_CUSTOM]", f"custom_{idx}")

        return out

    def desensitize_path(
        self,
        rel_path: str,
        *,
        report: DesensitizationReport | None = None,
    ) -> str:
        """Redact sensitive directory/filename tokens and PII inside file paths."""
        if not rel_path:
            return rel_path
        redacted = self.desensitize_text(rel_path, report=report)
        redacted, n = _SENSITIVE_PATH_SEGMENT_RE.subn("[REDACTED_DIR]", redacted)
        if report is not None and n:
            report.add("sensitive_path", n)
        return redacted

    def desensitize_payload(
        self,
        value: Any,
        *,
        report: DesensitizationReport | None = None,
        _parent_key: str = "",
    ) -> Any:
        """Recursively desensitize dicts, lists, and strings before sending to a remote endpoint."""
        if isinstance(value, dict):
            cleaned: dict[str, Any] = {}
            for key, val in value.items():
                key_lower = str(key).lower().replace("-", "_")
                if key_lower in SENSITIVE_METADATA_KEYS and val not in (None, "", []):
                    if report is not None:
                        report.add("sensitive_metadata_field", 1)
                    cleaned[key] = "[REDACTED]"
                elif key_lower in {"rel_path", "path", "paths", "filenames"}:
                    if isinstance(val, str):
                        cleaned[key] = self.desensitize_path(val, report=report)
                    elif isinstance(val, list):
                        cleaned[key] = [
                            self.desensitize_path(x, report=report) if isinstance(x, str) else x
                            for x in val
                        ]
                    else:
                        cleaned[key] = val
                else:
                    cleaned[key] = self.desensitize_payload(
                        val, report=report, _parent_key=key_lower
                    )
            return cleaned

        if isinstance(value, list):
            return [
                self.desensitize_payload(item, report=report, _parent_key=_parent_key)
                for item in value
            ]

        if isinstance(value, tuple):
            return tuple(
                self.desensitize_payload(item, report=report, _parent_key=_parent_key)
                for item in value
            )

        if isinstance(value, str):
            return self.desensitize_text(value, report=report)

        return value


def build_desensitizer(custom_patterns: Sequence[str] = ()) -> Desensitizer:
    return Desensitizer(custom_patterns=custom_patterns)
