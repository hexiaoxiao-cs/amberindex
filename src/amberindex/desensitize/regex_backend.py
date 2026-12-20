"""Deterministic Layer 1 secret, structured-PII (Luhn/ID/SSN), and sensitive-path scrubber."""

from __future__ import annotations

import re
from collections.abc import Sequence

from amberindex.desensitize.base import DesensitizationReport

# ASCII-safe boundaries so CJK-adjacent PII (e.g. "邮箱alice@example.com", "手机13812345678")
# is matched precisely without swallowing preceding Chinese characters.
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"(?![A-Za-z0-9_-])"
)
_AWS_KEY_RE = re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])")
_GENERIC_API_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,})(?![A-Za-z0-9_-])"
)
_KV_SECRET_RE = re.compile(
    r"(?i)((?<![A-Za-z0-9_])(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|"
    r"auth[_-]?token|private[_-]?key|seedphrase|recovery[_-]?code)(?![A-Za-z0-9_])\s*[:=]\s*)"
    r"([^\s,;\"']{4,})"
)
_SSN_RE = re.compile(r"(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)")
_CN_ID_RE = re.compile(
    r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]"
    r"(?![A-Za-z0-9])"
)
_IBAN_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}[A-Z0-9]{11,30}(?![A-Za-z0-9])")
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9._%+-])"
)
_PHONE_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}"
    r"(?![A-Za-z0-9])"
    r"|(?<!\d)1[3-9]\d{9}(?!\d)"
)
_CARD_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9])(?:\d[ -]?){13,19}(?![A-Za-z0-9])")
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


class DeterministicRegexBackend:
    """Zero-RAM Layer 1 backend redacting secrets, structured PII, custom patterns, and paths."""

    name: str = "regex"

    def __init__(self, *, custom_patterns: Sequence[str] = ()) -> None:
        self._custom_res = tuple(re.compile(p) for p in custom_patterns if p.strip())

    def redact_text(
        self,
        text: str,
        *,
        report: DesensitizationReport | None = None,
    ) -> str:
        if not text:
            return text
        out = text

        def _sub(pattern: re.Pattern[str], replacement: str, category: str) -> None:
            nonlocal out
            out, n = pattern.subn(replacement, out)
            if report is not None and n:
                report.add(category, n)

        # 1. Cryptographic & credential secrets first (Presidio does not detect dev secrets)
        _sub(_PEM_PRIVATE_KEY_RE, "[REDACTED_PRIVATE_KEY]", "private_key")
        _sub(_JWT_RE, "[REDACTED_JWT]", "jwt")
        _sub(_AWS_KEY_RE, "[REDACTED_AWS_KEY]", "api_key")
        _sub(_GENERIC_API_KEY_RE, "[REDACTED_API_KEY]", "api_key")

        out, n_kv = _KV_SECRET_RE.subn(r"\1[REDACTED_SECRET]", out)
        if report is not None and n_kv:
            report.add("credential", n_kv)

        # 2. Government IDs & financial identifiers (ASCII-safe boundaries for mixed CJK/EN text)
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

    def redact_path(
        self,
        rel_path: str,
        *,
        report: DesensitizationReport | None = None,
    ) -> str:
        """Redact sensitive directory/filename tokens and PII inside file paths."""
        if not rel_path:
            return rel_path
        redacted = self.redact_text(rel_path, report=report)
        redacted, n = _SENSITIVE_PATH_SEGMENT_RE.subn("[REDACTED_DIR]", redacted)
        if report is not None and n:
            report.add("sensitive_path", n)
        return redacted
