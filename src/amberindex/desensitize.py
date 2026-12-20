"""Outbound desensitization (PII, credential, GPS, and sensitive-path redaction) engine.

Two-layer defense-in-depth architecture for every `locality: remote` outbound call:
1. Deterministic secret & structured-PII scrubber (ALWAYS runs): catches developer secrets
   (PEM private keys, JWT, AWS/OpenAI/GitHub/GitLab/Slack keys, `password=/token=` pairs),
   structured IDs (US SSN, Chinese 18-digit national ID, IBAN, Luhn-verified payment cards,
   emails, US/CN phone numbers), custom regexes, sensitive metadata keys (GPS/author/serial),
   and sensitive path segments.
2. Microsoft Presidio NER & contextual PII engine (`presidio` in-process or `presidio_http`
   local REST microservice): detects unstructured human names (`PERSON`), addresses/cities
   (`LOCATION`), passports, driver/medical licenses, crypto addresses, IP addresses, etc.
"""

from __future__ import annotations

import logging
import re
import threading
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

import httpx

if TYPE_CHECKING:
    from amberindex.config import PresidioConfig, PrivacyRuntimeConfig

logger = logging.getLogger(__name__)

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
_PRESIDIO_MAX_CHUNK_CHARS = 8_000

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

# Spans that Presidio MUST NEVER overwrite (our own placeholders + 64-hex SHA-256 file IDs).
_PROTECTED_SPAN_RE = re.compile(
    r"\[REDACTED(?:_[A-Z0-9]+)*\]|(?<![0-9A-Fa-f])[0-9a-fA-F]{64}(?![0-9A-Fa-f])"
)
_CJK_RE = re.compile(r"[\u4e00-\u9fff]")
_LATIN_RE = re.compile(r"[A-Za-z]")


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


def _split_chunks(text: str, max_chars: int = _PRESIDIO_MAX_CHUNK_CHARS) -> list[str]:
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


def _overlaps_any(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    return any(start < s_end and end > s_start for s_start, s_end in spans)


def _apply_span_redactions(
    text: str,
    detections: list[tuple[int, int, str, float]],
    *,
    report: DesensitizationReport | None = None,
) -> str:
    """Resolve overlapping spans (highest score, then longest) and substitute placeholders."""
    if not detections:
        return text

    protected = [(m.start(), m.end()) for m in _PROTECTED_SPAN_RE.finditer(text)]
    candidates = [
        d for d in detections if d[0] < d[1] and not _overlaps_any(d[0], d[1], protected)
    ]
    if not candidates:
        return text

    # Keep highest-score / longest non-overlapping spans
    candidates.sort(key=lambda item: (-item[3], -(item[1] - item[0]), item[0]))
    accepted: list[tuple[int, int, str, float]] = []
    accepted_spans: list[tuple[int, int]] = []
    for start, end, entity_type, score in candidates:
        if not _overlaps_any(start, end, accepted_spans):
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
            report.add(f"presidio:{norm_entity}", 1)
        cursor = end
    out_parts.append(text[cursor:])
    return "".join(out_parts)


def _presidio_packages_installed() -> bool:
    try:
        import presidio_analyzer  # noqa: F401
        import presidio_anonymizer  # noqa: F401
        import spacy  # noqa: F401

        return True
    except ImportError:
        return False


def _available_spacy_models(spacy_models: dict[str, str]) -> dict[str, bool]:
    try:
        import spacy.util
    except ImportError:
        return {lang: False for lang in spacy_models}
    return {lang: bool(spacy.util.is_package(model)) for lang, model in spacy_models.items()}


# Process-wide cache so spaCy models are loaded ONCE per worker/server process.
_PRESIDIO_CACHE_LOCK = threading.Lock()
_PRESIDIO_ENGINE_CACHE: dict[tuple[tuple[str, str], ...], tuple[Any, Any, tuple[str, ...]]] = {}


def _get_or_create_presidio_engines(
    spacy_models: dict[str, str],
) -> tuple[Any, Any, tuple[str, ...]]:
    key = tuple(sorted(spacy_models.items()))
    with _PRESIDIO_CACHE_LOCK:
        cached = _PRESIDIO_ENGINE_CACHE.get(key)
        if cached is not None:
            return cached

        from presidio_analyzer import AnalyzerEngine
        from presidio_analyzer.nlp_engine import NlpEngineProvider
        from presidio_anonymizer import AnonymizerEngine

        nlp_config = {
            "nlp_engine_name": "spacy",
            "models": [
                {"lang_code": lang, "model_name": model} for lang, model in sorted(key)
            ],
            "ner_model_configuration": {
                "model_to_presidio_entity_mapping": {
                    "PER": "PERSON",
                    "PERSON": "PERSON",
                    "LOC": "LOCATION",
                    "LOCATION": "LOCATION",
                    "GPE": "LOCATION",
                    "FAC": "LOCATION",
                    "ORG": "ORGANIZATION",
                    "NORP": "NRP",
                    "DATE": "DATE_TIME",
                    "TIME": "DATE_TIME",
                },
                "labels_to_ignore": [
                    "CARDINAL",
                    "ORDINAL",
                    "QUANTITY",
                    "MONEY",
                    "PERCENT",
                    "LAW",
                    "LANGUAGE",
                    "EVENT",
                    "WORK_OF_ART",
                    "PRODUCT",
                ],
            },
        }
        provider = NlpEngineProvider(nlp_configuration=nlp_config)
        nlp_engine = provider.create_engine()
        supported_langs = tuple(sorted(spacy_models.keys()))
        analyzer = AnalyzerEngine(
            nlp_engine=nlp_engine,
            supported_languages=list(supported_langs),
        )
        anonymizer = AnonymizerEngine()
        bundle = (analyzer, anonymizer, supported_langs)
        _PRESIDIO_ENGINE_CACHE[key] = bundle
        return bundle


class _PresidioLocalBackend:
    """In-process Microsoft Presidio (`presidio-analyzer` + `presidio-anonymizer`) backend."""

    def __init__(
        self,
        *,
        languages: Sequence[str],
        spacy_models: dict[str, str],
        entities: Sequence[str],
        score_threshold: float,
    ) -> None:
        self.entities = tuple(entities)
        self.score_threshold = float(score_threshold)
        self._analyzer, self._anonymizer, self.languages = _get_or_create_presidio_engines(
            {lang: spacy_models[lang] for lang in languages if lang in spacy_models}
        )
        self._supported_entities_by_lang: dict[str, list[str]] = {}
        for lang in self.languages:
            avail = set(self._analyzer.get_supported_entities(language=lang))
            self._supported_entities_by_lang[lang] = [e for e in self.entities if e in avail]

    def _select_languages_for_chunk(self, chunk: str) -> list[str]:
        selected: list[str] = []
        has_cjk = bool(_CJK_RE.search(chunk))
        has_latin = bool(_LATIN_RE.search(chunk))
        if has_cjk and "zh" in self.languages:
            selected.append("zh")
        for lang in self.languages:
            if lang == "zh":
                continue
            if has_latin or not selected:
                selected.append(lang)
        if not selected and self.languages:
            selected.append(self.languages[0])
        return selected

    def redact_text(self, text: str, *, report: DesensitizationReport | None = None) -> str:
        from presidio_anonymizer.entities import OperatorConfig

        out_chunks: list[str] = []
        for chunk in _split_chunks(text):
            current = chunk
            for lang in self._select_languages_for_chunk(current):
                lang_entities = self._supported_entities_by_lang.get(lang, [])
                if not lang_entities:
                    continue
                protected = [(m.start(), m.end()) for m in _PROTECTED_SPAN_RE.finditer(current)]
                raw_results = self._analyzer.analyze(
                    text=current,
                    language=lang,
                    entities=lang_entities,
                    score_threshold=self.score_threshold,
                )
                filtered = [
                    r
                    for r in raw_results
                    if r.start < r.end and not _overlaps_any(r.start, r.end, protected)
                ]
                if not filtered:
                    continue

                operators: dict[str, OperatorConfig] = {}
                for res in filtered:
                    norm_ent = (
                        re.sub(r"[^A-Z0-9]+", "_", res.entity_type.upper()).strip("_") or "PII"
                    )
                    operators[res.entity_type] = OperatorConfig(
                        "replace", {"new_value": f"[REDACTED_{norm_ent}]"}
                    )
                anonymized = self._anonymizer.anonymize(
                    text=current,
                    analyzer_results=filtered,
                    operators=operators,
                )
                if report is not None:
                    for item in anonymized.items:
                        norm_ent = (
                            re.sub(r"[^A-Z0-9]+", "_", item.entity_type.upper()).strip("_")
                            or "PII"
                        )
                        report.add(f"presidio:{norm_ent}", 1)
                current = anonymized.text
            out_chunks.append(current)
        return "".join(out_chunks)


class _PresidioHttpBackend:
    """Microsoft Presidio REST microservice client (`presidio-analyzer` + optional anonymizer).

    Fail-closed: any network or HTTP failure raises `RuntimeError` so unredacted PII never
    leaks silently to a remote endpoint.
    """

    def __init__(
        self,
        *,
        analyzer_url: str,
        anonymizer_url: str | None = None,
        languages: Sequence[str] = ("en",),
        entities: Sequence[str] = DEFAULT_PRESIDIO_ENTITIES,
        score_threshold: float = 0.45,
        timeout_seconds: float = 15.0,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.analyzer_url = analyzer_url.rstrip("/")
        self.anonymizer_url = anonymizer_url.rstrip("/") if anonymizer_url else None
        self.languages = tuple(languages) or ("en",)
        self.entities = tuple(entities)
        self.score_threshold = float(score_threshold)
        self.timeout_seconds = float(timeout_seconds)
        self._http_client = http_client

    def _select_languages_for_chunk(self, chunk: str) -> list[str]:
        selected: list[str] = []
        has_cjk = bool(_CJK_RE.search(chunk))
        has_latin = bool(_LATIN_RE.search(chunk))
        if has_cjk and "zh" in self.languages:
            selected.append("zh")
        for lang in self.languages:
            if lang == "zh":
                continue
            if has_latin or not selected:
                selected.append(lang)
        if not selected:
            selected.append(self.languages[0])
        return selected

    def _post_json(self, url: str, payload: dict[str, Any]) -> Any:
        try:
            if self._http_client is not None:
                resp = self._http_client.post(url, json=payload, timeout=self.timeout_seconds)
            else:
                with httpx.Client(timeout=self.timeout_seconds) as client:
                    resp = client.post(url, json=payload)
            resp.raise_for_status()
            return resp.json()
        except Exception as exc:
            raise RuntimeError(
                f"Presidio HTTP desensitization failed ({url}): {type(exc).__name__}: {exc}"
            ) from exc

    def redact_text(self, text: str, *, report: DesensitizationReport | None = None) -> str:
        out_chunks: list[str] = []
        for chunk in _split_chunks(text):
            current = chunk
            for lang in self._select_languages_for_chunk(current):
                raw_items = self._post_json(
                    f"{self.analyzer_url}/analyze",
                    {
                        "text": current,
                        "language": lang,
                        "entities": list(self.entities),
                        "score_threshold": self.score_threshold,
                    },
                )
                if not isinstance(raw_items, list) or not raw_items:
                    continue

                if self.anonymizer_url:
                    protected = [
                        (m.start(), m.end()) for m in _PROTECTED_SPAN_RE.finditer(current)
                    ]
                    filtered_items = [
                        item
                        for item in raw_items
                        if isinstance(item, dict)
                        and int(item["start"]) < int(item["end"])
                        and not _overlaps_any(int(item["start"]), int(item["end"]), protected)
                    ]
                    if not filtered_items:
                        continue
                    anonymizers: dict[str, dict[str, Any]] = {}
                    for item in filtered_items:
                        ent = str(item["entity_type"])
                        norm_ent = re.sub(r"[^A-Z0-9]+", "_", ent.upper()).strip("_") or "PII"
                        anonymizers[ent] = {
                            "type": "replace",
                            "new_value": f"[REDACTED_{norm_ent}]",
                        }
                    anon_resp = self._post_json(
                        f"{self.anonymizer_url}/anonymize",
                        {
                            "text": current,
                            "analyzer_results": filtered_items,
                            "anonymizers": anonymizers,
                        },
                    )
                    current = str(anon_resp["text"])
                    if report is not None:
                        for item in anon_resp.get("items") or filtered_items:
                            ent = str(item.get("entity_type", "PII"))
                            norm_ent = re.sub(r"[^A-Z0-9]+", "_", ent.upper()).strip("_") or "PII"
                            report.add(f"presidio:{norm_ent}", 1)
                else:
                    detections = [
                        (
                            int(item["start"]),
                            int(item["end"]),
                            str(item["entity_type"]),
                            float(item.get("score", 0.5)),
                        )
                        for item in raw_items
                        if isinstance(item, dict)
                    ]
                    current = _apply_span_redactions(current, detections, report=report)
            out_chunks.append(current)
        return "".join(out_chunks)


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

    def __init__(
        self,
        *,
        custom_patterns: Sequence[str] = (),
        engine: Literal["auto", "presidio", "presidio_http", "regex"] = "regex",
        presidio_config: PresidioConfig | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        self._custom_res = tuple(re.compile(p) for p in custom_patterns if p.strip())
        self.configured_engine = engine
        self.active_engine: Literal["presidio", "presidio_http", "regex"] = "regex"
        self._presidio_backend: _PresidioLocalBackend | _PresidioHttpBackend | None = None
        self.loaded_languages: tuple[str, ...] = ()

        if engine in {"auto", "presidio", "presidio_http"}:
            self._init_presidio_backend(
                engine=engine,
                presidio_config=presidio_config,
                http_client=http_client,
            )

    def _init_presidio_backend(
        self,
        *,
        engine: Literal["auto", "presidio", "presidio_http"],
        presidio_config: PresidioConfig | None,
        http_client: httpx.Client | None,
    ) -> None:
        languages = tuple(presidio_config.languages) if presidio_config else ("en",)
        spacy_models = (
            dict(presidio_config.spacy_models)
            if presidio_config
            else {"en": "en_core_web_sm"}
        )
        entities = (
            tuple(presidio_config.entities) if presidio_config else DEFAULT_PRESIDIO_ENTITIES
        )
        threshold = presidio_config.score_threshold if presidio_config else 0.45

        if engine == "presidio_http":
            analyzer_url = (
                presidio_config.analyzer_url if presidio_config else "http://127.0.0.1:3000"
            )
            anonymizer_url = presidio_config.anonymizer_url if presidio_config else None
            timeout_s = presidio_config.timeout_seconds if presidio_config else 15.0
            self._presidio_backend = _PresidioHttpBackend(
                analyzer_url=analyzer_url,
                anonymizer_url=anonymizer_url,
                languages=languages,
                entities=entities,
                score_threshold=threshold,
                timeout_seconds=timeout_s,
                http_client=http_client,
            )
            self.active_engine = "presidio_http"
            self.loaded_languages = tuple(languages)
            return

        # In-process Microsoft Presidio (`presidio` or `auto`)
        if not _presidio_packages_installed():
            if engine == "presidio":
                raise RuntimeError(
                    "Microsoft Presidio is required (`privacy.desensitizer_engine='presidio'`) "
                    "but is not installed. Run `uv sync --extra presidio` and install a spaCy "
                    "model (e.g., `en_core_web_sm`)."
                )
            return

        avail = _available_spacy_models(spacy_models)
        installed_langs = [lang for lang in languages if avail.get(lang, False)]
        if not installed_langs:
            if engine == "presidio":
                missing = {lang: spacy_models.get(lang) for lang in languages}
                raise RuntimeError(
                    "Microsoft Presidio is required (`privacy.desensitizer_engine='presidio'`) "
                    f"but configured spaCy model(s) are not installed: {missing}."
                )
            return

        # Auto-pick up `zh_core_web_sm` if installed even when only `en` was listed in config
        if "zh" not in installed_langs and _available_spacy_models({"zh": "zh_core_web_sm"}).get(
            "zh"
        ):
            spacy_models = {**spacy_models, "zh": "zh_core_web_sm"}
            installed_langs.append("zh")

        self._presidio_backend = _PresidioLocalBackend(
            languages=installed_langs,
            spacy_models=spacy_models,
            entities=entities,
            score_threshold=threshold,
        )
        self.active_engine = "presidio"
        self.loaded_languages = self._presidio_backend.languages

    def _redact_deterministic_layer(
        self,
        text: str,
        *,
        report: DesensitizationReport | None = None,
    ) -> str:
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

    def desensitize_text(
        self,
        text: str,
        *,
        report: DesensitizationReport | None = None,
    ) -> str:
        """Redact secrets, structured PII, and (when enabled) Presidio NER entities."""
        if not text:
            return text

        out = self._redact_deterministic_layer(text, report=report)
        if self._presidio_backend is not None:
            out = self._presidio_backend.redact_text(out, report=report)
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
        # Use deterministic layer + sensitive segment scrubbing on paths (avoid NER mangling
        # ordinary folder names like "photos/kyoto/img.jpg").
        redacted = self._redact_deterministic_layer(rel_path, report=report)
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
                elif key_lower in {"id", "sha256", "mime_type", "volume_ids", "tiers"}:
                    # Preserve machine identifiers (SHA-256, MIME types, volume labels) intact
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


def get_desensitizer_status(
    privacy_config: PrivacyRuntimeConfig | None = None,
) -> dict[str, Any]:
    """Return runtime diagnostics showing whether Microsoft Presidio is active."""
    configured = privacy_config.desensitizer_engine if privacy_config else "auto"
    presidio_cfg = privacy_config.presidio if privacy_config else None
    spacy_models = (
        dict(presidio_cfg.spacy_models) if presidio_cfg else {"en": "en_core_web_sm"}
    )
    installed = _presidio_packages_installed()
    avail = _available_spacy_models(spacy_models)
    if _available_spacy_models({"zh": "zh_core_web_sm"}).get("zh"):
        avail.setdefault("zh", True)

    active: str
    note: str
    if configured == "regex":
        active = "regex"
        note = "Deterministic secret + structured PII regex engine (zero NER RAM overhead)"
    elif configured == "presidio_http":
        active = "presidio_http"
        url = presidio_cfg.analyzer_url if presidio_cfg else "http://127.0.0.1:3000"
        note = f"Microsoft Presidio REST microservice at {url} + deterministic secret layer"
    elif installed and any(avail.values()):
        active = "presidio"
        loaded = ", ".join(k for k, ok in sorted(avail.items()) if ok)
        note = f"Microsoft Presidio in-process NER ({loaded}) + deterministic secret layer"
    else:
        active = "regex" if configured == "auto" else "unavailable"
        note = (
            "Microsoft Presidio not installed (install with `uv sync --extra presidio` "
            "and spaCy model `en_core_web_sm`); using built-in regex layer"
        )

    return {
        "configured_engine": configured,
        "active_engine": active,
        "presidio_installed": installed,
        "available_models": avail,
        "languages": list(presidio_cfg.languages) if presidio_cfg else ["en"],
        "entities": (
            list(presidio_cfg.entities) if presidio_cfg else list(DEFAULT_PRESIDIO_ENTITIES)
        ),
        "analyzer_url": (
            presidio_cfg.analyzer_url
            if presidio_cfg and configured == "presidio_http"
            else None
        ),
        "note": note,
    }


def build_desensitizer(
    custom_patterns: Sequence[str] = (),
    *,
    privacy_config: PrivacyRuntimeConfig | None = None,
    http_client: httpx.Client | None = None,
) -> Desensitizer:
    """Build a Desensitizer from `PrivacyRuntimeConfig` (or legacy `custom_patterns`)."""
    if privacy_config is not None:
        merged_patterns = list(privacy_config.custom_redact_patterns)
        for p in custom_patterns:
            if p not in merged_patterns:
                merged_patterns.append(p)
        return Desensitizer(
            custom_patterns=merged_patterns,
            engine=privacy_config.desensitizer_engine,
            presidio_config=privacy_config.presidio,
            http_client=http_client,
        )
    return Desensitizer(custom_patterns=custom_patterns, engine="regex", http_client=http_client)
