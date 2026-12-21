"""Composable multi-stage desensitization pipeline combining deterministic & NER backends."""

from __future__ import annotations

import re
import threading
from collections.abc import Sequence
from importlib import metadata as importlib_metadata
from typing import TYPE_CHECKING, Any, Literal

import httpx

from amberindex.desensitize.base import (
    DEFAULT_PRESIDIO_ENTITIES,
    SENSITIVE_METADATA_KEYS,
    DesensitizationReport,
    RedactionBackend,
)
from amberindex.desensitize.presidio_http import PresidioHttpBackend
from amberindex.desensitize.presidio_local import (
    PresidioLocalBackend,
    available_spacy_models,
    clear_package_probe_caches,
    presidio_packages_installed,
)
from amberindex.desensitize.regex_backend import DeterministicRegexBackend

_RESTORE_CMD_FILE_RE = re.compile(r'file="([^"]+)"')

if TYPE_CHECKING:
    from amberindex.config import PresidioConfig, PrivacyRuntimeConfig


def discover_redaction_entry_points(
    *, group: str = "amberindex.redaction_backends"
) -> tuple[RedactionBackend, ...]:
    """Load optional third-party `RedactionBackend` plugins from installed Python entry points."""
    loaded: list[RedactionBackend] = []
    for ep in importlib_metadata.entry_points(group=group):
        obj = ep.load()
        backend = obj() if callable(obj) else obj
        loaded.append(backend)
    return tuple(loaded)


class Desensitizer:
    """Runs Layer 1 deterministic secret scrubbing + optional pluggable NER `RedactionBackend`s."""

    def __init__(
        self,
        *,
        custom_patterns: Sequence[str] = (),
        engine: Literal["auto", "presidio", "presidio_http", "regex"] = "regex",
        presidio_config: PresidioConfig | None = None,
        http_client: httpx.Client | None = None,
        extra_backends: Sequence[RedactionBackend] = (),
        discover_entry_points: bool = True,
    ) -> None:
        self._regex_backend = DeterministicRegexBackend(custom_patterns=custom_patterns)
        self.configured_engine = engine
        self.active_engine: Literal["presidio", "presidio_http", "regex"] = "regex"
        self.loaded_languages: tuple[str, ...] = ()
        self._backends: list[RedactionBackend] = [self._regex_backend]

        if engine in {"auto", "presidio", "presidio_http"}:
            self._attach_presidio_backend(
                engine=engine,
                presidio_config=presidio_config,
                http_client=http_client,
            )

        if discover_entry_points:
            self._backends.extend(discover_redaction_entry_points())

        for backend in extra_backends:
            self._backends.append(backend)

    def _attach_presidio_backend(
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
            backend = PresidioHttpBackend(
                analyzer_url=analyzer_url,
                anonymizer_url=anonymizer_url,
                languages=languages,
                entities=entities,
                score_threshold=threshold,
                timeout_seconds=timeout_s,
                http_client=http_client,
            )
            self._backends.append(backend)
            self.active_engine = "presidio_http"
            self.loaded_languages = tuple(languages)
            return

        if not presidio_packages_installed():
            if engine == "presidio":
                raise RuntimeError(
                    "Microsoft Presidio is required (`privacy.desensitizer_engine='presidio'`) "
                    "but is not installed. Run `uv sync --extra presidio` and install a spaCy "
                    "model (e.g., `en_core_web_sm`)."
                )
            return

        avail = available_spacy_models(spacy_models)
        installed_langs = [lang for lang in languages if avail.get(lang, False)]
        if not installed_langs:
            if engine == "presidio":
                missing = {lang: spacy_models.get(lang) for lang in languages}
                raise RuntimeError(
                    "Microsoft Presidio is required (`privacy.desensitizer_engine='presidio'`) "
                    f"but configured spaCy model(s) are not installed: {missing}."
                )
            return

        if "zh" not in installed_langs and available_spacy_models({"zh": "zh_core_web_sm"}).get(
            "zh"
        ):
            spacy_models = {**spacy_models, "zh": "zh_core_web_sm"}
            installed_langs.append("zh")

        local_backend = PresidioLocalBackend(
            languages=installed_langs,
            spacy_models=spacy_models,
            entities=entities,
            score_threshold=threshold,
        )
        self._backends.append(local_backend)
        self.active_engine = "presidio"
        self.loaded_languages = local_backend.languages

    @property
    def backend_names(self) -> tuple[str, ...]:
        return tuple(b.name for b in self._backends)

    def desensitize_text(
        self,
        text: str,
        *,
        report: DesensitizationReport | None = None,
    ) -> str:
        """Run all configured redaction backends sequentially on free-form text."""
        if not text:
            return text
        out = text
        for backend in self._backends:
            out = backend.redact_text(out, report=report)
        return out

    def desensitize_path(
        self,
        rel_path: str,
        *,
        report: DesensitizationReport | None = None,
    ) -> str:
        """Redact sensitive directory/filename tokens and structured PII inside file paths."""
        return self._regex_backend.redact_path(rel_path, report=report)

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
                elif key_lower in {"restore_command", "command"} and isinstance(val, str):
                    scrubbed_cmd = _RESTORE_CMD_FILE_RE.sub(
                        lambda m: f'file="{self.desensitize_path(m.group(1), report=report)}"',
                        val,
                    )
                    cleaned[key] = self.desensitize_text(scrubbed_cmd, report=report)
                elif key_lower in {"id", "sha256", "mime_type", "volume_ids", "tiers"}:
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
    installed = presidio_packages_installed()
    avail = available_spacy_models(spacy_models)
    if available_spacy_models({"zh": "zh_core_web_sm"}).get("zh"):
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


_DESENSITIZER_CACHE_LOCK = threading.Lock()
_DESENSITIZER_CACHE: dict[tuple[Any, ...], Desensitizer] = {}


def clear_desensitizer_cache() -> None:
    """Clear the process-wide `build_desensitizer()` instance & package probe caches."""
    with _DESENSITIZER_CACHE_LOCK:
        _DESENSITIZER_CACHE.clear()
    clear_package_probe_caches()


def build_desensitizer(
    custom_patterns: Sequence[str] = (),
    *,
    privacy_config: PrivacyRuntimeConfig | None = None,
    http_client: httpx.Client | None = None,
    extra_backends: Sequence[RedactionBackend] = (),
) -> Desensitizer:
    """Build (or reuse cached) Desensitizer from `PrivacyRuntimeConfig` or `custom_patterns`."""
    can_cache = http_client is None and not extra_backends

    if privacy_config is not None:
        merged_patterns = list(privacy_config.custom_redact_patterns)
        for p in custom_patterns:
            if p not in merged_patterns:
                merged_patterns.append(p)
        engine = privacy_config.desensitizer_engine
        pcfg = privacy_config.presidio

        if can_cache:
            presidio_key: Any = None
            if engine != "regex":
                spacy_models = dict(pcfg.spacy_models)
                avail_key = (
                    (
                        presidio_packages_installed(),
                        tuple(sorted(available_spacy_models(spacy_models).items())),
                        available_spacy_models({"zh": "zh_core_web_sm"}).get("zh", False),
                    )
                    if engine in {"auto", "presidio"}
                    else None
                )
                presidio_key = (
                    tuple(pcfg.languages),
                    tuple(sorted(spacy_models.items())),
                    tuple(pcfg.entities),
                    float(pcfg.score_threshold),
                    pcfg.analyzer_url,
                    pcfg.anonymizer_url,
                    float(pcfg.timeout_seconds),
                    avail_key,
                )
            cache_key = (engine, tuple(merged_patterns), presidio_key)
            with _DESENSITIZER_CACHE_LOCK:
                cached = _DESENSITIZER_CACHE.get(cache_key)
                if cached is not None:
                    return cached
            inst = Desensitizer(
                custom_patterns=merged_patterns,
                engine=engine,
                presidio_config=pcfg,
                http_client=http_client,
                extra_backends=extra_backends,
            )
            with _DESENSITIZER_CACHE_LOCK:
                _DESENSITIZER_CACHE.setdefault(cache_key, inst)
                return _DESENSITIZER_CACHE[cache_key]

        return Desensitizer(
            custom_patterns=merged_patterns,
            engine=engine,
            presidio_config=pcfg,
            http_client=http_client,
            extra_backends=extra_backends,
        )

    if can_cache:
        cache_key = ("regex", tuple(custom_patterns), None)
        with _DESENSITIZER_CACHE_LOCK:
            cached = _DESENSITIZER_CACHE.get(cache_key)
            if cached is not None:
                return cached
        inst = Desensitizer(
            custom_patterns=custom_patterns,
            engine="regex",
            http_client=http_client,
            extra_backends=extra_backends,
        )
        with _DESENSITIZER_CACHE_LOCK:
            _DESENSITIZER_CACHE.setdefault(cache_key, inst)
            return _DESENSITIZER_CACHE[cache_key]

    return Desensitizer(
        custom_patterns=custom_patterns,
        engine="regex",
        http_client=http_client,
        extra_backends=extra_backends,
    )
