"""In-process Microsoft Presidio (`presidio-analyzer` + `presidio-anonymizer`) NER backend."""

from __future__ import annotations

import functools
import importlib.metadata
import importlib.util
import re
import sys
import threading
from collections.abc import Sequence
from typing import Any

from amberindex.desensitize.base import (
    PROTECTED_SPAN_RE,
    DesensitizationReport,
    overlaps_any,
    select_languages_for_chunk,
    split_chunks,
)

# Process-wide cache so spaCy models are loaded ONCE per worker/server process.
_PRESIDIO_CACHE_LOCK = threading.Lock()
_PRESIDIO_ENGINE_CACHE: dict[tuple[tuple[str, str], ...], tuple[Any, Any, tuple[str, ...]]] = {}


@functools.lru_cache(maxsize=64)
def _find_spec_cached(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


@functools.lru_cache(maxsize=64)
def _dist_installed_cached(model: str) -> bool:
    for dist_name in (model, model.replace("_", "-"), model.replace("-", "_")):
        try:
            importlib.metadata.distribution(dist_name)
            return True
        except importlib.metadata.PackageNotFoundError:
            continue
    return False


def clear_package_probe_caches() -> None:
    """Clear memoized package/model probe caches (useful in tests)."""
    _find_spec_cached.cache_clear()
    _dist_installed_cached.cache_clear()


def _module_available(name: str) -> bool:
    """Check package availability via import metadata WITHOUT importing heavy ML/NLP libraries."""
    if name in sys.modules:
        return sys.modules[name] is not None
    return _find_spec_cached(name)


def _spacy_model_installed(model: str) -> bool:
    """Check if a spaCy model wheel is installed WITHOUT importing `spacy` or `numpy`."""
    if not model:
        return False
    if _module_available(model):
        return True
    return _dist_installed_cached(model)


def presidio_packages_installed() -> bool:
    """Zero-import check for Presidio + spaCy presence (avoids ~105 MB idle RAM bloat)."""
    return (
        _module_available("presidio_analyzer")
        and _module_available("presidio_anonymizer")
        and _module_available("spacy")
    )


def available_spacy_models(spacy_models: dict[str, str]) -> dict[str, bool]:
    """Zero-import check for installed spaCy model packages."""
    if not _module_available("spacy"):
        return {lang: False for lang in spacy_models}
    return {lang: _spacy_model_installed(model) for lang, model in spacy_models.items()}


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
            "models": [{"lang_code": lang, "model_name": model} for lang, model in sorted(key)],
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


class PresidioLocalBackend:
    """In-process Microsoft Presidio NER + contextual PII anonymizer."""

    name: str = "presidio"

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
        return select_languages_for_chunk(chunk, self.languages)

    def redact_text(self, text: str, *, report: DesensitizationReport | None = None) -> str:
        from presidio_anonymizer.entities import OperatorConfig

        out_chunks: list[str] = []
        for chunk in split_chunks(text):
            current = chunk
            for lang in self._select_languages_for_chunk(current):
                lang_entities = self._supported_entities_by_lang.get(lang, [])
                if not lang_entities:
                    continue
                protected = [(m.start(), m.end()) for m in PROTECTED_SPAN_RE.finditer(current)]
                raw_results = self._analyzer.analyze(
                    text=current,
                    language=lang,
                    entities=lang_entities,
                    score_threshold=self.score_threshold,
                )
                filtered = [
                    r
                    for r in raw_results
                    if r.start < r.end and not overlaps_any(r.start, r.end, protected)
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
