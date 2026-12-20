"""Microsoft Presidio local REST microservice client (`presidio-analyzer` + optional anonymizer)."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

import httpx

from amberindex.desensitize.base import (
    CJK_RE,
    DEFAULT_PRESIDIO_ENTITIES,
    LATIN_RE,
    PROTECTED_SPAN_RE,
    DesensitizationReport,
    apply_span_redactions,
    overlaps_any,
    split_chunks,
)


class PresidioHttpBackend:
    """Microsoft Presidio REST client (fail-closed: raises `RuntimeError` on network/HTTP error)."""

    name: str = "presidio_http"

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
        has_cjk = bool(CJK_RE.search(chunk))
        has_latin = bool(LATIN_RE.search(chunk))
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
        for chunk in split_chunks(text):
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
                        (m.start(), m.end()) for m in PROTECTED_SPAN_RE.finditer(current)
                    ]
                    filtered_items = [
                        item
                        for item in raw_items
                        if isinstance(item, dict)
                        and int(item["start"]) < int(item["end"])
                        and not overlaps_any(int(item["start"]), int(item["end"]), protected)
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
                    current = apply_span_redactions(current, detections, report=report)
            out_chunks.append(current)
        return "".join(out_chunks)
