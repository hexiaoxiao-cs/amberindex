"""Stage 1 Apache Tika HTTP text/metadata extractor (`skipOcr: true`)."""

from __future__ import annotations

from typing import Any, Literal

import httpx

from amberindex.plugins.base import ExtractionContext, ExtractionResult, mime_matches
from amberindex.policy import PrivacyTier

MAX_TEXT_CHARS = 200_000


class TikaPlugin:
    """Calls `PUT http://127.0.0.1:9998/rmeta/text` with OCR explicitly disabled."""

    name: str = "tika"
    version: int = 1
    stage: Literal[1, 2] = 1
    min_privacy_tier: int = int(PrivacyTier.TIER1_METADATA_ONLY)
    mime_prefixes: tuple[str, ...] = (
        "application/pdf",
        "text/",
        "application/msword",
        "application/vnd.",
        "application/rtf",
        "application/epub+zip",
        "application/json",
        "application/xml",
    )

    def __init__(self, *, http_client: httpx.Client | None = None) -> None:
        self._http_client = http_client

    def run(self, ctx: ExtractionContext) -> ExtractionResult:
        if not ctx.policy.allows_tika(ctx.privacy_tier, size_bytes=ctx.size_bytes):
            return ExtractionResult(
                skipped=True,
                skip_reason="Blocked by privacy policy or max_file_size_mb_for_tika",
            )
        if not mime_matches(ctx.mime_type, self.mime_prefixes):
            return ExtractionResult(skipped=True, skip_reason=f"Unsupported mime {ctx.mime_type}")
        if ctx.source_path is None or not ctx.source_path.is_file():
            return ExtractionResult(skipped=True, skip_reason="No online source file available")

        url = ctx.config.tika.url.rstrip("/") + "/rmeta/text"
        headers = {
            "Accept": "application/json",
            "Content-Type": ctx.mime_type,
        }
        if ctx.config.tika.skip_ocr:
            headers["X-Tika-OCRskipOcr"] = "true"
            headers["X-Tika-PDFocrStrategy"] = "no_ocr"

        data = ctx.source_path.read_bytes()
        if self._http_client is not None:
            resp = self._http_client.put(
                url,
                content=data,
                headers=headers,
                timeout=ctx.config.tika.timeout_seconds,
            )
        else:
            with httpx.Client(timeout=ctx.config.tika.timeout_seconds) as client:
                resp = client.put(url, content=data, headers=headers)
        resp.raise_for_status()

        parsed: Any = resp.json()
        meta: dict[str, Any] = parsed[0] if isinstance(parsed, list) and parsed else {}
        raw_text = str(meta.get("X-TIKA:content", "") or "").strip()
        text_content = raw_text[:MAX_TEXT_CHARS]

        payload = {
            "title": meta.get("dc:title") or meta.get("title"),
            "author": meta.get("dc:creator") or meta.get("Author"),
            "content_type": meta.get("Content-Type") or ctx.mime_type,
            "page_count": meta.get("xmpTPg:NPages"),
            "text_content": text_content,
            "text_length": len(raw_text),
            "truncated": len(raw_text) > MAX_TEXT_CHARS,
        }
        return ExtractionResult(payload=payload)
