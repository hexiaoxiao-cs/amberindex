"""Stage 1 Apache Tika HTTP text/metadata extractor (`skipOcr: true`)."""

from __future__ import annotations

from typing import Any, Literal

import httpx

from amberindex.config import AmberindexConfig, EndpointLocality
from amberindex.desensitize import build_desensitizer
from amberindex.plugins.base import ExtractionContext, ExtractionResult, mime_matches
from amberindex.policy import PrivacyTier

MAX_TEXT_CHARS = 200_000


class TikaPlugin:
    """Calls `PUT http://127.0.0.1:9998/rmeta/text` with OCR explicitly disabled."""

    name: str = "tika"
    version: int = 1
    stage: Literal[1, 2] = 1
    min_privacy_tier: int = int(PrivacyTier.TIER1_METADATA_ONLY)
    depends_on: tuple[str, ...] = ()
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

    def endpoint_locality(self, config: AmberindexConfig) -> EndpointLocality:
        return config.tika.locality

    def to_search_fields(self, payload: dict[str, Any]) -> dict[str, Any]:
        if payload.get("text_content"):
            return {"text_content": str(payload["text_content"])}
        return {}

    def run(self, ctx: ExtractionContext) -> ExtractionResult:
        priv_cfg = ctx.config.privacy
        decision = ctx.policy.evaluate_endpoint(
            ctx.privacy_tier,
            locality=ctx.config.tika.locality,
            allow_sensitive_on_local=priv_cfg.allow_sensitive_on_local,
            desensitize_remote_requests=priv_cfg.desensitize_remote_requests,
            remote_tier0_policy=priv_cfg.remote_tier0_policy,
        )
        if not decision.allowed:
            return ExtractionResult(skipped=True, skip_reason=decision.reason)
        max_bytes = ctx.policy.config.tier2_ai_allowlist.max_file_size_mb_for_tika * 1024 * 1024
        if max_bytes > 0 and ctx.size_bytes > max_bytes:
            return ExtractionResult(
                skipped=True,
                skip_reason="Exceeds max_file_size_mb_for_tika",
            )
        if not mime_matches(ctx.mime_type, self.mime_prefixes):
            return ExtractionResult(skipped=True, skip_reason=f"Unsupported mime {ctx.mime_type}")
        if ctx.source_path is None or not ctx.source_path.is_file():
            return ExtractionResult(skipped=True, skip_reason="No online source file available")

        is_plain_text = ctx.mime_type.lower().startswith("text/")
        if decision.must_desensitize and not decision.allow_binary_or_images and not is_plain_text:
            return ExtractionResult(
                skipped=True,
                skip_reason="Refusing to send raw binary Tier 0 file to remote Tika endpoint",
            )

        url = ctx.config.tika.url.rstrip("/") + "/rmeta/text"
        headers = {
            "Accept": "application/json",
            "Content-Type": ctx.mime_type,
        }
        if ctx.config.tika.skip_ocr:
            headers["X-Tika-OCRskipOcr"] = "true"
            headers["X-Tika-PDFocrStrategy"] = "no_ocr"

        data = ctx.source_path.read_bytes()
        desensitizer = (
            build_desensitizer(privacy_config=priv_cfg)
            if decision.must_desensitize
            else None
        )
        if desensitizer is not None and is_plain_text:
            data = desensitizer.desensitize_text(
                data.decode("utf-8", errors="ignore")
            ).encode("utf-8")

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

        payload: dict[str, Any] = {
            "title": meta.get("dc:title") or meta.get("title"),
            "author": meta.get("dc:creator") or meta.get("Author"),
            "content_type": meta.get("Content-Type") or ctx.mime_type,
            "page_count": meta.get("xmpTPg:NPages"),
            "text_content": text_content,
            "text_length": len(raw_text),
            "truncated": len(raw_text) > MAX_TEXT_CHARS,
            "endpoint_locality": ctx.config.tika.locality,
            "desensitized": decision.must_desensitize,
        }
        if desensitizer is not None:
            payload = desensitizer.desensitize_payload(payload)
        return ExtractionResult(payload=payload)
