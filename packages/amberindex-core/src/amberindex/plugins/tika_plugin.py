"""Stage 1 Apache Tika HTTP text/metadata extractor (`skipOcr: true`)."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Literal

import httpx

from amberindex.config import AmberindexConfig, EndpointLocality
from amberindex.desensitize import build_desensitizer
from amberindex.plugins.base import ExtractionContext, ExtractionResult, mime_matches
from amberindex.policy import PrivacyTier

MAX_TEXT_CHARS = 200_000
_STREAM_CHUNK_BYTES = 256 * 1024
_MOCK_INLINING_LIMIT = 1024 * 1024


def _iter_file_chunks(path: Path, *, chunk_size: int = _STREAM_CHUNK_BYTES) -> Iterator[bytes]:
    """Stream a file in fixed-size chunks so multi-hundred-MB PDFs never spike RAM."""
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            yield chunk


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
        self._owned_client: httpx.Client | None = None
        self._client_lock = threading.Lock()

    def _get_client(self, timeout_seconds: float) -> httpx.Client:
        if self._http_client is not None:
            return self._http_client
        with self._client_lock:
            if self._owned_client is None:
                self._owned_client = httpx.Client(timeout=timeout_seconds)
            return self._owned_client

    def close(self) -> None:
        with self._client_lock:
            if self._owned_client is not None:
                self._owned_client.close()
                self._owned_client = None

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

        mime_lower = ctx.mime_type.lower().split(";", 1)[0].strip()
        is_plain_text = mime_lower.startswith("text/") or mime_lower in {
            "application/json",
            "application/xml",
        }
        if decision.must_desensitize and not is_plain_text:
            return ExtractionResult(
                skipped=True,
                skip_reason=(
                    "Refusing to upload unredacted binary document to remote Tika endpoint "
                    "while `privacy.desensitize_remote_requests=true`."
                ),
            )

        url = ctx.config.tika.url.rstrip("/") + "/rmeta/text"
        headers = {
            "Accept": "application/json",
            "Content-Type": ctx.mime_type,
        }
        if ctx.config.tika.skip_ocr:
            headers["X-Tika-OCRskipOcr"] = "true"
            headers["X-Tika-PDFocrStrategy"] = "no_ocr"

        desensitizer = (
            build_desensitizer(privacy_config=priv_cfg)
            if decision.must_desensitize
            else None
        )
        client = self._get_client(ctx.config.tika.timeout_seconds)

        if desensitizer is not None and is_plain_text:
            redacted = desensitizer.desensitize_text(
                ctx.source_path.read_text(encoding="utf-8", errors="ignore")
            ).encode("utf-8")
            resp = client.put(
                url,
                content=redacted,
                headers=headers,
                timeout=ctx.config.tika.timeout_seconds,
            )
        elif self._http_client is not None and ctx.size_bytes <= _MOCK_INLINING_LIMIT:
            resp = client.put(
                url,
                content=ctx.source_path.read_bytes(),
                headers=headers,
                timeout=ctx.config.tika.timeout_seconds,
            )
        else:
            headers["Content-Length"] = str(ctx.source_path.stat().st_size)
            resp = client.put(
                url,
                content=_iter_file_chunks(ctx.source_path),
                headers=headers,
                timeout=ctx.config.tika.timeout_seconds,
            )
        resp.raise_for_status()

        parsed: Any = resp.json()
        meta: dict[str, Any] = parsed[0] if isinstance(parsed, list) and parsed else {}
        raw_text = str(meta.get("X-TIKA:content", "") or "").replace("\x00", "").strip()
        text_content = raw_text[:MAX_TEXT_CHARS]

        def _clean_str(val: Any) -> Any:
            return val.replace("\x00", "") if isinstance(val, str) and "\x00" in val else val

        payload: dict[str, Any] = {
            "title": _clean_str(meta.get("dc:title") or meta.get("title")),
            "author": _clean_str(meta.get("dc:creator") or meta.get("Author")),
            "content_type": _clean_str(meta.get("Content-Type") or ctx.mime_type),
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
