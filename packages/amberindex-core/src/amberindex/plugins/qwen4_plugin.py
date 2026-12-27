"""Stage 2 local Qwen 4 Structured Outputs understanding & embedding plugins (Tier 2 ONLY).

Strict guarantees:
- NEVER executes on Tier 0 or Tier 1 files.
- NEVER reads raw multi-GB source files; consumes ONLY lightweight online proxies and
  sanitized Stage 1 metadata.
- Targets ONLY a locally hosted, network-isolated OpenAI-compatible Qwen 4 endpoint.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import ssl
import tempfile
import threading
from pathlib import Path
from typing import Any, Literal

import httpx
from pydantic import BaseModel, Field

from amberindex.config import AmberindexConfig, EndpointLocality, Qwen4Config
from amberindex.desensitize import Desensitizer, build_desensitizer
from amberindex.plugins.base import ExtractionContext, ExtractionResult
from amberindex.plugins.pdf_chunker import PdfChunk, can_chunk_pdf, split_pdf_into_chunks
from amberindex.plugins.prompt_guard import (
    GUARDRAIL_SYSTEM_ADDENDUM,
    GuardrailAudit,
    apply_output_guardrails,
    sanitize_untrusted_payload,
    wrap_untrusted_prompt_data,
)
from amberindex.policy import PrivacyTier

logger = logging.getLogger(__name__)

_ALLOWED_DOC_TYPES: frozenset[str] = frozenset(
    {
        "receipt",
        "paper",
        "photo",
        "screenshot",
        "video_clip",
        "code_project",
        "note",
        "other",
    }
)
_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)

QWEN4_SYSTEM_PROMPT = (
    "You are AmberIndex's offline archival metadata analyst. Analyze the provided file metadata "
    "and lightweight visual proxy (if attached) and return ONLY a single valid JSON object "
    "(no markdown fences, no commentary) with these exact keys:\n"
    '- "doc_type": one of "receipt", "paper", "photo", "screenshot", "video_clip", '
    '"code_project", "note", "other"\n'
    '- "summary": concise 1-2 sentence bilingual (English + Chinese if helpful) summary\n'
    '- "entities": array of strings (people, places, organizations, projects)\n'
    '- "tags": array of at most 8 normalized lowercase tags\n'
    '- "inferred_date": "YYYY-MM" string or null\n'
    '- "extracted_key_text": high-value OCR/text from screenshots, diagrams, or invoices '
    '(empty string "" if none)\n'
    "Never fabricate facts not grounded in the provided inputs."
    + GUARDRAIL_SYSTEM_ADDENDUM
)

QWEN4_PDF_SYSTEM_PROMPT = (
    "You are AmberIndex's deep archival PDF analyst. Carefully inspect EVERY page of the attached "
    "PDF (or cover preview + extracted text) and return ONLY a single valid JSON object "
    "(no markdown fences, no extra prose) with these exact keys:\n"
    '- "doc_type": one of "receipt", "paper", "photo", "screenshot", "video_clip", '
    '"code_project", "note", "other"\n'
    '- "summary": concise 1-2 sentence bilingual (English + Chinese) summary\n'
    '- "entities": array of strings (people, places, organizations, institutions, projects)\n'
    '- "tags": array of at most 8 normalized lowercase tags\n'
    '- "inferred_date": "YYYY-MM" string or null\n'
    '- "extracted_key_text": concise high-value search highlights (IDs, titles, totals, names)\n'
    '- "structured_fields": JSON object of key-value extracted attributes (e.g. document_title, '
    "issuer, recipient, dates, totals, currency, reference_numbers, addresses, line_items)\n"
    '- "extracted_markdown": complete, faithful Markdown transcription of ALL readable information '
    "across EVERY page using `## Page 1`, `## Page 2`, Markdown tables, headings, amounts, dates, "
    "and verbatim text. Never fabricate illegible content (mark `[illegible]` if unreadable)."
    + GUARDRAIL_SYSTEM_ADDENDUM
)

PROMPT_HASH = hashlib.sha256(QWEN4_SYSTEM_PROMPT.encode("utf-8")).hexdigest()[:16]
PDF_PROMPT_HASH = hashlib.sha256(QWEN4_PDF_SYSTEM_PROMPT.encode("utf-8")).hexdigest()[:16]


def build_ai_http_client(
    cfg: Qwen4Config,
    *,
    for_embeddings: bool = False,
    for_pdf: bool = False,
    timeout: float | None = None,
) -> httpx.Client:
    """Create an `httpx.Client` honoring pinned self-signed CA cert & proxy bypass (`trust_env`)."""
    if for_embeddings:
        ca_path = cfg.embedding_ca_cert_file or cfg.ca_cert_file
    elif for_pdf:
        ca_path = cfg.pdf_ca_cert_file or cfg.ca_cert_file
    else:
        ca_path = cfg.ca_cert_file
    default_timeout = cfg.pdf_timeout_seconds if for_pdf else cfg.timeout_seconds
    verify: bool | ssl.SSLContext = True
    if ca_path is not None:
        verify = ssl.create_default_context(cafile=str(ca_path))
    return httpx.Client(
        timeout=timeout if timeout is not None else default_timeout,
        verify=verify,
        trust_env=cfg.trust_env,
    )


def _normalize_str_list(raw: Any, *, max_items: int | None = None) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for item in raw:
        if isinstance(item, dict):
            val = item.get("name") or item.get("value") or item.get("text")
            s = str(val).strip() if val is not None else json.dumps(item, ensure_ascii=False)
        elif item is None:
            continue
        else:
            s = str(item).strip()
        if s:
            out.append(s)
    return out[:max_items] if max_items is not None else out


def _flatten_structured_fields_text(fields: Any, *, max_chars: int = 8000) -> str:
    if not isinstance(fields, dict) or not fields:
        return ""
    parts: list[str] = []

    def _walk(val: Any) -> None:
        if val is None or isinstance(val, bool):
            return
        if isinstance(val, dict):
            for k, v in val.items():
                parts.append(str(k))
                _walk(v)
        elif isinstance(val, list):
            for elem in val:
                _walk(elem)
        else:
            s = str(val).strip()
            if s:
                parts.append(s)

    _walk(fields)
    return " ".join(parts)[:max_chars]


def _parse_structured_understanding(raw_content: Any) -> Qwen4UnderstandingSchema:
    """Parse & normalize VLM JSON output resiliently (strips <think>/fences & normalizes enum)."""
    if isinstance(raw_content, list):
        # Some OpenAI-compatible servers return structured content blocks (`[{type, text}]`)
        parts = [
            str(p.get("text", ""))
            for p in raw_content
            if isinstance(p, dict) and p.get("text") is not None
        ]
        raw_content = "".join(parts)
    if isinstance(raw_content, str):
        cleaned = _THINK_BLOCK_RE.sub("", raw_content).strip()
        cleaned = _CODE_FENCE_RE.sub("", cleaned).strip()
        try:
            parsed_json = json.loads(cleaned)
        except json.JSONDecodeError:
            # Fallback: extract outermost JSON object if model prepended/appended brief text
            start = cleaned.find("{")
            end = cleaned.rfind("}")
            if start != -1 and end > start:
                parsed_json = json.loads(cleaned[start : end + 1])
            else:
                raise
    else:
        parsed_json = raw_content
    if not isinstance(parsed_json, dict):
        raise ValueError(f"Expected JSON object from VLM, got {type(parsed_json).__name__}")
    data = dict(parsed_json)
    raw_doc_type = str(data.get("doc_type") or "other").strip().lower()
    data["doc_type"] = raw_doc_type if raw_doc_type in _ALLOWED_DOC_TYPES else "other"
    data["entities"] = _normalize_str_list(data.get("entities"))
    data["tags"] = _normalize_str_list(data.get("tags"), max_items=8)
    if not isinstance(data.get("structured_fields"), dict):
        data["structured_fields"] = {}
    if data.get("extracted_markdown") is None:
        data["extracted_markdown"] = ""
    elif not isinstance(data.get("extracted_markdown"), str):
        data["extracted_markdown"] = str(data["extracted_markdown"])
    if data.get("extracted_key_text") is None:
        data["extracted_key_text"] = ""
    elif not isinstance(data.get("extracted_key_text"), str):
        data["extracted_key_text"] = str(data["extracted_key_text"])
    return Qwen4UnderstandingSchema.model_validate(data)


class Qwen4UnderstandingSchema(BaseModel):
    """Exact Structured Outputs JSON Schema defined in PLAN Section 7.2 + deep PDF fields."""

    doc_type: Literal[
        "receipt",
        "paper",
        "photo",
        "screenshot",
        "video_clip",
        "code_project",
        "note",
        "other",
    ]
    summary: str = Field(description="Concise 1-2 sentence bilingual summary")
    entities: list[str] = Field(
        default_factory=list,
        description="People, places, organizations, projects",
    )
    tags: list[str] = Field(
        default_factory=list,
        max_length=8,
        description="Normalized tags (max 8)",
    )
    inferred_date: str | None = Field(default=None, description="YYYY-MM or null")
    extracted_key_text: str = Field(
        default="",
        description="High-value text/OCR from screenshots, diagrams, or invoices",
    )
    structured_fields: dict[str, Any] = Field(
        default_factory=dict,
        description="Extracted key-value structured fields (dates, totals, IDs, line_items)",
    )
    extracted_markdown: str = Field(
        default="",
        description="Complete structured Markdown transcription across document pages",
    )


def _encode_proxy_data_uri(proxy_path: Path) -> str:
    raw = proxy_path.read_bytes()
    ext = proxy_path.suffix.lower().lstrip(".")
    mime = "image/webp" if ext == "webp" else f"image/{ext or 'jpeg'}"
    b64 = base64.b64encode(raw).decode("ascii")
    return f"data:{mime};base64,{b64}"


def _encode_pdf_data_uri(pdf_path: Path) -> str:
    b64 = base64.b64encode(pdf_path.read_bytes()).decode("ascii")
    return f"data:application/pdf;base64,{b64}"


def _build_metadata_prompt(
    ctx: ExtractionContext,
    *,
    desensitizer: Desensitizer | None = None,
    max_tika_chars: int = 4000,
    audit: GuardrailAudit | None = None,
) -> str:
    exif = ctx.existing_enrichments.get("exiftool", {})
    tika = ctx.existing_enrichments.get("tika", {})
    text_snippet = str(tika.get("text_content", "") or "")[:max_tika_chars]

    info: dict[str, Any] = {
        "rel_path": ctx.rel_path,
        "mime_type": ctx.mime_type,
        "size_bytes": ctx.size_bytes,
        "exif": {
            k: exif.get(k)
            for k in (
                "taken_at",
                "taken_year",
                "camera_make",
                "camera_model",
                "width",
                "height",
                "gps_latitude",
                "gps_longitude",
            )
            if exif.get(k) is not None
        },
        "tika_title": tika.get("title"),
        "tika_author": tika.get("author"),
        "tika_text_excerpt": text_snippet,
    }
    if desensitizer is not None:
        info = desensitizer.desensitize_payload(info)
    sanitized_info = sanitize_untrusted_payload(info, audit=audit)
    return wrap_untrusted_prompt_data(json.dumps(sanitized_info, ensure_ascii=False, indent=2))


def _tika_page_count(ctx: ExtractionContext) -> int | None:
    tika = ctx.existing_enrichments.get("tika", {})
    raw_pages = tika.get("page_count")
    if raw_pages is None:
        return None
    try:
        val = int(str(raw_pages).strip())
        return val if val > 0 else None
    except (TypeError, ValueError):
        return None


def select_pdf_reasoning_effort(
    ctx: ExtractionContext, cfg: Qwen4Config
) -> tuple[str | None, str]:
    """Choose PDF reasoning effort (`high` for complex/multi-page/dense scans, `low` for simple)."""
    configured = cfg.pdf_reasoning_effort
    if configured != "auto":
        return configured, "configured"

    tika = ctx.existing_enrichments.get("tika", {})
    page_count = _tika_page_count(ctx)

    raw_text_len = tika.get("text_length")
    try:
        text_length = int(raw_text_len) if raw_text_len is not None else len(
            str(tika.get("text_content") or "")
        )
    except (TypeError, ValueError):
        text_length = 0

    if page_count is not None and page_count >= 5:
        return "high", f"long_pdf:{page_count}p"
    if (
        page_count is not None
        and page_count >= cfg.pdf_auto_high_min_pages
        and text_length < cfg.pdf_auto_digital_text_chars
    ):
        return "high", f"multipage_scan:{page_count}p"
    if text_length < 100 and ctx.size_bytes >= cfg.pdf_auto_high_min_scan_bytes:
        return "high", f"dense_scan:{ctx.size_bytes}B"
    if text_length >= cfg.pdf_auto_digital_text_chars:
        return "low", f"digital_text:{text_length}c"
    return "low", f"simple_pdf:{page_count or 1}p_{ctx.size_bytes}B"


def _merge_structured_fields(items: list[dict[str, Any]]) -> dict[str, Any]:
    """Merge `structured_fields` dicts across sequential PDF chunks without losing cover info."""
    merged: dict[str, Any] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        for k, v in item.items():
            if v is None or v == "" or v == [] or v == {}:
                continue
            if k not in merged:
                if isinstance(v, list):
                    merged[k] = list(v)
                elif isinstance(v, dict):
                    merged[k] = dict(v)
                else:
                    merged[k] = v
                continue
            existing = merged[k]
            if isinstance(existing, list) and isinstance(v, list):
                for elem in v:
                    if elem not in existing and len(existing) < 50:
                        existing.append(elem)
            elif isinstance(existing, dict) and isinstance(v, dict):
                merged[k] = _merge_structured_fields([existing, v])
    return merged


def _merge_chunk_understandings(
    chunk_results: list[tuple[PdfChunk, Qwen4UnderstandingSchema]],
    *,
    total_pages: int,
    truncated_chunks: bool = False,
) -> dict[str, Any]:
    """Merge per-chunk PDF extractions into one cohesive document payload."""
    doc_type = "other"
    for _, schema in chunk_results:
        if schema.doc_type != "other":
            doc_type = schema.doc_type
            break

    summary = ""
    for _, schema in chunk_results:
        if schema.summary.strip():
            summary = schema.summary.strip()
            break
    if summary and len(chunk_results) > 1 and str(total_pages) not in summary:
        summary = f"{summary} ({total_pages} pages across {len(chunk_results)} chunks)"

    entities: list[str] = []
    seen_entities: set[str] = set()
    tags: list[str] = []
    seen_tags: set[str] = set()
    inferred_date: str | None = None
    key_texts: list[str] = []
    md_sections: list[str] = []

    for chunk, schema in chunk_results:
        for ent in schema.entities:
            key = ent.strip().lower()
            if key and key not in seen_entities:
                seen_entities.add(key)
                entities.append(ent.strip())
        for tag in schema.tags:
            t = tag.strip().lower()
            if t and t not in seen_tags and len(tags) < 8:
                seen_tags.add(t)
                tags.append(t)
        if inferred_date is None and schema.inferred_date:
            inferred_date = schema.inferred_date
        if schema.extracted_key_text.strip():
            key_texts.append(schema.extracted_key_text.strip())
        md = schema.extracted_markdown.strip()
        if md:
            if not md.lstrip().startswith("## Page"):
                hdr = (
                    f"## Page {chunk.start_page}"
                    if chunk.start_page == chunk.end_page
                    else f"## Pages {chunk.start_page}-{chunk.end_page}"
                )
                md = f"{hdr}\n\n{md}"
            md_sections.append(md)

    if truncated_chunks:
        md_sections.append(
            f"> *[Note: {total_pages}-page document exceeded max chunk limit; "
            "initial sections and final section were extracted.]*"
        )

    return {
        "doc_type": doc_type,
        "summary": summary,
        "entities": entities[:40],
        "tags": tags[:8],
        "inferred_date": inferred_date,
        "extracted_key_text": "\n".join(key_texts),
        "structured_fields": _merge_structured_fields(
            [schema.structured_fields for _, schema in chunk_results]
        ),
        "extracted_markdown": "\n\n".join(md_sections),
    }


class _PooledAiHttpMixin:
    """Shared thread-safe pooled `httpx.Client` lifecycle for Qwen 4 VLM & Embedding plugins."""

    _for_embeddings: bool = False

    def __init__(self, *, http_client: httpx.Client | None = None) -> None:
        self._http_client = http_client
        self._owned_client: httpx.Client | None = None
        self._owned_client_key: tuple[str | None, float, bool] | None = None
        self._client_lock = threading.Lock()

    def _get_client(self, cfg: Qwen4Config, *, for_pdf: bool = False) -> httpx.Client:
        if self._http_client is not None:
            return self._http_client
        if self._for_embeddings:
            ca_path = cfg.embedding_ca_cert_file or cfg.ca_cert_file
            timeout_val = float(cfg.timeout_seconds)
        elif for_pdf:
            ca_path = cfg.pdf_ca_cert_file or cfg.ca_cert_file
            timeout_val = float(cfg.pdf_timeout_seconds)
        else:
            ca_path = cfg.ca_cert_file
            timeout_val = float(cfg.timeout_seconds)
        key = (
            str(ca_path) if ca_path is not None else None,
            timeout_val,
            bool(cfg.trust_env),
        )
        with self._client_lock:
            if self._owned_client is not None and self._owned_client_key == key:
                return self._owned_client
            if self._owned_client is not None:
                self._owned_client.close()
            self._owned_client = build_ai_http_client(
                cfg,
                for_embeddings=self._for_embeddings,
                for_pdf=for_pdf,
                timeout=timeout_val,
            )
            self._owned_client_key = key
            return self._owned_client

    def close(self) -> None:
        with self._client_lock:
            if self._owned_client is not None:
                self._owned_client.close()
                self._owned_client = None
                self._owned_client_key = None


class Qwen4UnderstandPlugin(_PooledAiHttpMixin):
    """Stage 2 local Qwen 4 VLM/LLM structured understanding plugin (Tier 2 ONLY)."""

    name: str = "qwen4_understand"
    version: int = 1
    stage: Literal[1, 2] = 2
    min_privacy_tier: int = int(PrivacyTier.TIER2_AI_ALLOWED)
    depends_on: tuple[str, ...] = ()
    mime_prefixes: tuple[str, ...] = ("",)
    _for_embeddings: bool = False

    def endpoint_locality(self, config: AmberindexConfig) -> EndpointLocality:
        return config.ai.locality

    def to_search_fields(self, payload: dict[str, Any]) -> dict[str, Any]:
        fields: dict[str, Any] = {}
        if payload.get("doc_type"):
            fields["doc_type"] = str(payload["doc_type"])
        if payload.get("summary"):
            fields["summary"] = str(payload["summary"])
        if payload.get("entities"):
            fields["entities"] = _normalize_str_list(payload["entities"])
        if payload.get("tags"):
            fields["tags"] = _normalize_str_list(payload["tags"], max_items=8)
        key_parts: list[str] = []
        if payload.get("extracted_key_text"):
            key_parts.append(str(payload["extracted_key_text"]))
        if payload.get("extracted_markdown"):
            key_parts.append(str(payload["extracted_markdown"]))
        flat_fields = _flatten_structured_fields_text(payload.get("structured_fields"))
        if flat_fields:
            key_parts.append(flat_fields)
        if key_parts:
            fields["extracted_key_text"] = "\n\n".join(key_parts)[:50_000]
        return fields

    def _select_visual_proxy(self, ctx: ExtractionContext) -> Path | None:
        for preferred in ("vlm_proxy_1024", "storyboard_3x3", "thumb_webp"):
            p = ctx.existing_artifacts.get(preferred)
            if p is not None and p.is_file():
                return p
        return None

    def run(self, ctx: ExtractionContext) -> ExtractionResult:
        priv = ctx.config.privacy
        decision = ctx.policy.evaluate_endpoint(
            ctx.privacy_tier,
            locality=ctx.config.qwen4.locality,
            requires_tier2=True,
            allow_sensitive_on_local=priv.allow_sensitive_on_local,
            desensitize_remote_requests=priv.desensitize_remote_requests,
            remote_tier0_policy=priv.remote_tier0_policy,
        )
        if not decision.allowed:
            return ExtractionResult(skipped=True, skip_reason=decision.reason)
        if ctx.policy.is_mime_excluded_from_ai(ctx.mime_type):
            return ExtractionResult(
                skipped=True,
                skip_reason=f"MIME '{ctx.mime_type}' excluded from Stage 2 AI by policy.",
            )

        desensitizer = (
            build_desensitizer(privacy_config=priv) if decision.must_desensitize else None
        )
        guardrail_audit = GuardrailAudit()
        cfg = ctx.config.qwen4
        norm_mime = ctx.mime_type.split(";", 1)[0].strip().lower()
        is_pdf = norm_mime == "application/pdf"
        use_native_pdf = (
            is_pdf
            and decision.allow_binary_or_images
            and cfg.pdf_send_original
            and ctx.source_path is not None
            and ctx.source_path.is_file()
            and 0 < ctx.size_bytes <= cfg.pdf_max_bytes
        )

        meta_prompt = _build_metadata_prompt(
            ctx,
            desensitizer=desensitizer,
            max_tika_chars=24_000 if is_pdf else 4_000,
            audit=guardrail_audit,
        )

        target_model = (cfg.pdf_vlm_model or cfg.vlm_model) if is_pdf else cfg.vlm_model
        target_base_url = (cfg.pdf_base_url or cfg.base_url) if is_pdf else cfg.base_url
        target_api_key = (cfg.pdf_api_key or cfg.api_key) if is_pdf else cfg.api_key
        target_max_tokens = cfg.pdf_max_tokens if is_pdf else cfg.max_tokens
        target_timeout = cfg.pdf_timeout_seconds if is_pdf else cfg.timeout_seconds
        if is_pdf:
            target_effort, effort_reason = select_pdf_reasoning_effort(ctx, cfg)
        else:
            target_effort, effort_reason = cfg.reasoning_effort, "configured"
        sys_prompt = QWEN4_PDF_SYSTEM_PROMPT if is_pdf else QWEN4_SYSTEM_PROMPT
        prompt_hash = PDF_PROMPT_HASH if is_pdf else PROMPT_HASH

        url = target_base_url.rstrip("/") + "/chat/completions"
        headers = {
            "Authorization": f"Bearer {target_api_key}",
            "Content-Type": "application/json",
        }
        client = self._get_client(cfg, for_pdf=is_pdf)

        def _build_request_body(
            user_content: list[dict[str, Any]],
            *,
            effort: str | None,
            max_tokens: int,
            temperature: float = 0.1,
            presence_penalty: float | None = None,
        ) -> dict[str, Any]:
            # Zero-tool sandbox: NEVER pass `tools` or function definitions to archival VLM calls.
            req: dict[str, Any] = {
                "model": target_model,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "messages": [
                    {"role": "system", "content": sys_prompt},
                    {"role": "user", "content": user_content},
                ],
            }
            if presence_penalty is not None:
                req["presence_penalty"] = presence_penalty
            if is_pdf:
                req["response_format"] = {"type": "json_object"}
            else:
                req["response_format"] = {
                    "type": "json_schema",
                    "json_schema": {
                        "name": "amberindex_understanding",
                        "strict": True,
                        "schema": Qwen4UnderstandingSchema.model_json_schema(),
                    },
                }
            if effort is not None:
                # OpenAI Chat Completions standard field (Splash, vLLM, OpenAI, Glimmer 1.5)
                req["reasoning_effort"] = effort
            return req

        def _invoke(req_body: dict[str, Any]) -> tuple[dict[str, Any], Any, str | None]:
            resp = client.post(
                url,
                json=req_body,
                headers=headers,
                timeout=target_timeout,
            )
            resp.raise_for_status()
            parsed = resp.json()
            ch = parsed["choices"][0]
            return parsed, ch["message"].get("content"), ch.get("finish_reason")

        def _is_empty_content(content: Any) -> bool:
            return content is None or (isinstance(content, str) and not content.strip())

        def _invoke_with_resilience(
            user_content: list[dict[str, Any]],
            *,
            effort: str | None,
            reason: str,
        ) -> tuple[Qwen4UnderstandingSchema, dict[str, Any], str | None, str]:
            req_body = _build_request_body(
                user_content, effort=effort, max_tokens=target_max_tokens
            )
            used_eff = effort
            used_reason = reason

            try:
                data, raw_content, finish_reason = _invoke(req_body)
            except httpx.ReadTimeout:
                if (
                    is_pdf
                    and cfg.pdf_fallback_to_low_on_timeout
                    and used_eff in {"high", "xhigh"}
                ):
                    logger.warning(
                        "PDF %s timed out under reasoning_effort=%s; retrying once with 'low'.",
                        ctx.rel_path,
                        used_eff,
                    )
                    retry_body = {**req_body, "reasoning_effort": "low"}
                    data, raw_content, finish_reason = _invoke(retry_body)
                    used_eff = "low"
                    used_reason = f"{used_reason}+timeout_low_fallback"
                else:
                    raise

            # Try initial parse; on empty content or length-truncated JSON, retry once cleanly.
            parse_err: Exception | None = None
            if not _is_empty_content(raw_content):
                try:
                    return (
                        _parse_structured_understanding(raw_content),
                        data,
                        used_eff,
                        used_reason,
                    )
                except (json.JSONDecodeError, ValueError) as exc:
                    parse_err = exc

            needs_retry = _is_empty_content(raw_content) or (
                parse_err is not None and finish_reason == "length"
            )
            if needs_retry:
                anti_loop_content = [
                    *user_content,
                    {
                        "type": "text",
                        "text": (
                            "IMPORTANT: Keep internal reasoning very brief (do NOT repeat "
                            "yourself or loop) and output the complete valid JSON object "
                            "directly within the token budget."
                        ),
                    },
                ]
                if (
                    is_pdf
                    and cfg.pdf_fallback_to_low_on_truncation
                    and used_eff in {"high", "xhigh"}
                ):
                    logger.warning(
                        "PDF %s truncated under reasoning_effort=%s (finish_reason=%r); "
                        "retrying once with reasoning_effort='low' + anti-loop decoding.",
                        ctx.rel_path,
                        used_eff,
                        finish_reason,
                    )
                    fallback_body = _build_request_body(
                        anti_loop_content,
                        effort="low",
                        max_tokens=int(req_body["max_tokens"]),
                        temperature=0.45,
                        presence_penalty=0.6,
                    )
                    data, raw_content, finish_reason = _invoke(fallback_body)
                    used_eff = "low"
                    used_reason = f"{used_reason}+low_fallback"
                elif finish_reason == "length" or _is_empty_content(raw_content):
                    bumped_tokens = min(max(int(req_body["max_tokens"]) * 2, 12288), 24576)
                    logger.warning(
                        "Object %s truncated/empty (finish_reason=%r, max_tokens=%d); "
                        "retrying once with max_tokens=%d + anti-loop decoding.",
                        ctx.rel_path,
                        finish_reason,
                        req_body["max_tokens"],
                        bumped_tokens,
                    )
                    retry_body = _build_request_body(
                        anti_loop_content,
                        effort=used_eff,
                        max_tokens=bumped_tokens,
                        temperature=0.45,
                        presence_penalty=0.6,
                    )
                    data, raw_content, finish_reason = _invoke(retry_body)
                    used_reason = f"{used_reason}+token_bump_retry"

            if _is_empty_content(raw_content):
                usage = data.get("usage")
                comp_toks = usage.get("completion_tokens") if isinstance(usage, dict) else None
                details = (
                    usage.get("completion_tokens_details")
                    if isinstance(usage, dict)
                    and isinstance(usage.get("completion_tokens_details"), dict)
                    else {}
                )
                reason_toks = details.get("reasoning_tokens")
                raise ValueError(
                    f"VLM returned empty content (finish_reason={finish_reason!r}, "
                    f"completion_tokens={comp_toks}, reasoning_tokens={reason_toks}); "
                    "increase qwen4.max_tokens / pdf_max_tokens or lower reasoning_effort"
                )
            return _parse_structured_understanding(raw_content), data, used_eff, used_reason

        def _run_chunked_pdf(
            src_pdf: Path,
            *,
            max_pages: int,
            max_bytes: int,
            reason_suffix: str = "",
            allow_shrink_retry: bool = True,
        ) -> ExtractionResult | None:
            with tempfile.TemporaryDirectory(prefix="amberindex_pdf_") as tmp_dir:
                chunks = split_pdf_into_chunks(
                    src_pdf,
                    Path(tmp_dir),
                    max_pages_per_chunk=max_pages,
                    max_chunk_bytes=max_bytes,
                )
                if len(chunks) <= 1:
                    return None

                total_pages = chunks[0].total_pages
                truncated_chunks = False
                if len(chunks) > cfg.pdf_max_chunks:
                    chunks = [*chunks[: cfg.pdf_max_chunks - 1], chunks[-1]]
                    truncated_chunks = True

                # Very large multi-chunk scans (>= 4 chunks) use `low` in auto mode so 40-104p
                # books finish reliably without multi-chunk reasoning blowups.
                chunk_effort = target_effort
                chunk_base_reason = f"{effort_reason}:chunked_{len(chunks)}{reason_suffix}"
                if cfg.pdf_reasoning_effort == "auto" and len(chunks) >= 4:
                    chunk_effort = "low"
                    chunk_base_reason = (
                        f"chunked_large_pdf:{total_pages}p_{len(chunks)}chunks{reason_suffix}"
                    )

                pdf_stem = Path(ctx.rel_path).stem or ctx.sha256[:12]
                chunk_results: list[tuple[PdfChunk, Qwen4UnderstandingSchema]] = []
                skipped_ranges: list[str] = []
                succeeded_chunks = 0
                last_chunk_err: Exception | None = None
                sum_prompt = 0
                sum_completion = 0
                sum_total = 0
                last_model_id = target_model
                efforts_used: set[str] = set()
                subsplit_counter = 0

                def _process_chunk(chunk: PdfChunk, *, depth: int = 0) -> None:
                    nonlocal succeeded_chunks, last_chunk_err, sum_prompt, sum_completion
                    nonlocal sum_total, last_model_id, subsplit_counter
                    chunk_note = (
                        f"PDF chunk {chunk.chunk_index}/{chunk.total_chunks}: "
                        f"pages {chunk.start_page}-{chunk.end_page} of {chunk.total_pages}. "
                        f"Start extracted_markdown page headings at `## Page {chunk.start_page}`."
                    )
                    chunk_content: list[dict[str, Any]] = [
                        {"type": "text", "text": f"{meta_prompt}\n\n{chunk_note}"},
                        {
                            "type": "file",
                            "file": {
                                "filename": (
                                    f"{pdf_stem}_p{chunk.start_page}-p{chunk.end_page}.pdf"
                                ),
                                "file_data": _encode_pdf_data_uri(chunk.path),
                            },
                        },
                    ]
                    try:
                        validated, data, c_eff, _ = _invoke_with_resilience(
                            chunk_content,
                            effort=chunk_effort,
                            reason=chunk_base_reason,
                        )
                    except (ValueError, json.JSONDecodeError, httpx.ReadTimeout) as exc:
                        last_chunk_err = exc
                        span = chunk.end_page - chunk.start_page + 1
                        if span > 1 and depth < 3 and can_chunk_pdf():
                            half_pages = max(1, span // 2)
                            subsplit_counter += 1
                            sub_dir = Path(tmp_dir) / f"subsplit_{subsplit_counter}"
                            logger.warning(
                                "PDF chunk %s (p%d-p%d) failed (%s); sub-splitting into <=%dp "
                                "slices without discarding prior chunks.",
                                ctx.rel_path,
                                chunk.start_page,
                                chunk.end_page,
                                type(exc).__name__,
                                half_pages,
                            )
                            sub_chunks = split_pdf_into_chunks(
                                chunk.path,
                                sub_dir,
                                max_pages_per_chunk=half_pages,
                                max_chunk_bytes=max_bytes,
                            )
                            if len(sub_chunks) > 1:
                                for sub in sub_chunks:
                                    remapped = PdfChunk(
                                        chunk_index=chunk.chunk_index,
                                        total_chunks=chunk.total_chunks,
                                        start_page=chunk.start_page + sub.start_page - 1,
                                        end_page=chunk.start_page + sub.end_page - 1,
                                        total_pages=total_pages,
                                        path=sub.path,
                                        size_bytes=sub.size_bytes,
                                    )
                                    _process_chunk(remapped, depth=depth + 1)
                                return
                        rng_label = (
                            f"p{chunk.start_page}"
                            if chunk.start_page == chunk.end_page
                            else f"p{chunk.start_page}-p{chunk.end_page}"
                        )
                        logger.warning(
                            "Skipping stuck PDF slice %s (%s) after retries (%s); "
                            "preserving all other extracted sections.",
                            ctx.rel_path,
                            rng_label,
                            exc,
                        )
                        skipped_ranges.append(rng_label)
                        hdr = (
                            f"## Page {chunk.start_page}"
                            if chunk.start_page == chunk.end_page
                            else f"## Pages {chunk.start_page}-{chunk.end_page}"
                        )
                        chunk_results.append(
                            (
                                chunk,
                                Qwen4UnderstandingSchema(
                                    doc_type="other",
                                    summary="",
                                    extracted_markdown=(
                                        f"{hdr}\n\n> *[Extraction skipped: model exhausted "
                                        "reasoning budget on this section]*"
                                    ),
                                ),
                            )
                        )
                        return

                    succeeded_chunks += 1
                    chunk_results.append((chunk, validated))
                    if c_eff:
                        efforts_used.add(c_eff)
                    last_model_id = str(data.get("model") or last_model_id)
                    usage = data.get("usage")
                    if isinstance(usage, dict):
                        sum_prompt += int(usage.get("prompt_tokens") or 0)
                        sum_completion += int(usage.get("completion_tokens") or 0)
                        sum_total += int(usage.get("total_tokens") or 0)

                for chunk in chunks:
                    try:
                        _process_chunk(chunk)
                    except httpx.HTTPStatusError as exc:
                        if (
                            exc.response.status_code == 400
                            and allow_shrink_retry
                            and (max_pages > 2 or max_bytes > 3 * 1024 * 1024)
                        ):
                            next_pages = max(2, max_pages // 2)
                            next_bytes = max(2 * 1024 * 1024, max_bytes // 2)
                            logger.warning(
                                "PDF chunk %s (p%d-p%d) got HTTP 400; shrinking chunks to "
                                "<=%dp / <=%dB.",
                                ctx.rel_path,
                                chunk.start_page,
                                chunk.end_page,
                                next_pages,
                                next_bytes,
                            )
                            return _run_chunked_pdf(
                                src_pdf,
                                max_pages=next_pages,
                                max_bytes=next_bytes,
                                reason_suffix=f"{reason_suffix}+shrink400",
                                allow_shrink_retry=False,
                            )
                        raise

                if succeeded_chunks == 0:
                    if last_chunk_err is not None:
                        raise last_chunk_err
                    raise ValueError(f"No chunks succeeded for PDF {ctx.rel_path}")

                merged_raw = _merge_chunk_understandings(
                    chunk_results,
                    total_pages=total_pages,
                    truncated_chunks=truncated_chunks,
                )
                guarded_payload = apply_output_guardrails(merged_raw, audit=guardrail_audit)
                guarded_payload["guardrail"] = guardrail_audit.to_dict()

                effective_effort: str | None = (
                    next(iter(efforts_used))
                    if len(efforts_used) == 1
                    else ("mixed" if efforts_used else chunk_effort)
                )
                chunk_token_usage: dict[str, Any] = {
                    "prompt_tokens": sum_prompt,
                    "completion_tokens": sum_completion,
                    "total_tokens": sum_total,
                    "reasoning_effort": effective_effort,
                    "reasoning_reason": chunk_base_reason,
                    "pdf_chunks": len(chunk_results),
                    "pdf_pages": total_pages,
                    "truncated_chunks": truncated_chunks,
                }
                if skipped_ranges:
                    chunk_token_usage["skipped_ranges"] = skipped_ranges
                return ExtractionResult(
                    payload=guarded_payload,
                    model_id=last_model_id,
                    prompt_hash=prompt_hash,
                    token_usage=chunk_token_usage,
                )

        # Proactive chunking for large or many-page online PDFs
        tika_pages = _tika_page_count(ctx) if is_pdf else None
        needs_chunking = (
            use_native_pdf
            and ctx.source_path is not None
            and cfg.pdf_chunking_enabled
            and can_chunk_pdf()
            and (
                ctx.size_bytes > cfg.pdf_chunk_max_bytes
                or (tika_pages is not None and tika_pages > cfg.pdf_chunk_max_pages)
            )
        )
        if needs_chunking and ctx.source_path is not None:
            chunked_res = _run_chunked_pdf(
                ctx.source_path,
                max_pages=cfg.pdf_chunk_max_pages,
                max_bytes=cfg.pdf_chunk_max_bytes,
            )
            if chunked_res is not None:
                return chunked_res

        user_content: list[dict[str, Any]] = [{"type": "text", "text": meta_prompt}]
        # Attach original online PDF directly when permitted, or fall back to lightweight proxy
        if use_native_pdf and ctx.source_path is not None:
            pdf_name = Path(ctx.rel_path).name or f"{ctx.sha256[:12]}.pdf"
            user_content.append(
                {
                    "type": "file",
                    "file": {
                        "filename": pdf_name,
                        "file_data": _encode_pdf_data_uri(ctx.source_path),
                    },
                }
            )
        elif decision.allow_binary_or_images:
            proxy_path = self._select_visual_proxy(ctx)
            if proxy_path is not None:
                user_content.append(
                    {
                        "type": "image_url",
                        "image_url": {"url": _encode_proxy_data_uri(proxy_path)},
                    }
                )

        try:
            validated, data, used_effort, used_reason = _invoke_with_resilience(
                user_content,
                effort=target_effort,
                reason=effort_reason,
            )
        except (ValueError, json.JSONDecodeError):
            # If a whole multi-page PDF still exhausts reasoning tokens after anti-loop retry,
            # split it into smaller chunks so dense tables cannot stall the entire document.
            if (
                use_native_pdf
                and ctx.source_path is not None
                and cfg.pdf_chunking_enabled
                and can_chunk_pdf()
                and (tika_pages is None or tika_pages > 1)
            ):
                logger.warning(
                    "Whole PDF %s exhausted reasoning/output budget; retrying via smaller chunks.",
                    ctx.rel_path,
                )
                chunked_res = _run_chunked_pdf(
                    ctx.source_path,
                    max_pages=min(cfg.pdf_chunk_max_pages, 4),
                    max_bytes=min(cfg.pdf_chunk_max_bytes, 4 * 1024 * 1024),
                    reason_suffix="+trunc_chunk_fallback",
                )
                if chunked_res is not None:
                    return chunked_res
            raise
        except httpx.HTTPStatusError as exc:
            if not (use_native_pdf and exc.response.status_code == 400):
                raise
            # Reactive 400 self-healing: try chunking first, then cover proxy fallback.
            if (
                ctx.source_path is not None
                and cfg.pdf_chunking_enabled
                and can_chunk_pdf()
            ):
                logger.warning(
                    "Whole PDF %s rejected with HTTP 400; retrying via tighter PDF chunks.",
                    ctx.rel_path,
                )
                chunked_res = _run_chunked_pdf(
                    ctx.source_path,
                    max_pages=min(cfg.pdf_chunk_max_pages, 6),
                    max_bytes=min(cfg.pdf_chunk_max_bytes, 4 * 1024 * 1024),
                    reason_suffix="+400_chunk_fallback",
                )
                if chunked_res is not None:
                    return chunked_res
            proxy_path = self._select_visual_proxy(ctx)
            if proxy_path is None:
                raise
            logger.warning(
                "PDF %s rejected with HTTP 400 and cannot be chunked further; "
                "falling back to lightweight visual proxy.",
                ctx.rel_path,
            )
            proxy_content: list[dict[str, Any]] = [
                {"type": "text", "text": meta_prompt},
                {
                    "type": "image_url",
                    "image_url": {"url": _encode_proxy_data_uri(proxy_path)},
                },
            ]
            validated, data, used_effort, used_reason = _invoke_with_resilience(
                proxy_content,
                effort="low",
                reason=f"{effort_reason}+proxy_400_fallback",
            )

        usage = data.get("usage")
        guarded_payload = apply_output_guardrails(validated.model_dump(), audit=guardrail_audit)
        guarded_payload["guardrail"] = guardrail_audit.to_dict()

        token_usage = (
            {
                "prompt_tokens": usage.get("prompt_tokens"),
                "completion_tokens": usage.get("completion_tokens"),
                "total_tokens": usage.get("total_tokens"),
                "reasoning_effort": used_effort,
                "reasoning_reason": used_reason,
            }
            if isinstance(usage, dict)
            else {"reasoning_effort": used_effort, "reasoning_reason": used_reason}
        )

        return ExtractionResult(
            payload=guarded_payload,
            model_id=str(data.get("model") or target_model),
            prompt_hash=prompt_hash,
            token_usage=token_usage,
        )


def build_semantic_card(ctx: ExtractionContext) -> str:
    """Build unified semantic card text for embedding generation (Section 7.2)."""
    exif = ctx.existing_enrichments.get("exiftool", {})
    qwen = ctx.existing_enrichments.get("qwen4_understand", {})

    filename = Path(ctx.rel_path).name if ctx.rel_path else ""
    parts = [
        f"filename: {filename}",
        f"path: {ctx.rel_path}",
    ]
    if exif.get("taken_at"):
        parts.append(f"date: {exif['taken_at']}")
    camera = " ".join(
        str(x) for x in (exif.get("camera_make"), exif.get("camera_model")) if x
    ).strip()
    if camera:
        parts.append(f"camera: {camera}")
    if qwen.get("doc_type"):
        parts.append(f"doc_type: {qwen['doc_type']}")
    if qwen.get("summary"):
        parts.append(f"summary: {qwen['summary']}")
    if qwen.get("entities"):
        parts.append("entities: " + ", ".join(str(e) for e in qwen["entities"]))
    if qwen.get("tags"):
        parts.append("tags: " + ", ".join(str(t) for t in qwen["tags"]))
    if qwen.get("extracted_key_text"):
        parts.append(f"key_text: {str(qwen['extracted_key_text'])[:1000]}")
    return "\n".join(parts)


class Qwen4EmbedderPlugin(_PooledAiHttpMixin):
    """Stage 2 local embedding generator writing vectors into `object_embeddings` (Tier 2 ONLY)."""

    name: str = "embedder"
    version: int = 1
    stage: Literal[1, 2] = 2
    min_privacy_tier: int = int(PrivacyTier.TIER2_AI_ALLOWED)
    depends_on: tuple[str, ...] = ("qwen4_understand",)
    mime_prefixes: tuple[str, ...] = ("",)
    _for_embeddings: bool = True

    def endpoint_locality(self, config: AmberindexConfig) -> EndpointLocality:
        return config.ai.locality

    def run(self, ctx: ExtractionContext) -> ExtractionResult:
        ai_cfg = ctx.config.qwen4
        if not ai_cfg.embedding_enabled:
            return ExtractionResult(
                skipped=True,
                skip_reason="Embeddings disabled (`ai.embedding_enabled = false`).",
            )
        priv = ctx.config.privacy
        decision = ctx.policy.evaluate_endpoint(
            ctx.privacy_tier,
            locality=ai_cfg.locality,
            requires_tier2=True,
            allow_sensitive_on_local=priv.allow_sensitive_on_local,
            desensitize_remote_requests=priv.desensitize_remote_requests,
            remote_tier0_policy=priv.remote_tier0_policy,
        )
        if not decision.allowed:
            return ExtractionResult(skipped=True, skip_reason=decision.reason)
        if ctx.policy.is_mime_excluded_from_ai(ctx.mime_type):
            return ExtractionResult(
                skipped=True,
                skip_reason=f"MIME '{ctx.mime_type}' excluded from Stage 2 AI by policy.",
            )

        card = build_semantic_card(ctx)
        if decision.must_desensitize:
            card = build_desensitizer(privacy_config=priv).desensitize_text(card)
        embed_base = (ai_cfg.embedding_base_url or ai_cfg.base_url).rstrip("/")
        embed_key = ai_cfg.embedding_api_key or ai_cfg.api_key
        url = embed_base + "/embeddings"
        headers = {
            "Authorization": f"Bearer {embed_key}",
            "Content-Type": "application/json",
        }
        body = {
            "model": ai_cfg.embedding_model,
            "input": card,
        }

        client = self._get_client(ai_cfg)
        resp = client.post(
            url,
            json=body,
            headers=headers,
            timeout=ai_cfg.timeout_seconds,
        )
        if resp.status_code in {404, 501}:
            return ExtractionResult(
                skipped=True,
                skip_reason=(
                    f"Embeddings endpoint unsupported at {url} (HTTP {resp.status_code}); "
                    "configure `ai.embedding_base_url` or set `ai.embedding_enabled: false`."
                ),
            )
        resp.raise_for_status()

        data = resp.json()
        vec = tuple(float(x) for x in data["data"][0]["embedding"])
        model_id = str(data.get("model") or ctx.config.qwen4.embedding_model)

        return ExtractionResult(
            payload={"card_length": len(card), "dimensions": len(vec)},
            model_id=model_id,
            embedding=vec,
            embedding_model_id=model_id,
        )
