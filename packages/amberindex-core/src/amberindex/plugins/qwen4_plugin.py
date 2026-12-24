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
import re
import ssl
import threading
from pathlib import Path
from typing import Any, Literal

import httpx
from pydantic import BaseModel, Field

from amberindex.config import AmberindexConfig, EndpointLocality, Qwen4Config
from amberindex.desensitize import Desensitizer, build_desensitizer
from amberindex.plugins.base import ExtractionContext, ExtractionResult
from amberindex.policy import PrivacyTier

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
)

PROMPT_HASH = hashlib.sha256(QWEN4_SYSTEM_PROMPT.encode("utf-8")).hexdigest()[:16]


def build_ai_http_client(
    cfg: Qwen4Config, *, for_embeddings: bool = False, timeout: float | None = None
) -> httpx.Client:
    """Create an `httpx.Client` honoring pinned self-signed CA cert & proxy bypass (`trust_env`)."""
    ca_path = (
        (cfg.embedding_ca_cert_file or cfg.ca_cert_file) if for_embeddings else cfg.ca_cert_file
    )
    verify: bool | ssl.SSLContext = True
    if ca_path is not None:
        verify = ssl.create_default_context(cafile=str(ca_path))
    return httpx.Client(
        timeout=timeout if timeout is not None else cfg.timeout_seconds,
        verify=verify,
        trust_env=cfg.trust_env,
    )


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
    if isinstance(data.get("tags"), list) and len(data["tags"]) > 8:
        data["tags"] = [str(t) for t in data["tags"][:8]]
    return Qwen4UnderstandingSchema.model_validate(data)


class Qwen4UnderstandingSchema(BaseModel):
    """Exact Structured Outputs JSON Schema defined in PLAN Section 7.2."""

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


def _encode_proxy_data_uri(proxy_path: Path) -> str:
    raw = proxy_path.read_bytes()
    ext = proxy_path.suffix.lower().lstrip(".")
    mime = "image/webp" if ext == "webp" else f"image/{ext or 'jpeg'}"
    b64 = base64.b64encode(raw).decode("ascii")
    return f"data:{mime};base64,{b64}"


def _build_metadata_prompt(
    ctx: ExtractionContext, *, desensitizer: Desensitizer | None = None
) -> str:
    exif = ctx.existing_enrichments.get("exiftool", {})
    tika = ctx.existing_enrichments.get("tika", {})
    text_snippet = str(tika.get("text_content", "") or "")[:4000]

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
    return "Analyze this archived item:\n" + json.dumps(info, ensure_ascii=False, indent=2)


class _PooledAiHttpMixin:
    """Shared thread-safe pooled `httpx.Client` lifecycle for Qwen 4 VLM & Embedding plugins."""

    _for_embeddings: bool = False

    def __init__(self, *, http_client: httpx.Client | None = None) -> None:
        self._http_client = http_client
        self._owned_client: httpx.Client | None = None
        self._owned_client_key: tuple[str | None, float, bool] | None = None
        self._client_lock = threading.Lock()

    def _get_client(self, cfg: Qwen4Config) -> httpx.Client:
        if self._http_client is not None:
            return self._http_client
        ca_path = (
            (cfg.embedding_ca_cert_file or cfg.ca_cert_file)
            if self._for_embeddings
            else cfg.ca_cert_file
        )
        key = (
            str(ca_path) if ca_path is not None else None,
            float(cfg.timeout_seconds),
            bool(cfg.trust_env),
        )
        with self._client_lock:
            if self._owned_client is not None and self._owned_client_key == key:
                return self._owned_client
            if self._owned_client is not None:
                self._owned_client.close()
            self._owned_client = build_ai_http_client(cfg, for_embeddings=self._for_embeddings)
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
            fields["entities"] = list(payload["entities"])
        if payload.get("tags"):
            fields["tags"] = list(payload["tags"])
        if payload.get("extracted_key_text"):
            fields["extracted_key_text"] = str(payload["extracted_key_text"])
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

        desensitizer = (
            build_desensitizer(privacy_config=priv) if decision.must_desensitize else None
        )
        user_content: list[dict[str, Any]] = [
            {"type": "text", "text": _build_metadata_prompt(ctx, desensitizer=desensitizer)},
        ]
        # Only attach visual proxy image if binary/image transit is permitted for this locality
        if decision.allow_binary_or_images:
            proxy_path = self._select_visual_proxy(ctx)
            if proxy_path is not None:
                user_content.append(
                    {
                        "type": "image_url",
                        "image_url": {"url": _encode_proxy_data_uri(proxy_path)},
                    }
                )

        body: dict[str, Any] = {
            "model": ctx.config.qwen4.vlm_model,
            "max_tokens": ctx.config.qwen4.max_tokens,
            "temperature": 0.1,
            "messages": [
                {"role": "system", "content": QWEN4_SYSTEM_PROMPT},
                {"role": "user", "content": user_content},
            ],
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "amberindex_understanding",
                    "strict": True,
                    "schema": Qwen4UnderstandingSchema.model_json_schema(),
                },
            },
        }
        if ctx.config.qwen4.reasoning_effort is not None:
            # OpenAI Chat Completions standard field (honored by Splash, vLLM, OpenAI, Glimmer 1.5)
            body["reasoning_effort"] = ctx.config.qwen4.reasoning_effort

        url = ctx.config.qwen4.base_url.rstrip("/") + "/chat/completions"
        headers = {
            "Authorization": f"Bearer {ctx.config.qwen4.api_key}",
            "Content-Type": "application/json",
        }

        client = self._get_client(ctx.config.qwen4)
        resp = client.post(
            url,
            json=body,
            headers=headers,
            timeout=ctx.config.qwen4.timeout_seconds,
        )
        resp.raise_for_status()

        data = resp.json()
        choice = data["choices"][0]
        raw_content = choice["message"].get("content")
        usage = data.get("usage")
        if raw_content is None or (isinstance(raw_content, str) and not raw_content.strip()):
            finish_reason = choice.get("finish_reason")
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
                "increase qwen4.max_tokens or lower reasoning_effort"
            )
        validated = _parse_structured_understanding(raw_content)
        token_usage = (
            {
                "prompt_tokens": usage.get("prompt_tokens"),
                "completion_tokens": usage.get("completion_tokens"),
                "total_tokens": usage.get("total_tokens"),
            }
            if isinstance(usage, dict)
            else None
        )

        return ExtractionResult(
            payload=validated.model_dump(),
            model_id=str(data.get("model") or ctx.config.qwen4.vlm_model),
            prompt_hash=PROMPT_HASH,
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
