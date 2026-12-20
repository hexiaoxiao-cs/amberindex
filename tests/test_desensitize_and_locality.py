"""Tests for config locality (`local` vs `remote`) and mandatory outbound desensitization."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest
from PIL import Image
from pydantic import ValidationError
from typer.testing import CliRunner

from amberindex.catalog import InMemoryCatalogStore
from amberindex.cli import CliRuntime, app, runtime_override
from amberindex.config import (
    AmberindexConfig,
    MeilisearchConfig,
    NtfyConfig,
    PresidioConfig,
    PrivacyRuntimeConfig,
    Qwen4Config,
    TikaConfig,
)
from amberindex.desensitize import (
    DesensitizationReport,
    Desensitizer,
    build_desensitizer,
    get_desensitizer_status,
)
from amberindex.notify import NtfyNotifier
from amberindex.plugins.base import PluginRegistry
from amberindex.plugins.exiftool_plugin import ExifToolPlugin
from amberindex.plugins.proxy_plugin import ProxyPlugin
from amberindex.plugins.qwen4_plugin import Qwen4EmbedderPlugin, Qwen4UnderstandPlugin
from amberindex.plugins.tika_plugin import TikaPlugin
from amberindex.policy import TIER0_SAFE_SEARCH_FIELDS, load_policy
from amberindex.projector import InMemorySearchIndexClient, MeilisearchProjector
from amberindex.scanner import Scanner, compute_sha256
from amberindex.tape.driver import MockTapeDriver
from amberindex.worker import Worker

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "deploy" / "config" / "policy.example.yaml"
runner = CliRunner()


# ---------------------------------------------------------------------------
# 1. Desensitizer unit tests (PII, secrets, Luhn cards, GPS, sensitive paths)
# ---------------------------------------------------------------------------


def test_desensitizer_redacts_secrets_pii_and_preserves_safe_hashes() -> None:
    des = Desensitizer(custom_patterns=[r"INTERNAL-\d{5}"])
    report = DesensitizationReport()
    sha256_sample = "a" * 64
    non_luhn_num = "4111-1111-1111-1112"  # fails Luhn check
    luhn_card = "4532-0151-1283-0366"  # passes Luhn check (standard Visa test number)

    sample = (
        f"sha256={sha256_sample}\n"
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtmpkey==\n-----END RSA PRIVATE KEY-----\n"
        "jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\n"
        "aws=AKIAIOSFODNN7EXAMPLE\n"
        "openai=sk-proj1234567890abcdefghij1234\n"
        "github=ghp_1234567890abcdefghijklmnop1234\n"
        "password=SuperSecret99!\n"
        "ssn=123-45-6789\n"
        "cn_id=11010519900307123X\n"
        "iban=DE89370400440532013000\n"
        f"card_real={luhn_card}\n"
        f"card_fake={non_luhn_num}\n"
        "email=alice.smith@example.org\n"
        "phone_us=+1 (415) 555-0199\n"
        "phone_cn=13812345678\n"
        "ticket=INTERNAL-54321\n"
    )

    out = des.desensitize_text(sample, report=report)

    # Sensitive values are completely stripped
    for secret in (
        "MIIEowIBAAKCAQEAtmpkey==",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "AKIAIOSFODNN7EXAMPLE",
        "sk-proj1234567890abcdefghij1234",
        "ghp_1234567890abcdefghijklmnop1234",
        "SuperSecret99!",
        "123-45-6789",
        "11010519900307123X",
        "DE89370400440532013000",
        luhn_card,
        "alice.smith@example.org",
        "(415) 555-0199",
        "13812345678",
        "INTERNAL-54321",
    ):
        assert secret not in out, f"Secret leaked after desensitization: {secret}"

    # Placeholders present
    assert "[REDACTED_PRIVATE_KEY]" in out
    assert "[REDACTED_JWT]" in out
    assert "[REDACTED_AWS_KEY]" in out
    assert "[REDACTED_API_KEY]" in out
    assert "[REDACTED_SECRET]" in out
    assert "[REDACTED_SSN]" in out
    assert "[REDACTED_NATIONAL_ID]" in out
    assert "[REDACTED_IBAN]" in out
    assert "[REDACTED_CARD]" in out
    assert "[REDACTED_EMAIL]" in out
    assert "[REDACTED_PHONE]" in out
    assert "[REDACTED_CUSTOM]" in out

    # Non-sensitive values are preserved (zero false positives on SHA-256 / non-Luhn numbers)
    assert sha256_sample in out
    assert non_luhn_num in out
    assert report.total_redactions >= 13


def test_desensitizer_redacts_gps_metadata_and_sensitive_paths() -> None:
    des = Desensitizer()
    report = DesensitizationReport()
    payload = {
        "rel_path": "users/alice@example.com/tax_2026/my_passport_scan.jpg",
        "paths": ["photos/syntax_notes.md", "finance/bank_statement.pdf"],
        "exif": {
            "camera_make": "Fujifilm",
            "gps_latitude": 35.0116,
            "gps_longitude": 135.7681,
            "ownername": "Alice Smith",
        },
        "tika_author": "Bob Secret",
        "tika_text_excerpt": "Contact alice@example.com about SSN 123-45-6789",
    }

    cleaned = des.desensitize_payload(payload, report=report)
    assert "alice@example.com" not in cleaned["rel_path"]
    assert "tax" not in cleaned["rel_path"].lower()
    assert "passport" not in cleaned["rel_path"].lower()
    # Benign word containing 'tax' substring ("syntax") MUST NOT be falsely redacted
    assert cleaned["paths"][0] == "photos/syntax_notes.md"
    assert "finance" not in cleaned["paths"][1].lower()
    assert "bank" not in cleaned["paths"][1].lower()
    assert cleaned["exif"]["camera_make"] == "Fujifilm"
    assert cleaned["exif"]["gps_latitude"] == "[REDACTED]"
    assert cleaned["exif"]["gps_longitude"] == "[REDACTED]"
    assert cleaned["exif"]["ownername"] == "[REDACTED]"
    assert cleaned["tika_author"] == "[REDACTED]"
    assert "123-45-6789" not in cleaned["tika_text_excerpt"]
    assert report.total_redactions >= 8


# ---------------------------------------------------------------------------
# 2. Config locality validation (`locality: local` vs `locality: remote`)
# ---------------------------------------------------------------------------


def test_config_rejects_public_urls_marked_as_local_and_allows_remote() -> None:
    # Public cloud endpoints MUST be rejected if misconfigured as `locality: local`
    with pytest.raises(ValidationError, match="locality='local'"):
        Qwen4Config(base_url="https://api.openai.com/v1", locality="local")

    with pytest.raises(ValidationError, match="locality='local'"):
        TikaConfig(url="https://tika.cloud-provider.example", locality="local")

    with pytest.raises(ValidationError, match="locality='local'"):
        MeilisearchConfig(url="https://ms-cloud.meilisearch.io", locality="local")

    with pytest.raises(ValidationError, match="locality='local'"):
        NtfyConfig(url="https://ntfy.sh", locality="local")

    # Explicitly marking `locality: remote` accepts public endpoints cleanly
    q_rem = Qwen4Config(base_url="https://api.openai.com/v1", locality="remote")
    assert q_rem.locality == "remote"
    n_rem = NtfyConfig(url="https://ntfy.sh", locality="remote")
    assert n_rem.locality == "remote"

    # Loopback, RFC1918 LAN, *.internal, and Docker container hostnames are valid `local`
    assert Qwen4Config(base_url="http://127.0.0.1:8000/v1", locality="local").locality == "local"
    assert Qwen4Config(base_url="http://192.168.1.50:8000/v1", locality="local").locality == "local"
    assert (
        Qwen4Config(base_url="http://qwen4.internal:8000/v1", locality="local").locality == "local"
    )
    assert TikaConfig(url="http://tika:9998", locality="local").locality == "local"


# ---------------------------------------------------------------------------
# 3. Local sensitive processing (`locality: local` + `allow_sensitive_on_local=True`)
# ---------------------------------------------------------------------------


def test_local_endpoints_can_process_tier0_sensitive_data_unredacted(tmp_path: Path) -> None:
    """Anything processed on localhost/local endpoints may send sensitive info directly."""
    cfg = AmberindexConfig()
    cfg.paths.nas_hot_root = tmp_path / "nas_hot"
    cfg.paths.artifacts_root = tmp_path / "artifacts"
    cfg.paths.policy_file = POLICY_PATH
    cfg.qwen4.base_url = "http://127.0.0.1:8000/v1"
    cfg.qwen4.locality = "local"
    cfg.tika.locality = "local"
    cfg.meilisearch.locality = "local"
    cfg.qwen4.embedding_dimensions = 4
    cfg.meilisearch.embedding_dimensions = 4
    cfg.privacy.allow_sensitive_on_local = True

    tax_file = cfg.paths.nas_hot_root / "tax" / "2026" / "w2.txt"
    tax_file.parent.mkdir(parents=True)
    tax_file.write_text("Employee SSN 123-45-6789 email alice@example.com", encoding="utf-8")
    tax_sha = compute_sha256(tax_file)

    policy = load_policy(POLICY_PATH)
    store = InMemoryCatalogStore()
    scanner = Scanner(
        store,
        policy,
        artifacts_root=cfg.paths.artifacts_root,
        allow_sensitive_on_local=cfg.privacy.allow_sensitive_on_local,
        tika_locality=cfg.tika.locality,
        remote_tier0_policy=cfg.privacy.remote_tier0_policy,
    )
    scanner.scan_volume(volume_id="NAS-HOT", root_dir=cfg.paths.nas_hot_root, tier="hot")

    seen_tika_bodies: list[str] = []
    seen_qwen_prompts: list[str] = []

    def _tika_handler(req: httpx.Request) -> httpx.Response:
        body = req.content.decode("utf-8")
        seen_tika_bodies.append(body)
        return httpx.Response(200, json=[{"dc:title": "W-2", "X-TIKA:content": body}])

    def _qwen_handler(req: httpx.Request) -> httpx.Response:
        payload = json.loads(req.content.decode("utf-8"))
        if str(req.url).endswith("/chat/completions"):
            seen_qwen_prompts.append(json.dumps(payload))
            structured = {
                "doc_type": "receipt",
                "summary": "Local W-2 tax form for alice@example.com (SSN 123-45-6789)",
                "entities": ["Alice"],
                "tags": ["tax", "w2"],
                "inferred_date": "2026-01",
                "extracted_key_text": "123-45-6789",
            }
            return httpx.Response(
                200,
                json={
                    "model": "qwen4-local",
                    "choices": [{"message": {"content": json.dumps(structured)}}],
                },
            )
        seen_qwen_prompts.append(str(payload.get("input", "")))
        return httpx.Response(
            200,
            json={"model": "qwen4-embed-local", "data": [{"embedding": [0.1, 0.2, 0.3, 0.4]}]},
        )

    registry = PluginRegistry()
    registry.register(ExifToolPlugin(metadata_runner=lambda _: {}))
    registry.register(TikaPlugin(http_client=httpx.Client(transport=httpx.MockTransport(_tika_handler))))
    registry.register(ProxyPlugin())
    registry.register(
        Qwen4UnderstandPlugin(http_client=httpx.Client(transport=httpx.MockTransport(_qwen_handler)))
    )
    registry.register(
        Qwen4EmbedderPlugin(http_client=httpx.Client(transport=httpx.MockTransport(_qwen_handler)))
    )

    worker = Worker(store, registry, cfg, policy)
    worker.drain_stage(1)
    worker.drain_stage(2)

    # Local Tika & Local Qwen 4 received raw unredacted sensitive data
    assert len(seen_tika_bodies) == 1
    assert "123-45-6789" in seen_tika_bodies[0]
    assert len(seen_qwen_prompts) == 2
    assert "123-45-6789" in seen_qwen_prompts[0]
    assert "alice@example.com" in seen_qwen_prompts[0]

    # Local Meilisearch indexes Tier 0 content locally when allow_sensitive_on_local=True
    meili = InMemorySearchIndexClient()
    local_proj = MeilisearchProjector(
        store,
        meili,
        embedding_dimensions=4,
        locality="local",
        allow_sensitive_on_local=True,
    )
    local_proj.configure_index()
    local_proj.drain()
    doc = meili.get_document("archive_files", tax_sha)
    assert doc is not None
    assert "123-45-6789" in str(doc.get("text_content", ""))


# ---------------------------------------------------------------------------
# 4. Remote endpoints MUST desensitize outbound traffic & enforce Tier 0 rules
# ---------------------------------------------------------------------------


def test_remote_qwen4_tika_meili_and_ntfy_desensitize_all_outbound_payloads(tmp_path: Path) -> None:
    """All remote endpoints strictly desensitize PII/secrets/GPS before network egress."""
    cfg = AmberindexConfig()
    cfg.paths.nas_hot_root = tmp_path / "nas_hot"
    cfg.paths.artifacts_root = tmp_path / "artifacts"
    cfg.paths.policy_file = POLICY_PATH
    cfg.tika.url = "https://tika.remote.example"
    cfg.tika.locality = "remote"
    cfg.qwen4.base_url = "https://llm.remote.example/v1"
    cfg.qwen4.locality = "remote"
    cfg.qwen4.embedding_dimensions = 4
    cfg.meilisearch.url = "https://search.remote.example"
    cfg.meilisearch.locality = "remote"
    cfg.meilisearch.embedding_dimensions = 4
    cfg.ntfy.url = "https://ntfy.sh"
    cfg.ntfy.locality = "remote"
    cfg.privacy.allow_sensitive_on_local = True
    cfg.privacy.desensitize_remote_requests = True
    cfg.privacy.remote_tier0_policy = "block"

    # Tier 2 note that accidentally contains PII/secrets (must be scrubbed before remote calls!)
    note_file = cfg.paths.nas_hot_root / "notes" / "travel_plan.txt"
    note_file.parent.mkdir(parents=True)
    note_file.write_text(
        "Kyoto trip contact alice@example.com SSN 123-45-6789 key sk-proj1234567890abcdefghij1234",
        encoding="utf-8",
    )
    note_sha = compute_sha256(note_file)

    # Tier 0 tax file (must be BLOCKED completely from remote Tika & remote Qwen 4!)
    tax_file = cfg.paths.nas_hot_root / "tax" / "2026" / "secret_w2.txt"
    tax_file.parent.mkdir(parents=True)
    tax_file.write_text("TOP SECRET SSN 987-65-4321", encoding="utf-8")
    tax_sha = compute_sha256(tax_file)

    policy = load_policy(POLICY_PATH)
    store = InMemoryCatalogStore()
    scanner = Scanner(
        store,
        policy,
        artifacts_root=cfg.paths.artifacts_root,
        allow_sensitive_on_local=cfg.privacy.allow_sensitive_on_local,
        tika_locality=cfg.tika.locality,
        remote_tier0_policy=cfg.privacy.remote_tier0_policy,
    )
    scanner.scan_volume(volume_id="NAS-HOT", root_dir=cfg.paths.nas_hot_root, tier="hot")
    # Force-enqueue rogue Tier 0 jobs to confirm remote plugin defense-in-depth
    store.enqueue_job(sha256=tax_sha, stage=1, plugin_name="tika")
    store.enqueue_job(sha256=tax_sha, stage=2, plugin_name="qwen4_understand")

    remote_tika_bodies: list[str] = []
    remote_qwen_bodies: list[str] = []

    def _remote_tika_handler(req: httpx.Request) -> httpx.Response:
        body = req.content.decode("utf-8")
        remote_tika_bodies.append(body)
        return httpx.Response(
            200,
            json=[
                {"dc:title": "Travel Plan", "dc:creator": "Alice Private", "X-TIKA:content": body}
            ],
        )

    def _remote_qwen_handler(req: httpx.Request) -> httpx.Response:
        raw = req.content.decode("utf-8")
        remote_qwen_bodies.append(raw)
        if str(req.url).endswith("/chat/completions"):
            structured = {
                "doc_type": "note",
                "summary": "Kyoto trip contact alice@example.com SSN 123-45-6789",
                "entities": ["Kyoto"],
                "tags": ["travel"],
                "inferred_date": "2026-04",
                "extracted_key_text": "",
            }
            return httpx.Response(
                200,
                json={
                    "model": "remote-vlm",
                    "choices": [{"message": {"content": json.dumps(structured)}}],
                },
            )
        return httpx.Response(
            200,
            json={"model": "remote-embed", "data": [{"embedding": [0.5, 0.5, 0.5, 0.5]}]},
        )

    registry = PluginRegistry()
    registry.register(
        ExifToolPlugin(
            metadata_runner=lambda _: {
                "EXIF:Make": "Sony",
                "EXIF:GPSLatitude": 35.0116,
                "EXIF:GPSLongitude": 135.7681,
            }
        )
    )
    registry.register(
        TikaPlugin(http_client=httpx.Client(transport=httpx.MockTransport(_remote_tika_handler)))
    )
    registry.register(ProxyPlugin())
    registry.register(
        Qwen4UnderstandPlugin(
            http_client=httpx.Client(transport=httpx.MockTransport(_remote_qwen_handler))
        )
    )
    registry.register(
        Qwen4EmbedderPlugin(
            http_client=httpx.Client(transport=httpx.MockTransport(_remote_qwen_handler))
        )
    )

    worker = Worker(store, registry, cfg, policy)
    worker.drain_stage(1)
    worker.drain_stage(2)

    # 1. Remote Tika was called ONLY for Tier 2 note (NEVER Tier 0 tax!) and received redacted text
    assert len(remote_tika_bodies) == 1
    assert "987-65-4321" not in remote_tika_bodies[0]
    assert "123-45-6789" not in remote_tika_bodies[0]
    assert "alice@example.com" not in remote_tika_bodies[0]
    assert "sk-proj1234567890abcdefghij1234" not in remote_tika_bodies[0]
    assert "[REDACTED_SSN]" in remote_tika_bodies[0]
    assert "[REDACTED_EMAIL]" in remote_tika_bodies[0]
    assert "[REDACTED_API_KEY]" in remote_tika_bodies[0]

    # 2. Remote Qwen 4 was called ONLY for Tier 2 note (chat + embed), with GPS & PII scrubbed
    assert len(remote_qwen_bodies) == 2
    for sent in remote_qwen_bodies:
        assert "987-65-4321" not in sent
        assert "123-45-6789" not in sent
        assert "alice@example.com" not in sent
        assert "sk-proj1234567890abcdefghij1234" not in sent
        assert "35.0116" not in sent
        assert "135.7681" not in sent

    # 3. Remote Meilisearch projector redacts PII on Tier 2 docs AND strips all content on Tier 0
    meili = InMemorySearchIndexClient()
    remote_proj = MeilisearchProjector(
        store,
        meili,
        embedding_dimensions=4,
        locality="remote",
        allow_sensitive_on_local=True,
        desensitize_remote_requests=True,
        remote_tier0_policy="block",
    )
    remote_proj.configure_index()
    remote_proj.drain()

    note_doc = meili.get_document("archive_files", note_sha)
    assert note_doc is not None
    assert "123-45-6789" not in str(note_doc.get("summary", ""))
    assert "alice@example.com" not in str(note_doc.get("summary", ""))
    assert "[REDACTED_SSN]" in str(note_doc.get("summary", ""))

    tax_doc = meili.get_document("archive_files", tax_sha)
    assert tax_doc is not None
    assert set(tax_doc.keys()).issubset(TIER0_SAFE_SEARCH_FIELDS)
    assert "text_content" not in tax_doc
    assert "tax" not in " ".join(tax_doc.get("paths", [])).lower()

    # 4. Remote ntfy notifier redacts PII/secrets before sending; local ntfy leaves untouched
    ntfy_remote_sent: list[dict[str, str]] = []
    ntfy_local_sent: list[dict[str, str]] = []

    def _ntfy_capture(bucket: list[dict[str, str]]):
        def _handler(req: httpx.Request) -> httpx.Response:
            bucket.append(
                {
                    "title": req.headers.get("Title", ""),
                    "body": req.content.decode("utf-8"),
                }
            )
            return httpx.Response(200, text="ok")

        return _handler

    remote_notifier = NtfyNotifier(
        cfg.ntfy,
        desensitize_remote=True,
        http_client=httpx.Client(transport=httpx.MockTransport(_ntfy_capture(ntfy_remote_sent))),
    )
    remote_notifier.send(
        "Failed file /tax/w2.txt SSN 123-45-6789 token=secretvalue123",
        title="Alert for alice@example.com",
    )
    assert len(ntfy_remote_sent) == 1
    assert "123-45-6789" not in ntfy_remote_sent[0]["body"]
    assert "secretvalue123" not in ntfy_remote_sent[0]["body"]
    assert "alice@example.com" not in ntfy_remote_sent[0]["title"]

    local_cfg_ntfy = NtfyConfig(url="http://127.0.0.1:8090", locality="local")
    local_notifier = NtfyNotifier(
        local_cfg_ntfy,
        desensitize_remote=True,
        http_client=httpx.Client(transport=httpx.MockTransport(_ntfy_capture(ntfy_local_sent))),
    )
    local_notifier.send(
        "Local job failed on SSN 123-45-6789",
        title="Local alert alice@example.com",
    )
    assert len(ntfy_local_sent) == 1
    assert "123-45-6789" in ntfy_local_sent[0]["body"]
    assert "alice@example.com" in ntfy_local_sent[0]["title"]


def test_remote_tier0_desensitize_text_only_suppresses_images_and_binaries(tmp_path: Path) -> None:
    """When `remote_tier0_policy='desensitize_text_only'`, remote sends redacted text ONLY."""
    cfg = AmberindexConfig()
    cfg.paths.nas_hot_root = tmp_path / "nas_hot"
    cfg.paths.artifacts_root = tmp_path / "artifacts"
    cfg.paths.policy_file = POLICY_PATH
    cfg.tika.url = "https://tika.remote.example"
    cfg.tika.locality = "remote"
    cfg.qwen4.base_url = "https://llm.remote.example/v1"
    cfg.qwen4.locality = "remote"
    cfg.privacy.allow_sensitive_on_local = True
    cfg.privacy.desensitize_remote_requests = True
    cfg.privacy.remote_tier0_policy = "desensitize_text_only"

    # Tier 0 image (has local WebP proxy -> remote Qwen 4 MUST NOT attach image_url!)
    passport_img = cfg.paths.nas_hot_root / "private" / "passport.jpg"
    passport_img.parent.mkdir(parents=True)
    Image.new("RGB", (400, 300), color=(90, 20, 20)).save(passport_img, format="JPEG")
    passport_sha = compute_sha256(passport_img)

    # Tier 0 binary PDF (remote Tika MUST refuse raw binary Tier 0 bytes!)
    tax_pdf = cfg.paths.nas_hot_root / "tax" / "return.pdf"
    tax_pdf.parent.mkdir(parents=True)
    tax_pdf.write_bytes(b"%PDF-1.7\n1 0 obj\n(SSN 123-45-6789)\nendobj\n")
    pdf_sha = compute_sha256(tax_pdf)

    policy = load_policy(POLICY_PATH)
    store = InMemoryCatalogStore()
    scanner = Scanner(
        store,
        policy,
        artifacts_root=cfg.paths.artifacts_root,
        allow_sensitive_on_local=cfg.privacy.allow_sensitive_on_local,
        tika_locality=cfg.tika.locality,
        remote_tier0_policy=cfg.privacy.remote_tier0_policy,
    )
    scanner.scan_volume(volume_id="NAS-HOT", root_dir=cfg.paths.nas_hot_root, tier="hot")

    tika_calls: list[httpx.Request] = []
    qwen_chat_payloads: list[dict[str, Any]] = []

    def _tika_handler(req: httpx.Request) -> httpx.Response:
        tika_calls.append(req)
        return httpx.Response(200, json=[{"X-TIKA:content": ""}])

    def _qwen_handler(req: httpx.Request) -> httpx.Response:
        payload = json.loads(req.content.decode("utf-8"))
        if str(req.url).endswith("/chat/completions"):
            qwen_chat_payloads.append(payload)
            structured = {
                "doc_type": "other",
                "summary": "Redacted document metadata",
                "entities": [],
                "tags": ["document"],
                "inferred_date": None,
                "extracted_key_text": "",
            }
            return httpx.Response(
                200,
                json={
                    "model": "remote-vlm",
                    "choices": [{"message": {"content": json.dumps(structured)}}],
                },
            )
        return httpx.Response(
            200,
            json={"model": "remote-embed", "data": [{"embedding": [0.1, 0.2, 0.3, 0.4]}]},
        )

    def _mock_pdftoppm(cmd):
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    registry = PluginRegistry()
    registry.register(ExifToolPlugin(metadata_runner=lambda _: {"EXIF:Make": "Canon"}))
    registry.register(
        TikaPlugin(http_client=httpx.Client(transport=httpx.MockTransport(_tika_handler)))
    )
    registry.register(ProxyPlugin(cmd_runner=_mock_pdftoppm))
    registry.register(
        Qwen4UnderstandPlugin(http_client=httpx.Client(transport=httpx.MockTransport(_qwen_handler)))
    )
    registry.register(
        Qwen4EmbedderPlugin(http_client=httpx.Client(transport=httpx.MockTransport(_qwen_handler)))
    )

    worker = Worker(store, registry, cfg, policy)
    worker.drain_stage(1)
    worker.drain_stage(2)

    # Local proxy WAS generated on disk for passport, yet remote Qwen 4 NEVER sent `image_url`!
    assert len(store.list_artifacts(passport_sha)) > 0
    assert len(qwen_chat_payloads) == 2
    for payload in qwen_chat_payloads:
        user_blocks = payload["messages"][1]["content"]
        assert all(b.get("type") != "image_url" for b in user_blocks)
        text_prompt = user_blocks[0]["text"]
        assert "passport" not in text_prompt.lower()
        assert "private" not in text_prompt.lower()

    # Remote Tika MUST NOT have received the binary Tier 0 PDF!
    assert len(tika_calls) == 0
    assert store.list_enrichments(pdf_sha) != []  # qwen4 metadata-only ran, tika skipped


def test_cli_remote_search_and_policy_check_locality_matrix(tmp_path: Path) -> None:
    """`amberctl search` redacts remote queries and `policy check` prints endpoint locality."""
    cfg = AmberindexConfig()
    cfg.paths.nas_hot_root = tmp_path / "nas_hot"
    cfg.paths.policy_file = POLICY_PATH
    cfg.qwen4.base_url = "https://llm.remote.example/v1"
    cfg.qwen4.locality = "remote"
    cfg.meilisearch.url = "https://search.remote.example"
    cfg.meilisearch.locality = "remote"
    cfg.privacy.desensitize_remote_requests = True

    seen_embed_queries: list[str] = []
    seen_search_queries: list[str] = []

    class RecordingSearchClient(InMemorySearchIndexClient):
        def search(self, index_name, query, **kwargs):  # type: ignore[override]
            seen_search_queries.append(query)
            return super().search(index_name, query, **kwargs)

    rt = CliRuntime(
        config=cfg,
        policy=load_policy(POLICY_PATH),
        store=InMemoryCatalogStore(),
        search_client=RecordingSearchClient(),
        tape_driver=MockTapeDriver(),
        notifier=NtfyNotifier(cfg.ntfy),
        embed_query_fn=lambda q: seen_embed_queries.append(q) or [0.1, 0.2, 0.3, 0.4],
    )

    with runtime_override(rt):
        r_search = runner.invoke(
            app, ["search", "find SSN 123-45-6789 for alice@example.com", "--hybrid"]
        )
        assert r_search.exit_code == 0
        assert len(seen_embed_queries) == 1
        assert "123-45-6789" not in seen_embed_queries[0]
        assert "alice@example.com" not in seen_embed_queries[0]
        assert len(seen_search_queries) == 1
        assert "123-45-6789" not in seen_search_queries[0]
        assert "alice@example.com" not in seen_search_queries[0]

        r_pol = runner.invoke(app, ["policy", "check", "tax/2026/w2.txt"])
        assert r_pol.exit_code == 0
        assert "Locality-Aware Endpoint Decisions" in r_pol.stdout
        assert "REMOTE" in r_pol.stdout
        assert "LOCAL" in r_pol.stdout


# ---------------------------------------------------------------------------
# 5. Microsoft Presidio integration (in-process NER + HTTP microservice)
# ---------------------------------------------------------------------------


def test_presidio_config_rejects_public_analyzer_or_anonymizer_urls() -> None:
    """A Presidio service receives raw PII and MUST stay on a local/private host."""
    with pytest.raises(ValidationError, match="privacy.presidio.analyzer_url"):
        PresidioConfig(analyzer_url="https://presidio.cloud-vendor.example")

    with pytest.raises(ValidationError, match="privacy.presidio.anonymizer_url"):
        PresidioConfig(
            analyzer_url="http://127.0.0.1:3000",
            anonymizer_url="https://anon.cloud-vendor.example",
        )

    ok = PresidioConfig(
        analyzer_url="http://presidio-analyzer:3000",
        anonymizer_url="http://192.168.1.55:3001",
    )
    assert ok.analyzer_url == "http://presidio-analyzer:3000"


def test_presidio_http_analyzer_only_and_fail_closed_behavior() -> None:
    """`presidio_http` calls local REST `/analyze`, protects SHA-256, and fails closed."""
    calls: list[dict[str, Any]] = []

    def _analyzer_handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode("utf-8"))
        calls.append({"url": str(req.url), "body": body})
        text = str(body["text"])
        results: list[dict[str, Any]] = []
        for needle, ent in (("John Smith", "PERSON"), ("Seattle", "LOCATION")):
            idx = text.find(needle)
            if idx != -1:
                results.append(
                    {"entity_type": ent, "start": idx, "end": idx + len(needle), "score": 0.85}
                )
        # Also simulate Presidio mistakenly flagging a 64-hex SHA-256 -> MUST be ignored!
        sha_idx = text.find("a" * 64)
        if sha_idx != -1:
            results.append(
                {"entity_type": "CRYPTO", "start": sha_idx, "end": sha_idx + 64, "score": 0.9}
            )
        return httpx.Response(200, json=results)

    priv = PrivacyRuntimeConfig(
        desensitizer_engine="presidio_http",
        presidio=PresidioConfig(analyzer_url="http://127.0.0.1:3000", anonymizer_url=None),
    )
    des = build_desensitizer(
        privacy_config=priv,
        http_client=httpx.Client(transport=httpx.MockTransport(_analyzer_handler)),
    )
    assert des.active_engine == "presidio_http"

    sha_id = "a" * 64
    report = DesensitizationReport()
    sample = f"Patient John Smith in Seattle, SSN 123-45-6789, id={sha_id}"
    out = des.desensitize_text(sample, report=report)

    assert len(calls) == 1
    assert calls[0]["url"] == "http://127.0.0.1:3000/analyze"
    assert "John Smith" not in out
    assert "Seattle" not in out
    assert "123-45-6789" not in out
    assert "[REDACTED_PERSON]" in out
    assert "[REDACTED_LOCATION]" in out
    assert "[REDACTED_SSN]" in out
    # SHA-256 digest MUST remain intact!
    assert sha_id in out
    assert report.counts["presidio:PERSON"] == 1
    assert report.counts["presidio:LOCATION"] == 1

    # Fail-closed check: if Presidio HTTP returns 503, MUST raise RuntimeError (never leak!)
    failing_des = build_desensitizer(
        privacy_config=priv,
        http_client=httpx.Client(
            transport=httpx.MockTransport(lambda _: httpx.Response(503, text="down"))
        ),
    )
    with pytest.raises(RuntimeError, match="Presidio HTTP desensitization failed"):
        failing_des.desensitize_text("Sensitive text for John Smith")


def test_presidio_http_with_anonymizer_endpoint() -> None:
    """When `anonymizer_url` is configured, both `/analyze` and `/anonymize` are invoked."""
    endpoints_hit: list[str] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        endpoints_hit.append(str(req.url))
        body = json.loads(req.content.decode("utf-8"))
        if str(req.url).endswith("/analyze"):
            idx = body["text"].find("Jane Doe")
            return httpx.Response(
                200,
                json=[{"entity_type": "PERSON", "start": idx, "end": idx + 8, "score": 0.9}],
            )
        if str(req.url).endswith("/anonymize"):
            return httpx.Response(
                200,
                json={
                    "text": body["text"].replace("Jane Doe", "[REDACTED_PERSON]"),
                    "items": [{"entity_type": "PERSON", "start": 0, "end": 17}],
                },
            )
        raise AssertionError(f"Unexpected URL: {req.url}")

    priv = PrivacyRuntimeConfig(
        desensitizer_engine="presidio_http",
        presidio=PresidioConfig(
            analyzer_url="http://127.0.0.1:3000",
            anonymizer_url="http://127.0.0.1:3001",
        ),
    )
    des = build_desensitizer(
        privacy_config=priv,
        http_client=httpx.Client(transport=httpx.MockTransport(_handler)),
    )
    out = des.desensitize_text("Invoice for Jane Doe")
    assert out == "Invoice for [REDACTED_PERSON]"
    assert endpoints_hit == ["http://127.0.0.1:3000/analyze", "http://127.0.0.1:3001/anonymize"]


def test_presidio_in_process_ner_en_and_zh_when_installed() -> None:
    """Live Microsoft Presidio NER test (auto-skips only if optional extra is not installed)."""
    status = get_desensitizer_status(PrivacyRuntimeConfig(desensitizer_engine="auto"))
    if status["active_engine"] != "presidio":
        pytest.skip("Optional Microsoft Presidio extra / spaCy model not installed in this env.")

    priv = PrivacyRuntimeConfig(desensitizer_engine="presidio")
    des = build_desensitizer(privacy_config=priv)
    assert des.active_engine == "presidio"

    sha_id = "f" * 64
    report = DesensitizationReport()
    en_text = (
        f"Patient John Smith lives in Seattle on 2026-04-12. "
        f"SSN 123-45-6789, key sk-proj1234567890abcdefghij1234, sha={sha_id}"
    )
    en_out = des.desensitize_text(en_text, report=report)
    assert "John Smith" not in en_out
    assert "Seattle" not in en_out
    assert "123-45-6789" not in en_out
    assert "sk-proj1234567890abcdefghij1234" not in en_out
    assert "[REDACTED_PERSON]" in en_out
    assert "[REDACTED_LOCATION]" in en_out
    # Archive date & SHA-256 MUST stay intact!
    assert "2026-04-12" in en_out
    assert sha_id in en_out
    assert report.counts.get("presidio:PERSON", 0) >= 1

    # If Chinese spaCy model is also installed, verify CJK NER + CJK-adjacent structured PII
    if "zh" in des.loaded_languages:
        zh_text = (
            "患者张伟住在北京市朝阳区，邮箱zhangwei@example.com，"
            "手机13812345678，身份证11010519900307123X。"
        )
        zh_out = des.desensitize_text(zh_text)
        assert "张伟" not in zh_out
        assert "北京市" not in zh_out
        assert "zhangwei@example.com" not in zh_out
        assert "13812345678" not in zh_out
        assert "11010519900307123X" not in zh_out
        # CJK label preceding ASCII email MUST NOT be swallowed!
        assert "邮箱[REDACTED_EMAIL]" in zh_out
        assert "手机[REDACTED_PHONE]" in zh_out
        assert "身份证[REDACTED_NATIONAL_ID]" in zh_out

