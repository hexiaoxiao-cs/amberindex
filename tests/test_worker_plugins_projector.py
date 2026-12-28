"""Milestone 3 tests: Stage 1 & Stage 2 DAG worker, plugins, Tier 0 zero-leakage & projector."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from PIL import Image

from amberindex.catalog import InMemoryCatalogStore
from amberindex.config import AmberindexConfig
from amberindex.plugins.base import ExtractionContext, PluginRegistry
from amberindex.plugins.exiftool_plugin import ExifToolPlugin
from amberindex.plugins.proxy_plugin import ProxyPlugin
from amberindex.plugins.qwen4_plugin import Qwen4EmbedderPlugin, Qwen4UnderstandPlugin
from amberindex.plugins.tika_plugin import TikaPlugin
from amberindex.policy import TIER0_SAFE_SEARCH_FIELDS, PrivacyTier, load_policy
from amberindex.projector import InMemorySearchIndexClient, MeilisearchProjector
from amberindex.scanner import Scanner, compute_sha256
from amberindex.worker import Worker

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "deploy" / "config" / "policy.example.yaml"


def _make_config(tmp_path: Path, *, allow_sensitive_on_local: bool = False) -> AmberindexConfig:
    cfg = AmberindexConfig()
    cfg.paths.nas_hot_root = tmp_path / "nas_hot"
    cfg.paths.staging_root = tmp_path / "staging"
    cfg.paths.artifacts_root = tmp_path / "artifacts"
    cfg.paths.ltfs_mountpoint = tmp_path / "mnt_ltfs"
    cfg.paths.policy_file = POLICY_PATH
    cfg.qwen4.base_url = "http://qwen4.internal:8000/v1"
    cfg.qwen4.embedding_dimensions = 4
    cfg.meilisearch.embedding_dimensions = 4
    cfg.privacy.allow_sensitive_on_local = allow_sensitive_on_local
    return cfg


def test_stage1_to_stage2_dag_privacy_gating_and_projector_rebuild(tmp_path: Path) -> None:
    """Tests Stage 1 -> Stage 2 DAG gating across Tier 0, Tier 1, Tier 2 + full Meili rebuild."""
    cfg = _make_config(tmp_path)
    policy = load_policy(POLICY_PATH)
    nas_hot = cfg.paths.nas_hot_root

    # Create 3 files covering all 3 privacy tiers:
    # 1) Tier 2 photo (allowed for Stage 1 + Stage 2 local Qwen 4)
    photo_path = nas_hot / "photos" / "2026" / "kyoto.jpg"
    photo_path.parent.mkdir(parents=True)
    Image.new("RGB", (1600, 1200), color=(40, 120, 200)).save(photo_path, format="JPEG")
    photo_sha = compute_sha256(photo_path)

    # 2) Tier 1 default document (Stage 1 allowed, NEVER Stage 2 AI!)
    doc_path = nas_hot / "downloads" / "manual.txt"
    doc_path.parent.mkdir(parents=True)
    doc_path.write_text("HPE LTO-9 drive maintenance manual", encoding="utf-8")
    doc_sha = compute_sha256(doc_path)

    # 3) Tier 0 blacklisted tax file (ZERO artifacts/enrichments/embeddings/content)
    tax_path = nas_hot / "tax" / "2026" / "return.txt"
    tax_path.parent.mkdir(parents=True)
    tax_path.write_text("TOP SECRET TAX SSN 123-45-6789", encoding="utf-8")
    tax_sha = compute_sha256(tax_path)

    store = InMemoryCatalogStore()
    scanner = Scanner(store, policy, artifacts_root=cfg.paths.artifacts_root)
    scanner.scan_volume(volume_id="NAS-HOT", root_dir=nas_hot, tier="hot")

    # Also deliberately enqueue rogue Stage 1 & Stage 2 jobs on Tier 0 to prove defense-in-depth!
    store.enqueue_job(sha256=tax_sha, stage=1, plugin_name="tika")
    store.enqueue_job(sha256=tax_sha, stage=2, plugin_name="qwen4_understand")

    tika_requests: list[httpx.Request] = []
    qwen_requests: list[dict[str, Any]] = []

    def _tika_handler(request: httpx.Request) -> httpx.Response:
        tika_requests.append(request)
        assert request.headers.get("X-Tika-OCRskipOcr") == "true"
        assert request.headers.get("X-Tika-PDFocrStrategy") == "no_ocr"
        body_text = request.content.decode("utf-8", errors="ignore")
        return httpx.Response(
            200,
            json=[{"dc:title": "Manual", "X-TIKA:content": body_text}],
        )

    def _qwen_handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content.decode("utf-8"))
        qwen_requests.append({"url": str(request.url), "body": payload})
        if str(request.url).endswith("/chat/completions"):
            # Confirm proxy image was sent as base64 WebP data URI (not raw file path)
            user_blocks = payload["messages"][1]["content"]
            assert any(b.get("type") == "image_url" for b in user_blocks)
            structured = {
                "doc_type": "photo",
                "summary": "Blue sky photograph taken in Kyoto in 2026.",
                "entities": ["Kyoto"],
                "tags": ["travel", "kyoto", "sky"],
                "inferred_date": "2026-04",
                "extracted_key_text": "",
            }
            return httpx.Response(
                200,
                json={
                    "model": "qwen4-vl-local",
                    "choices": [{"message": {"content": json.dumps(structured)}}],
                    "usage": {"prompt_tokens": 120, "completion_tokens": 45, "total_tokens": 165},
                },
            )
        if str(request.url).endswith("/embeddings"):
            return httpx.Response(
                200,
                json={
                    "model": "qwen4-embed-local",
                    "data": [{"embedding": [0.25, 0.5, 0.75, 0.1]}],
                },
            )
        raise AssertionError(f"Unexpected URL: {request.url}")

    tika_client = httpx.Client(transport=httpx.MockTransport(_tika_handler))
    qwen_client = httpx.Client(transport=httpx.MockTransport(_qwen_handler))

    registry = PluginRegistry()
    registry.register(
        ExifToolPlugin(
            metadata_runner=lambda p: {
                "EXIF:DateTimeOriginal": "2026:04:12 09:30:00",
                "EXIF:Make": "Fujifilm",
                "EXIF:Model": "X-T5",
            }
        )
    )
    registry.register(TikaPlugin(http_client=tika_client))
    registry.register(ProxyPlugin())
    registry.register(Qwen4UnderstandPlugin(http_client=qwen_client))
    registry.register(Qwen4EmbedderPlugin(http_client=qwen_client))

    worker = Worker(store, registry, cfg, policy)

    # Drain Stage 1
    s1_count = worker.drain_stage(1)
    assert s1_count > 0

    # Tier 2 photo got real WebP proxies (1024px + 320px) + exiftool enrichment
    photo_arts = {a["artifact_type"]: a for a in store.list_artifacts(photo_sha)}
    assert set(photo_arts.keys()) == {"vlm_proxy_1024", "thumb_webp"}
    assert (cfg.paths.artifacts_root / photo_arts["vlm_proxy_1024"]["rel_path"]).is_file()
    assert (cfg.paths.artifacts_root / photo_arts["thumb_webp"]["rel_path"]).is_file()

    # Stage 2 was enqueued ONLY for Tier 2 photo (NOT Tier 1 doc, NOT Tier 0 tax)
    assert [j["plugin_name"] for j in store.list_jobs(sha256=photo_sha, stage=2)] == [
        "qwen4_understand"
    ]
    assert store.list_jobs(sha256=doc_sha, stage=2) == []

    # Drain Stage 2 (runs qwen4_understand -> embedder; skips rogue tax job)
    s2_count = worker.drain_stage(2)
    assert s2_count == 3  # rogue tax job skipped + photo qwen4_understand + photo embedder

    # Verify Qwen 4 was NEVER called for Tier 0 or Tier 1
    assert len(qwen_requests) == 2  # 1 chat/completions + 1 embeddings for photo_sha only
    assert len(tika_requests) == 1  # ONLY Tier 1 doc_path (NOT Tier 0 tax_path!)

    # Verify Tier 0 zero-leakage in PostgreSQL SoT
    assert store.list_artifacts(tax_sha) == []
    assert store.list_enrichments(tax_sha) == []
    assert store.list_embeddings(tax_sha) == []

    # Verify Tier 2 photo enrichments + embeddings in PostgreSQL SoT
    photo_enr = {e["plugin_name"]: e for e in store.list_enrichments(photo_sha)}
    assert "exiftool" in photo_enr
    assert "qwen4_understand" in photo_enr
    assert photo_enr["qwen4_understand"]["payload"]["doc_type"] == "photo"
    assert photo_enr["qwen4_understand"]["model_id"] == "qwen4-vl-local"
    assert photo_enr["qwen4_understand"]["token_usage"]["total_tokens"] == 165
    assert len(store.list_embeddings(photo_sha)) == 1

    # Add Phase 2 AV1 lineage relation to verify projector surfaces it
    store.upsert_relation(
        source_sha256=photo_sha,
        derived_sha256=doc_sha,
        relation_type="av1_transcode",
        params={"crf": 28, "immich_asset_id": "immich-123"},
    )

    # Project into Meilisearch via Stage 3 projector
    meili = InMemorySearchIndexClient()
    projector = MeilisearchProjector(
        store, meili, index_name="archive_files", embedding_dimensions=4
    )
    projector.configure_index()
    projector.drain()

    # Check Tier 0 doc in Meilisearch has ZERO content fields
    tax_doc = meili.get_document("archive_files", tax_sha)
    assert tax_doc is not None
    assert set(tax_doc.keys()).issubset(TIER0_SAFE_SEARCH_FIELDS)
    assert "text_content" not in tax_doc
    assert "summary" not in tax_doc
    assert "_vectors" not in tax_doc
    assert meili.search("archive_files", "123-45-6789") == []

    # Check Tier 2 photo is searchable via both keyword and hybrid vector search
    hits = meili.search("archive_files", "Kyoto", filters={"doc_type": "photo", "taken_year": 2026})
    assert [h["id"] for h in hits] == [photo_sha]
    assert hits[0]["has_av1_online"] is True

    # Simulate total Meilisearch loss and verify `reindex_all(full=True)` rebuilds cleanly from SoT
    meili.clear_index("archive_files")
    assert meili.get_document("archive_files", photo_sha) is None

    rebuilt = projector.reindex_all(full=True)
    assert rebuilt == 3
    rebuilt_photo = meili.get_document("archive_files", photo_sha)
    assert rebuilt_photo is not None
    assert rebuilt_photo["summary"] == "Blue sky photograph taken in Kyoto in 2026."
    assert rebuilt_photo["_vectors"]["default"] == [0.25, 0.5, 0.75, 0.1]
    rebuilt_tax = meili.get_document("archive_files", tax_sha)
    assert rebuilt_tax is not None
    assert set(rebuilt_tax.keys()).issubset(TIER0_SAFE_SEARCH_FIELDS)


def test_stage3_projector_job_reenqueues_after_completion() -> None:
    """Completing a projector job must allow re-projection when later enrichments arrive."""
    store = InMemoryCatalogStore()
    sha = "d" * 64
    store.upsert_object(sha256=sha, size_bytes=10, mime_type="text/plain", privacy_tier=1)

    j1 = store.enqueue_job(sha256=sha, stage=3, plugin_name="projector")
    assert j1 is not None
    claimed = store.claim_next_job(stage=3, plugin_names=("projector",))
    assert claimed is not None
    store.complete_job(int(claimed["id"]), status="done")

    # Re-enqueueing stage=3 resets finished job back to pending (unlike stage 1/2!)
    j2 = store.enqueue_job(sha256=sha, stage=3, plugin_name="projector")
    assert j2 == j1
    claimed2 = store.claim_next_job(stage=3, plugin_names=("projector",))
    assert claimed2 is not None and claimed2["status"] == "running"


def test_extraction_context_forbids_ltfs_tape_reads(tmp_path: Path) -> None:
    """Invariant 2: ExtractionContext rejects any file inside ltfs_mountpoint."""
    cfg = _make_config(tmp_path)
    policy = load_policy(POLICY_PATH)
    tape_file = cfg.paths.ltfs_mountpoint / "batches" / "BATCH-1" / "video.mov"
    tape_file.parent.mkdir(parents=True)
    tape_file.write_bytes(b"tape")

    with pytest.raises(ValueError, match="Invariant 2"):
        ExtractionContext(
            sha256="a" * 64,
            rel_path="video.mov",
            mime_type="video/quicktime",
            size_bytes=4,
            privacy_tier=PrivacyTier.TIER2_AI_ALLOWED,
            artifacts_root=cfg.paths.artifacts_root,
            config=cfg,
            policy=policy,
            source_path=tape_file,
        )


def test_proxy_plugin_supports_heic_and_raw_preview_fallback(tmp_path: Path, monkeypatch) -> None:
    """ProxyPlugin decodes HEIC via pillow-heif and falls back to exiftool RAW preview."""
    import io

    from PIL import Image

    from amberindex.plugins.proxy_plugin import _HEIF_ENABLED, ProxyPlugin

    assert _HEIF_ENABLED is True

    cfg = _make_config(tmp_path)
    policy = load_policy(POLICY_PATH)
    cfg.paths.nas_hot_root.mkdir(parents=True, exist_ok=True)
    cfg.paths.artifacts_root.mkdir(parents=True, exist_ok=True)

    # 1. Real HEIC round-trip via pillow-heif
    heic_file = cfg.paths.nas_hot_root / "photo.heic"
    Image.new("RGB", (1400, 900), color=(40, 120, 200)).save(heic_file, format="HEIF")
    ctx_heic = ExtractionContext(
        sha256="b" * 64,
        rel_path="photo/photo.heic",
        mime_type="image/heic",
        size_bytes=heic_file.stat().st_size,
        privacy_tier=PrivacyTier.TIER2_AI_ALLOWED,
        artifacts_root=cfg.paths.artifacts_root,
        config=cfg,
        policy=policy,
        source_path=heic_file,
    )
    res_heic = ProxyPlugin().run(ctx_heic)
    assert not res_heic.skipped
    assert {a.artifact_type for a in res_heic.artifacts} == {"vlm_proxy_1024", "thumb_webp"}

    # 2. Unidentified camera RAW falls back cleanly to embedded JPEG preview bytes
    raw_file = cfg.paths.nas_hot_root / "shot.arw"
    raw_file.write_bytes(b"NOT_A_STANDARD_PILLOW_IMAGE")
    preview_buf = io.BytesIO()
    Image.new("RGB", (800, 600), color=(200, 80, 40)).save(preview_buf, format="JPEG")
    preview_bytes = preview_buf.getvalue()

    plugin = ProxyPlugin()
    monkeypatch.setattr(plugin, "_extract_embedded_preview_bytes", lambda _p: preview_bytes)
    ctx_raw = ExtractionContext(
        sha256="c" * 64,
        rel_path="photo/shot.arw",
        mime_type="image/x-sony-arw",
        size_bytes=raw_file.stat().st_size,
        privacy_tier=PrivacyTier.TIER2_AI_ALLOWED,
        artifacts_root=cfg.paths.artifacts_root,
        config=cfg,
        policy=policy,
        source_path=raw_file,
    )
    res_raw = plugin.run(ctx_raw)
    assert not res_raw.skipped
    assert {a.artifact_type for a in res_raw.artifacts} == {"vlm_proxy_1024", "thumb_webp"}

    # 3. Single-frame keyframe-seek storyboard command: 1 input, `-threads 2`, `-ss` before `-i`
    frame_cmd = plugin._build_single_frame_seek_cmd(
        tmp_path / "gopro.mp4", tmp_path / "frame_0.jpg", 42.5
    )
    assert frame_cmd.count("-i") == 1
    assert frame_cmd.index("-threads") < frame_cmd.index("-i")
    assert frame_cmd[frame_cmd.index("-threads") + 1] == "2"
    assert frame_cmd.index("-ss") < frame_cmd.index("-i")
    assert "-an" in frame_cmd and "-sn" in frame_cmd and "-dn" in frame_cmd
    assert not any("xstack" in arg for arg in frame_cmd)

    # 4. Sequential 9-frame extraction stitches a 1020x576 3x3 WebP storyboard
    import subprocess

    seen_cmds: list[list[str]] = []

    def _fake_frame_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(list(cmd))
        out_frame = Path(cmd[-1])
        Image.new("RGB", (340, 192), color=(30 * len(seen_cmds) % 255, 100, 180)).save(
            out_frame, format="JPEG"
        )
        return subprocess.CompletedProcess(cmd, 0, "", "")

    sb_plugin = ProxyPlugin(cmd_runner=_fake_frame_runner)  # type: ignore[arg-type]
    sb_out = tmp_path / "storyboard_3x3.webp"
    assert sb_plugin._generate_fast_seek_storyboard(tmp_path / "clip.mp4", sb_out, 360.0) is True
    assert len(seen_cmds) == 9
    assert sb_out.is_file()
    with Image.open(sb_out) as stitched:
        assert stitched.size == (1020, 576)

    # 5. Early bail-out if the first two keyframe seeks fail (e.g. unseekable container)
    fail_calls = 0

    def _failing_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        nonlocal fail_calls
        fail_calls += 1
        raise subprocess.CalledProcessError(1, cmd)

    fail_plugin = ProxyPlugin(cmd_runner=_failing_runner)  # type: ignore[arg-type]
    assert (
        fail_plugin._generate_fast_seek_storyboard(
            tmp_path / "broken.mp4", tmp_path / "never.webp", 120.0
        )
        is False
    )
    assert fail_calls == 2


def test_postgres_strip_nul_and_tika_sanitizes_nul_bytes(tmp_path: Path) -> None:
    """PostgreSQL JSONB rejects `\\x00`; verify both TikaPlugin and `_strip_nul` remove it."""
    from amberindex.catalog.postgres import _strip_nul

    assert _strip_nul({"k\x00": ["a\x00b", {"nested": "x\x00y"}], "n": 42}) == {
        "k": ["ab", {"nested": "xy"}],
        "n": 42,
    }

    cfg = _make_config(tmp_path)
    policy = load_policy(POLICY_PATH)
    src = cfg.paths.nas_hot_root / "docs" / "nul.txt"
    src.parent.mkdir(parents=True, exist_ok=True)
    src.write_bytes(b"hello\x00world")

    def _nul_tika(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=[{"dc:title": "Doc\x00Title", "X-TIKA:content": "hello\x00world"}],
        )

    plugin = TikaPlugin(http_client=httpx.Client(transport=httpx.MockTransport(_nul_tika)))
    ctx = ExtractionContext(
        sha256="e" * 64,
        rel_path="docs/nul.txt",
        mime_type="text/plain",
        size_bytes=src.stat().st_size,
        privacy_tier=PrivacyTier.TIER1_METADATA_ONLY,
        artifacts_root=cfg.paths.artifacts_root,
        config=cfg,
        policy=policy,
        source_path=src,
    )
    res = plugin.run(ctx)
    assert not res.skipped
    assert res.payload["title"] == "DocTitle"
    assert res.payload["text_content"] == "helloworld"
