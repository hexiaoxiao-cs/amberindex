"""Tests for Bareos file-hash -> tape sync, Bareos security modes, Qwen4 VLM, & Universal Search."""

from __future__ import annotations

import base64
import hashlib
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from amberindex.bareos_sync import (
    BareosCatalogRow,
    BareosCatalogSyncer,
    BareosVolumeStatus,
    bareos_to_base64_int,
    decode_bareos_lstat,
    decode_bareos_sha256,
    encode_bareos_sha256,
    parse_bareos_container_path,
)
from amberindex.catalog import InMemoryCatalogStore
from amberindex.config import (
    AmberindexConfig,
    BareosSyncConfig,
    NasVolumeConfig,
    PathsConfig,
)
from amberindex.notify import RecordingNotifier
from amberindex.packer import stage_path
from amberindex.plugins.base import ExtractionContext
from amberindex.plugins.qwen4_plugin import Qwen4EmbedderPlugin, Qwen4UnderstandPlugin
from amberindex.policy import PrivacyTier, load_policy
from amberindex.projector import InMemorySearchIndexClient, MeilisearchProjector
from amberindex.sources import build_default_source_registry
from amberindex.storage_guard import ReadOnlyStorageViolation, assert_not_readonly_storage
from amberindex.tape.agent import TapeAgent
from amberindex.tape.driver import (
    DiskUsage,
    MockCartridge,
    MockTapeDriver,
    RealLtoDriver,
    TapeDriverError,
)
from amberindex.tape.watermark import EvictionEngine
from amberindex.web.app import WebServices, create_app

EXAMPLE_POLICY = Path(__file__).resolve().parents[1] / "deploy" / "config" / "policy.example.yaml"


def _make_lstat(*, size: int, mtime: int = 1_766_000_000, ino: int = 42) -> str:
    fields = [0, ino, 0o100644, 1, 1000, 1000, 0, size, 4096, 8, mtime, mtime, mtime]
    return " ".join(bareos_to_base64_int(v) for v in fields)


class FakeBareosCatalogReader:
    def __init__(
        self,
        rows: list[BareosCatalogRow],
        volumes: list[BareosVolumeStatus],
    ) -> None:
        self.rows = rows
        self.volumes = volumes

    def fetch_file_volume_rows(
        self, *, min_job_id: int = 0, limit: int = 50_000
    ) -> list[BareosCatalogRow]:
        return [r for r in self.rows if r.job_id > min_job_id][:limit]

    def fetch_volume_statuses(self) -> list[BareosVolumeStatus]:
        return list(self.volumes)


def test_bareos_sha256_unpadded_base64_and_lstat_codecs() -> None:
    """Verify exact compatibility with Bareos C++ `BinToBase64(..., true)` & `FromBase64`."""
    payload = b"hello amberindex on bareos lto-9"
    expected_hex = hashlib.sha256(payload).hexdigest()

    encoded = encode_bareos_sha256(expected_hex)
    # Bareos `BinToBase64(..., true)` omits trailing '=' -> uniquely 43 chars for SHA-256
    assert len(encoded) == 43
    assert "=" not in encoded
    assert decode_bareos_sha256(encoded) == expected_hex
    # Also accepts RFC-padded 44-char SHA-256
    assert decode_bareos_sha256(encoded + "=") == expected_hex

    # Rejects MD5 (16B -> 22 chars), SHA1 (20B -> 27 chars), SHA512 (64B -> 86 chars), and '0'
    md5_b64 = base64.b64encode(hashlib.md5(payload).digest()).decode().rstrip("=")
    sha1_b64 = base64.b64encode(hashlib.sha1(payload).digest()).decode().rstrip("=")
    sha512_b64 = base64.b64encode(hashlib.sha512(payload).digest()).decode().rstrip("=")
    assert decode_bareos_sha256(md5_b64) is None
    assert decode_bareos_sha256(sha1_b64) is None
    assert decode_bareos_sha256(sha512_b64) is None
    assert decode_bareos_sha256("0") is None
    assert decode_bareos_sha256("") is None

    lstat_raw = _make_lstat(size=987_654_321, mtime=1_766_123_456, ino=9999)
    decoded = decode_bareos_lstat(lstat_raw)
    assert decoded.st_size == 987_654_321
    assert decoded.st_mtime == 1_766_123_456
    assert decoded.st_ino == 9999


def test_bareos_catalog_sync_hash_spanning_purged_and_eviction_isolation(tmp_path: Path) -> None:
    """E2E Bareos sync: SHA-256 match, multi-tape span, offline file, purge, & eviction lock."""
    cfg = AmberindexConfig(
        paths=PathsConfig(
            nas_hot_root=tmp_path / "nas_hot",
            staging_root=tmp_path / "staging",
            artifacts_root=tmp_path / "artifacts",
            ltfs_mountpoint=tmp_path / "ltfs",
            bacula_backup_root=tmp_path / "bacula",
        ),
        bareos=BareosSyncConfig(
            enabled=True,
            client_path_prefixes={"nas-fd": "/volume1"},
            index_offline_files=True,
        ),
        nas_volumes=[
            NasVolumeConfig(
                name="nas-photos",
                volume_id="NAS-VOL1",
                path=tmp_path / "nas_vol1",
                label="Synology Disk 1 (Photos)",
            )
        ],
    )
    cfg.paths.nas_hot_root.mkdir(parents=True)
    cfg.paths.staging_root.mkdir(parents=True)
    cfg.paths.artifacts_root.mkdir(parents=True)
    (tmp_path / "nas_vol1" / "photos").mkdir(parents=True)

    # Verify extra `nas_volumes` is automatically protected as a read-only storage backend
    with pytest.raises(ReadOnlyStorageViolation):
        assert_not_readonly_storage(
            tmp_path / "nas_vol1" / "oops.txt", config=cfg, operation="write"
        )

    store = InMemoryCatalogStore()
    policy = load_policy(EXAMPLE_POLICY)
    notifier = RecordingNotifier()

    # Scan NAS-VOL1 via unified SourceRegistry
    photo_file = tmp_path / "nas_vol1" / "photos" / "kyoto_renamed.jpg"
    photo_bytes = b"\xff\xd8\xff\xe0kyoto-2026-sunset-bytes"
    photo_file.write_bytes(photo_bytes)
    photo_sha = hashlib.sha256(photo_bytes).hexdigest()

    legacy_file = tmp_path / "nas_vol1" / "photos" / "legacy.txt"
    legacy_bytes = b"legacy md5 backed up text"
    legacy_file.write_bytes(legacy_bytes)
    legacy_sha = hashlib.sha256(legacy_bytes).hexdigest()

    src_reg = build_default_source_registry(store=store, config=cfg, policy=policy)
    assert src_reg.get("nas-photos").scan().scanned_files == 2

    # Offline-only file that was already deleted from NAS, existing ONLY on Bareos tape BAR-003
    offline_bytes = b"archived long ago on bareos only"
    offline_sha = hashlib.sha256(offline_bytes).hexdigest()

    # Giant video spanning TWO Bareos tapes (BAR-001 -> BAR-002)
    span_bytes = b"huge-4k-video-master"
    span_sha = hashlib.sha256(span_bytes).hexdigest()

    now = datetime.now(UTC)
    reader = FakeBareosCatalogReader(
        rows=[
            # 1. Renamed photo matched strictly by SHA-256 on DiskPool (Job 100) AND Tape Copy (101)
            BareosCatalogRow(
                file_id=1,
                job_id=100,
                file_index=5,
                md5=encode_bareos_sha256(photo_sha),
                lstat=_make_lstat(size=len(photo_bytes)),
                full_path="/volume1/photos/old_name_before_rename.jpg",
                job_name="BackupNAS",
                job_type="B",
                job_level="F",
                prior_job_id=0,
                job_end_time=now,
                client_name="nas-fd",
                pool_name="DiskPool",
                volume_name="DiskVol-001",
                media_type="File",
                slot=0,
                vol_status="Used",
                vol_index=1,
                start_file=0,
                end_file=0,
            ),
            BareosCatalogRow(
                file_id=2,
                job_id=101,
                file_index=5,
                md5=encode_bareos_sha256(photo_sha),
                lstat=_make_lstat(size=len(photo_bytes)),
                full_path="/volume1/photos/old_name_before_rename.jpg",
                job_name="CopyUncopiedToTape",
                job_type="C",
                job_level="F",
                prior_job_id=100,
                job_end_time=now,
                client_name="nas-fd",
                pool_name="TapePool",
                volume_name="BAR-003",
                media_type="LTO-9",
                slot=3,
                vol_status="Append",
                vol_index=1,
                start_file=15,
                end_file=16,
            ),
            # 2. Legacy MD5-only job matched via client_path_prefixes + LStat size fallback
            BareosCatalogRow(
                file_id=3,
                job_id=102,
                file_index=9,
                md5=base64.b64encode(hashlib.md5(legacy_bytes).digest()).decode().rstrip("="),
                lstat=_make_lstat(size=len(legacy_bytes)),
                full_path="/volume1/photos/legacy.txt",
                job_name="BackupNASLegacy",
                job_type="B",
                job_level="F",
                prior_job_id=0,
                job_end_time=now,
                client_name="nas-fd",
                pool_name="TapePool",
                volume_name="BAR-003",
                media_type="LTO-9",
                slot=3,
                vol_status="Append",
                vol_index=1,
                start_file=17,
                end_file=17,
            ),
            # 3. Offline-only file deleted from NAS, indexed from Bareos SHA-256
            BareosCatalogRow(
                file_id=4,
                job_id=103,
                file_index=1,
                md5=encode_bareos_sha256(offline_sha),
                lstat=_make_lstat(size=len(offline_bytes)),
                full_path="/volume1/archive/deleted_report_2022.pdf",
                job_name="BackupNAS",
                job_type="B",
                job_level="F",
                prior_job_id=0,
                job_end_time=now,
                client_name="nas-fd",
                pool_name="TapePool",
                volume_name="BAR-003",
                media_type="LTO-9",
                slot=3,
                vol_status="Append",
                vol_index=1,
                start_file=20,
                end_file=20,
            ),
            # 4. Multi-tape spanning file (BAR-001 part 1/2 -> BAR-002 part 2/2)
            BareosCatalogRow(
                file_id=5,
                job_id=104,
                file_index=12,
                md5=encode_bareos_sha256(span_sha),
                lstat=_make_lstat(size=len(span_bytes)),
                full_path="/volume1/videos/master_4k.mov",
                job_name="BackupVideos",
                job_type="B",
                job_level="F",
                prior_job_id=0,
                job_end_time=now,
                client_name="nas-fd",
                pool_name="TapePool",
                volume_name="BAR-001",
                media_type="LTO-9",
                slot=1,
                vol_status="Full",
                vol_index=1,
                start_file=98,
                end_file=99,
            ),
            BareosCatalogRow(
                file_id=5,
                job_id=104,
                file_index=12,
                md5=encode_bareos_sha256(span_sha),
                lstat=_make_lstat(size=len(span_bytes)),
                full_path="/volume1/videos/master_4k.mov",
                job_name="BackupVideos",
                job_type="B",
                job_level="F",
                prior_job_id=0,
                job_end_time=now,
                client_name="nas-fd",
                pool_name="TapePool",
                volume_name="BAR-002",
                media_type="LTO-9",
                slot=2,
                vol_status="Append",
                vol_index=2,
                start_file=0,
                end_file=2,
            ),
        ],
        volumes=[
            BareosVolumeStatus("DiskVol-001", "File", "DiskPool", "Used", True),
            BareosVolumeStatus("BAR-001", "LTO-9", "TapePool", "Full", True, slot=1),
            BareosVolumeStatus("BAR-002", "LTO-9", "TapePool", "Append", True, slot=2),
            BareosVolumeStatus("BAR-003", "LTO-9", "TapePool", "Append", True, slot=3),
        ],
    )

    syncer = BareosCatalogSyncer(store, cfg, policy, reader=reader)
    res = syncer.sync()
    assert res.matched_by_sha256 == 4  # photo(100), photo(101), offline(103), span(104)
    assert res.matched_by_lstat_path == 1  # legacy(102)
    assert res.offline_objects_created == 2  # offline + span
    assert res.spanning_files_mapped == 1
    assert res.volumes_registered == 4
    assert any(
        loc["volume_id"] == "BAR-003"
        for loc in store.list_locations_for_sha256(legacy_sha, active_only=True)
    )

    # Verify spanning file has BOTH BAR-001 (part 1/2) and BAR-002 (part 2/2)
    span_locs = store.list_locations_for_sha256(span_sha, active_only=True)
    assert {loc["volume_id"] for loc in span_locs} == {"BAR-001", "BAR-002"}
    parts = {
        loc["volume_id"]: parse_bareos_container_path(str(loc["container_path"]))
        for loc in span_locs
    }
    assert parts["BAR-001"]["part"] == "1/2"
    assert parts["BAR-001"]["tape_files"] == "98-99"
    assert parts["BAR-002"]["part"] == "2/2"
    assert parts["BAR-002"]["tape_files"] == "0-2"

    # CRITICAL: Bareos cold tape MUST NOT count toward Track 2 Dual-Copy Eviction Lock!
    stg_res = stage_path(
        source_path=photo_file,
        staging_root=cfg.paths.staging_root,
        pair_id="ARC-001",
        store=store,
        policy=policy,
        pack_small=False,
    )
    store.register_volume(volume_id="ARC-001A", pair_id="ARC-001", driver="ltfs", tier="cold")
    store.upsert_location(
        sha256=photo_sha,
        volume_id="ARC-001A",
        rel_path="kyoto_renamed.jpg",
        batch_id=stg_res.batch_id,
        verified_at=now,
        state="active",
    )
    # Even though photo_sha has 1 LTFS copy (`ARC-001A`) + 1 Bareos cold tape (`BAR-003`),
    # `count_under_replicated_files_in_batch` MUST still return 1 and block eviction!
    assert store.count_under_replicated_files_in_batch(stg_res.batch_id) == 1
    can_evict, _ = EvictionEngine(store, cfg, notifier).evaluate_batch_eviction(stg_res.batch_id)
    assert not can_evict

    # Verify Universal Search API (`where_to_find`) across NAS-VOL1, ARC-001A, and BAR-003!
    search_client = InMemorySearchIndexClient()
    MeilisearchProjector(store, search_client).reindex_all(full=True)
    services = WebServices(
        config=cfg,
        policy=policy,
        store=store,
        search_client=search_client,
        notifier=notifier,
        volume_roots={"NAS-HOT": cfg.paths.nas_hot_root, "NAS-VOL1": tmp_path / "nas_vol1"},
        usage_provider=lambda _p: DiskUsage(10**11, 10**10, 9 * 10**10),
        health_probe_fn=lambda: {"postgres": {"ok": True}},
    )
    client = TestClient(create_app(services=services))
    r_search = client.get("/api/search", params={"q": "kyoto"})
    assert r_search.status_code == 200
    hit = r_search.json()["hits"][0]
    wtf = hit["where_to_find"]
    assert wtf["online_nas"][0]["label"] == "Synology Disk 1 (Photos)"
    assert wtf["cold_archive"][0]["volume_id"] == "ARC-001A"
    bareos_vols = {b["volume_id"] for b in wtf["bareos_backups"]}
    assert "BAR-003" in bareos_vols
    bar3 = next(b for b in wtf["bareos_backups"] if b["volume_id"] == "BAR-003")
    assert bar3["job_id"] == 101
    assert bar3["tape_files"] == "15-16"
    assert "restore jobid=101" in bar3["restore_command"]

    # Verify Purged Bareos tape automatically evicts stale BAR-003 locations on next sync
    reader.rows = []
    reader.volumes = [
        BareosVolumeStatus("DiskVol-001", "File", "DiskPool", "Used", True),
        BareosVolumeStatus("BAR-001", "LTO-9", "TapePool", "Full", True, slot=1),
        BareosVolumeStatus("BAR-002", "LTO-9", "TapePool", "Append", True, slot=2),
        BareosVolumeStatus("BAR-003", "LTO-9", "TapePool", "Purged", True, slot=3),
    ]
    res2 = syncer.sync()
    assert "BAR-003" in res2.stale_volumes_evicted
    active_after = {
        loc["volume_id"]
        for loc in store.list_locations_for_sha256(photo_sha, active_only=True)
    }
    assert "BAR-003" not in active_after


def test_bareos_readonly_notify_mode_and_bconsole_config_perms(tmp_path: Path) -> None:
    """Verify `track1_mode='readonly_notify'` hands off cleanly & `bconsole -c` enforces 0600."""
    cfg = AmberindexConfig(
        paths=PathsConfig(
            nas_hot_root=tmp_path / "nas_hot",
            staging_root=tmp_path / "staging",
            artifacts_root=tmp_path / "artifacts",
            ltfs_mountpoint=tmp_path / "ltfs",
            drive_lock_file=tmp_path / "run" / "lto9.lock",
        )
    )
    cfg.tape.track1_mode = "readonly_notify"
    cfg.tape.abort_window_seconds = 0

    store = InMemoryCatalogStore()
    driver = MockTapeDriver()
    driver.insert_cartridge(
        MockCartridge(label="BAR-009", format="bareos", backing_dir=tmp_path / "bar009")
    )
    notifier = RecordingNotifier()

    agent = TapeAgent(store, driver, cfg, notifier)
    res = agent.handle_tape_insertion()
    assert res.action == "track1_handoff"
    assert res.volume_id == "BAR-009"
    assert not driver.track1_copy_runs
    assert any("Hands-Off" in m.title for m in notifier.messages)

    # Restricted bconsole config permission check
    bconf = tmp_path / "bareos-bconsole.conf"
    bconf.write_text("Director { Name = bareos-dir }\n", encoding="utf-8")
    os.chmod(bconf, 0o644)
    real_drv = RealLtoDriver(bconsole_config_path=bconf)
    with pytest.raises(TapeDriverError, match="overly broad permissions"):
        real_drv._bconsole_cmd()

    os.chmod(bconf, 0o600)
    assert real_drv._bconsole_cmd() == ["bconsole", "-c", str(bconf)]


def test_qwen4_reasoning_fenced_json_and_404_embeddings_graceful_skip(tmp_path: Path) -> None:
    """Verify Qwen4 Splash quirks: reasoning effort, fenced JSON/enum fallback, 404 embeddings."""
    cfg = AmberindexConfig(
        paths=PathsConfig(
            nas_hot_root=tmp_path / "nas_hot",
            staging_root=tmp_path / "staging",
            artifacts_root=tmp_path / "artifacts",
        )
    )
    cfg.qwen4.vlm_model = "qwen4"
    cfg.qwen4.reasoning_effort = "low"
    cfg.qwen4.embedding_base_url = "http://127.0.0.1:11434/v1"
    policy = load_policy(EXAMPLE_POLICY)

    captured_bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/chat/completions"):
            import json

            captured_bodies.append(json.loads(request.content.decode("utf-8")))
            # Simulate reasoning tags + markdown fences + non-enum doc_type
            return httpx.Response(
                200,
                json={
                    "model": "mlx-community/Qwen4-35B-A3B-4bit",
                    "choices": [
                        {
                            "message": {
                                "content": (
                                    "<think>analyzing</think>\n```json\n"
                                    '{"doc_type": "analysis_request", '
                                    '"summary": "Kyoto sunset photo.", '
                                    '"entities": ["Kyoto"], '
                                    '"tags": ["kyoto", "sunset"], '
                                    '"inferred_date": "2026-10", '
                                    '"extracted_key_text": ""}\n```'
                                )
                            }
                        }
                    ],
                },
            )
        if request.url.path.endswith("/embeddings"):
            return httpx.Response(404, json={"error": "Not Found"})
        return httpx.Response(404)

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    ctx = ExtractionContext(
        sha256="b" * 64,
        size_bytes=1234,
        mime_type="image/jpeg",
        privacy_tier=PrivacyTier.TIER2_AI_ALLOWED,
        rel_path="photos/2026/kyoto.jpg",
        source_path=None,
        artifacts_root=cfg.paths.artifacts_root,
        config=cfg,
        policy=policy,
    )

    u_res = Qwen4UnderstandPlugin(http_client=http_client).run(ctx)
    assert not u_res.skipped
    assert u_res.payload["doc_type"] == "other"  # normalized unknown enum safely
    assert u_res.payload["summary"] == "Kyoto sunset photo."
    assert captured_bodies[0]["reasoning_effort"] == "low"

    # 404 on /embeddings skips cleanly instead of crashing/retrying Stage 2 worker
    e_res = Qwen4EmbedderPlugin(http_client=http_client).run(ctx)
    assert e_res.skipped
    assert "404" in (e_res.skip_reason or "")

    # Disabling embeddings skips immediately without making any HTTP call
    cfg.qwen4.embedding_enabled = False
    e_res2 = Qwen4EmbedderPlugin(http_client=http_client).run(ctx)
    assert e_res2.skipped
    assert "disabled" in (e_res2.skip_reason or "").lower()

    # Truncated reasoning response with `content: None` yields clear actionable diagnostic
    def _empty_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "model": "qwen4",
                "choices": [{"finish_reason": "length", "message": {"content": None}}],
                "usage": {
                    "completion_tokens": 2048,
                    "completion_tokens_details": {"reasoning_tokens": 2048},
                },
            },
        )

    empty_client = httpx.Client(transport=httpx.MockTransport(_empty_handler))
    with pytest.raises(ValueError, match="finish_reason='length'.*reasoning_tokens=2048"):
        Qwen4UnderstandPlugin(http_client=empty_client).run(ctx)


def test_qwen4_native_pdf_direct_upload_high_effort_markdown_and_fallback(
    tmp_path: Path,
) -> None:
    """Online PDFs send raw PDF via `type: file` with `pdf_reasoning_effort='high'` + Markdown."""
    pdf_file = tmp_path / "invoice_2page.pdf"
    pdf_file.write_bytes(b"%PDF-1.7 fake multi-page pdf bytes")
    cover_webp = tmp_path / "vlm_proxy_1024.webp"
    cover_webp.write_bytes(b"RIFF....WEBP")

    cfg = AmberindexConfig()
    cfg.paths.ltfs_mountpoint = tmp_path / "ltfs"
    cfg.qwen4.base_url = "http://127.0.0.1:8000/v1"
    cfg.qwen4.vlm_model = "qwen4"
    cfg.qwen4.pdf_send_original = True
    cfg.qwen4.pdf_reasoning_effort = "high"
    cfg.qwen4.pdf_max_tokens = 24576
    cfg.qwen4.pdf_vlm_model = "glimmer-1.5-pdf"
    policy = load_policy(EXAMPLE_POLICY)

    import json

    captured: list[dict[str, Any]] = []

    def _pdf_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured.append(body)
        return httpx.Response(
            200,
            json={
                "model": body["model"],
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "content": json.dumps(
                                {
                                    "doc_type": "receipt",
                                    "summary": "2-page transit ticket and terms.",
                                    "entities": [
                                        {"name": "Incheon Airport T2", "type": "location"},
                                        "Yeonyeong Express",
                                    ],
                                    "tags": ["ticket", "korea"],
                                    "inferred_date": "2025-09",
                                    "extracted_key_text": "Seat 24 27,700 KRW",
                                    "structured_fields": {
                                        "ticket_id": "00071588",
                                        "total_krw": 27700,
                                    },
                                    "extracted_markdown": (
                                        "## Page 1\nDaejeon -> Incheon T2\n\n"
                                        "## Page 2\nRefund Policy Terms"
                                    ),
                                }
                            )
                        },
                    }
                ],
                "usage": {"prompt_tokens": 300, "completion_tokens": 500, "total_tokens": 800},
            },
        )

    http_client = httpx.Client(transport=httpx.MockTransport(_pdf_handler))
    plugin = Qwen4UnderstandPlugin(http_client=http_client)

    # 1. Online PDF (`source_path` present) -> sends raw PDF via `type: file`, effort=high
    ctx_online = ExtractionContext(
        sha256="b" * 64,
        rel_path="papers/invoice_2page.pdf",
        mime_type="application/pdf",
        size_bytes=pdf_file.stat().st_size,
        privacy_tier=PrivacyTier.TIER2_AI_ALLOWED,
        artifacts_root=tmp_path,
        config=cfg,
        policy=policy,
        source_path=pdf_file,
        existing_artifacts={"vlm_proxy_1024": cover_webp},
    )
    res = plugin.run(ctx_online)
    assert res.model_id == "glimmer-1.5-pdf"
    assert res.payload["entities"] == ["Incheon Airport T2", "Yeonyeong Express"]
    assert res.payload["structured_fields"] == {"ticket_id": "00071588", "total_krw": 27700}
    assert "## Page 2" in res.payload["extracted_markdown"]

    sent = captured[0]
    assert sent["model"] == "glimmer-1.5-pdf"
    assert sent["reasoning_effort"] == "high"
    assert sent["max_tokens"] == 24576
    assert sent["response_format"] == {"type": "json_object"}
    user_parts = sent["messages"][1]["content"]
    assert any(
        p.get("type") == "file"
        and p["file"]["file_data"].startswith("data:application/pdf;base64,")
        for p in user_parts
    )

    # Search projection includes Page 2 Markdown + structured_fields!
    search_fields = plugin.to_search_fields(res.payload)
    assert "Refund Policy Terms" in search_fields["extracted_key_text"]
    assert "00071588" in search_fields["extracted_key_text"]

    # 2. Offline PDF (`source_path=None`, e.g., on cold LTO-9 tape) -> falls back to cover proxy!
    ctx_offline = ExtractionContext(
        sha256="b" * 64,
        rel_path="papers/invoice_2page.pdf",
        mime_type="application/pdf",
        size_bytes=pdf_file.stat().st_size,
        privacy_tier=PrivacyTier.TIER2_AI_ALLOWED,
        artifacts_root=tmp_path,
        config=cfg,
        policy=policy,
        source_path=None,
        existing_artifacts={"vlm_proxy_1024": cover_webp},
    )
    plugin.run(ctx_offline)
    offline_parts = captured[1]["messages"][1]["content"]
    assert any(p.get("type") == "image_url" for p in offline_parts)
    assert not any(p.get("type") == "file" for p in offline_parts)
