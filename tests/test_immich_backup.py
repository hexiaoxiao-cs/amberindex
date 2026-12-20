"""Tests for the read-only Immich backup, DB freshness, metadata sync, and LTO-9 staging module."""

from __future__ import annotations

import os
import subprocess
import tarfile
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from PIL import Image
from typer.testing import CliRunner

from amberindex.catalog import InMemoryCatalogStore
from amberindex.cli import CliRuntime, app, runtime_override
from amberindex.config import AmberindexConfig
from amberindex.immich import ImmichBackupManager
from amberindex.notify import RecordingNotifier
from amberindex.policy import PrivacyTier, load_policy
from amberindex.projector import InMemorySearchIndexClient, MeilisearchProjector
from amberindex.scanner import compute_sha256
from amberindex.tape.agent import TapeAgent
from amberindex.tape.driver import DiskUsage, MockCartridge, MockTapeDriver
from amberindex.web.app import WebServices, create_app

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "deploy" / "config" / "policy.example.yaml"
runner = CliRunner()


def _create_mock_immich_tree(root: Path, *, db_age_hours: float = 2.0) -> dict[str, Path]:
    """Build a realistic Immich UPLOAD_LOCATION containing originals, DB dump & caches."""
    lib_photo = root / "library" / "admin" / "2026" / "kyoto.jpg"
    lib_photo.parent.mkdir(parents=True)
    Image.new("RGB", (320, 240), color=(30, 100, 200)).save(lib_photo, format="JPEG")

    upload_vid = root / "upload" / "admin" / "clip.mp4"
    upload_vid.parent.mkdir(parents=True)
    upload_vid.write_bytes(b"\x00\x00\x00\x18ftypmp42IMMICH-ORIGINAL-VIDEO")

    profile_pic = root / "profile" / "avatar.jpg"
    profile_pic.parent.mkdir(parents=True)
    Image.new("RGB", (64, 64), color=(200, 120, 40)).save(profile_pic, format="JPEG")

    db_dump = root / "backups" / "immich-db-backup-20261219.sql.gz"
    db_dump.parent.mkdir(parents=True)
    db_dump.write_bytes(b"\x1f\x8b\x08\x00IMMICH-DB-DUMP-BYTES")
    dump_ts = (datetime.now(UTC) - timedelta(hours=db_age_hours)).timestamp()
    os.utime(db_dump, (dump_ts, dump_ts))

    # Regenerable caches that MUST be excluded from scan and LTO-9 tape staging!
    thumb_cache = root / "thumbs" / "admin" / "kyoto_thumb.webp"
    thumb_cache.parent.mkdir(parents=True)
    thumb_cache.write_bytes(b"THUMB-CACHE-" * 200)

    enc_cache = root / "encoded-video" / "admin" / "clip_720p.mp4"
    enc_cache.parent.mkdir(parents=True)
    enc_cache.write_bytes(b"ENCODED-VIDEO-CACHE-" * 400)

    return {
        "photo": lib_photo,
        "video": upload_vid,
        "profile": profile_pic,
        "db_dump": db_dump,
        "thumb_cache": thumb_cache,
        "enc_cache": enc_cache,
    }


def _make_config(tmp_path: Path, immich_root: Path) -> AmberindexConfig:
    cfg = AmberindexConfig()
    cfg.paths.nas_hot_root = tmp_path / "nas_hot"
    cfg.paths.staging_root = tmp_path / "staging"
    cfg.paths.artifacts_root = tmp_path / "artifacts"
    cfg.paths.ltfs_mountpoint = tmp_path / "mnt_ltfs"
    cfg.paths.abort_flag_file = tmp_path / "run" / "abort"
    cfg.paths.drive_lock_file = tmp_path / "run" / "lto9.lock"
    cfg.paths.circuit_breaker_flag_file = tmp_path / "run" / "paused"
    cfg.paths.policy_file = POLICY_PATH
    cfg.tape.abort_window_seconds = 0
    cfg.tape.stenc_key_file = tmp_path / "lto9.key"
    cfg.tape.stenc_key_file.write_bytes(b"MOCK-LTO9-KEY")
    cfg.immich.enabled = True
    cfg.immich.upload_location = immich_root
    cfg.immich.default_tape_pair = "ARC-001"
    cfg.immich.max_db_backup_age_hours = 48
    return cfg


def test_immich_inspect_scan_metadata_sync_and_dual_copy_lto_backup(tmp_path: Path) -> None:
    """Full read-only Immich flow: inspect -> scan -> sync albums/people -> stage -> 2x LTO."""
    immich_root = tmp_path / "immich"
    files = _create_mock_immich_tree(immich_root, db_age_hours=3.0)
    cfg = _make_config(tmp_path, immich_root)
    cfg.immich.api_url = "http://127.0.0.1:2283"
    cfg.immich.api_key = "test-immich-api-key"

    policy = load_policy(POLICY_PATH)
    store = InMemoryCatalogStore()
    notifier = RecordingNotifier()

    # Mock Immich HTTP API returning an album + recognized person for `kyoto.jpg`
    def _immich_api(req: httpx.Request) -> httpx.Response:
        assert req.headers.get("x-api-key") == "test-immich-api-key"
        path = req.url.path
        if path == "/api/albums":
            return httpx.Response(200, json=[{"id": "alb-1", "albumName": "Japan Autumn 2026"}])
        if path == "/api/albums/alb-1":
            return httpx.Response(
                200,
                json={
                    "id": "alb-1",
                    "albumName": "Japan Autumn 2026",
                    "assets": [
                        {
                            "id": "asset-kyoto-01",
                            "originalPath": "/usr/src/app/upload/library/admin/2026/kyoto.jpg",
                            "originalFileName": "kyoto.jpg",
                            "isFavorite": True,
                            "exifInfo": {"description": "Kiyomizu-dera sunset view"},
                        }
                    ],
                },
            )
        if path == "/api/people":
            return httpx.Response(200, json={"people": [{"id": "p-1", "name": "Alice Chen"}]})
        if path == "/api/people/p-1/assets":
            return httpx.Response(
                200,
                json=[
                    {
                        "id": "asset-kyoto-01",
                        "originalPath": "upload/library/admin/2026/kyoto.jpg",
                        "originalFileName": "kyoto.jpg",
                    }
                ],
            )
        raise AssertionError(f"Unexpected Immich API path: {path}")

    mgr = ImmichBackupManager(
        store,
        cfg,
        policy,
        notifier,
        http_client=httpx.Client(transport=httpx.MockTransport(_immich_api)),
    )

    # 1. Inspect counts 4 critical files and skips 2 regenerable cache files
    insp = mgr.inspect()
    assert insp.exists is True
    assert insp.included_files == 4
    assert insp.excluded_cache_files == 2
    assert insp.excluded_cache_bytes > 0
    assert insp.latest_db_backup is not None
    assert insp.latest_db_backup.is_fresh is True
    assert insp.warnings == ()

    # 2. Scan indexes ONLY the 4 critical files; DB dump MUST be Tier 0!
    scan_stats = mgr.scan()
    assert scan_stats.scanned_files == 4
    db_sha = compute_sha256(files["db_dump"])
    photo_sha = compute_sha256(files["photo"])
    assert store.get_object(db_sha)["privacy_tier"] == int(PrivacyTier.TIER0_BLACKLIST)
    assert store.get_object(photo_sha)["privacy_tier"] == int(PrivacyTier.TIER2_AI_ALLOWED)
    # Regenerable caches MUST NOT be tracked
    assert store.get_object(compute_sha256(files["thumb_cache"])) is None
    assert store.get_object(compute_sha256(files["enc_cache"])) is None

    # 3. Sync Immich album/people metadata & project to Meilisearch -> searchable by album & person!
    sync_res = mgr.sync_metadata()
    assert sync_res.albums_fetched == 1
    assert sync_res.people_fetched == 1
    assert sync_res.assets_matched == 1
    assert sync_res.enrichments_written == 1

    meili = InMemorySearchIndexClient()
    proj = MeilisearchProjector(store, meili, embedding_dimensions=4)
    proj.configure_index()
    proj.reindex_all(full=True)
    assert [h["id"] for h in meili.search("archive_files", "Japan Autumn")] == [photo_sha]
    assert [h["id"] for h in meili.search("archive_files", "Alice Chen")] == [photo_sha]

    # 4. Stage Immich backup into Dual-Copy LTO batch (zero cache files inside .tar!)
    backup_res = mgr.stage_backup(pair_id="ARC-001", pack_small=True)
    batch_id = backup_res.staging_result.batch_id
    assert len(backup_res.staging_result.bundles) == 1
    with tarfile.open(backup_res.staging_result.bundles[0].bundle_abs_path, "r") as tf:
        tar_names = set(tf.getnames())
    assert "library/admin/2026/kyoto.jpg" in tar_names
    assert "backups/immich-db-backup-20261219.sql.gz" in tar_names
    assert not any(n.startswith("thumbs/") or n.startswith("encoded-video/") for n in tar_names)

    # Mark Stage 1 complete and flush Copy A + Copy B via MockTapeDriver
    store.mark_batch_stage1_done(batch_id, True)
    driver = MockTapeDriver()
    agent = TapeAgent(store, driver, cfg, notifier)
    cart_a = MockCartridge(format="blank", label=None, backing_dir=tmp_path / "tape_a")
    cart_b = MockCartridge(format="blank", label=None, backing_dir=tmp_path / "tape_b")
    driver.insert_cartridge(cart_a)
    agent.manual_init_tape(volume_id="ARC-001A", pair_id="ARC-001")
    driver.insert_cartridge(cart_b)
    agent.manual_init_tape(volume_id="ARC-001B", pair_id="ARC-001")

    driver.insert_cartridge(cart_a)
    res_a = agent.handle_tape_insertion()
    assert res_a.action == "ltfs_flushed"
    # After Copy A only: 1x coverage, staging NOT evicted yet
    assert mgr.inspect().coverage.single_copy_verified == 4
    assert mgr.inspect().coverage.dual_copy_verified == 0
    assert backup_res.staging_result.batch_dir.is_dir()

    driver.insert_cartridge(cart_b)
    res_b = agent.handle_tape_insertion()
    assert res_b.action == "ltfs_flushed"
    assert batch_id in res_b.evicted_batches

    # After Copy B: 100% 2x verified cold coverage, staging evicted, Immich live files UNTOUCHED!
    final_insp = mgr.inspect()
    assert final_insp.coverage.dual_copy_verified == 4
    assert final_insp.coverage.dual_copy_percent == 100.0
    for fpath in files.values():
        assert fpath.is_file()


def test_immich_stale_db_guard_and_on_demand_pg_dump(tmp_path: Path) -> None:
    """Stale Immich DB dump blocks backup unless `--pg-dump` or `--force-stale-db` is passed."""
    immich_root = tmp_path / "immich_stale"
    _create_mock_immich_tree(immich_root, db_age_hours=96.0)
    cfg = _make_config(tmp_path, immich_root)
    cfg.immich.database_dsn = "postgresql://immich:pass@127.0.0.1:5432/immich"

    def _mock_pg_dump(cmd: Sequence[str]) -> subprocess.CompletedProcess[str]:
        assert cmd[0] == "pg_dump"
        out_arg = next(a for a in cmd if a.startswith("--file="))
        out_file = Path(out_arg.split("=", 1)[1])
        out_file.write_bytes(b"PGDMP-FRESH-IMMICH-SNAPSHOT")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    store = InMemoryCatalogStore()
    mgr = ImmichBackupManager(
        store, cfg, load_policy(POLICY_PATH), RecordingNotifier(), cmd_runner=_mock_pg_dump
    )

    insp = mgr.inspect()
    assert insp.latest_db_backup is not None and insp.latest_db_backup.is_fresh is False

    # Default backup MUST block because DB dump is 96h old (> 48h)!
    with pytest.raises(RuntimeError, match="Immich PostgreSQL backup guard triggered"):
        mgr.stage_backup()

    # Running with `run_pg_dump=True` creates a fresh Tier 0 custom dump right inside staging!
    res = mgr.stage_backup(run_pg_dump=True)
    assert res.pg_dump_path is not None and res.pg_dump_path.is_file()
    assert res.pg_dump_sha256 is not None
    assert store.get_object(res.pg_dump_sha256)["privacy_tier"] == int(PrivacyTier.TIER0_BLACKLIST)


def test_immich_cli_and_web_endpoints(tmp_path: Path) -> None:
    """Verify `amberctl immich status/scan/backup` CLI and Web `/api/immich/*` endpoints."""
    immich_root = tmp_path / "immich_cli"
    _create_mock_immich_tree(immich_root, db_age_hours=1.0)
    cfg = _make_config(tmp_path, immich_root)
    cfg.paths.nas_hot_root.mkdir(parents=True)
    cfg.paths.staging_root.mkdir(parents=True)
    cfg.paths.artifacts_root.mkdir(parents=True)

    policy = load_policy(POLICY_PATH)
    store = InMemoryCatalogStore()
    meili = InMemorySearchIndexClient()
    notifier = RecordingNotifier()

    rt = CliRuntime(
        config=cfg,
        policy=policy,
        store=store,
        search_client=meili,
        tape_driver=MockTapeDriver(),
        notifier=notifier,
    )
    with runtime_override(rt):
        r_st = runner.invoke(app, ["immich", "status"])
        assert r_st.exit_code == 0
        assert "FRESH" in r_st.stdout
        assert "saved from tape" in r_st.stdout

        r_sc = runner.invoke(app, ["immich", "scan"])
        assert r_sc.exit_code == 0
        assert "scanned=4" in r_sc.stdout

        r_bk = runner.invoke(app, ["immich", "backup", "--pair", "ARC-001"])
        assert r_bk.exit_code == 0
        assert "Staged Immich backup BATCH-" in r_bk.stdout

    # Web UI `/api/immich/status` and CSRF-protected `/api/actions/immich/scan`
    web_app = create_app(
        services=WebServices(
            config=cfg,
            policy=policy,
            store=store,
            search_client=meili,
            notifier=notifier,
            usage_provider=lambda _: DiskUsage(1_000_000, 100_000, 900_000),
            health_probe_fn=lambda: {"postgres": {"ok": True}},
        )
    )
    client = TestClient(web_app)
    r_api = client.get("/api/immich/status")
    assert r_api.status_code == 200
    body = r_api.json()
    assert body["included_files"] == 4
    assert body["excluded_cache_files"] == 0
    assert body["latest_db_backup"]["is_fresh"] is True

    r_api_full = client.get("/api/immich/status?scan_disk=true")
    assert r_api_full.status_code == 200
    assert r_api_full.json()["excluded_cache_files"] == 2

    assert client.post("/api/actions/immich/scan").status_code == 403
    r_act = client.post("/api/actions/immich/scan", headers={"X-AmberIndex-Action": "1"})
    assert r_act.status_code == 200
    assert r_act.json()["scanned_files"] == 4
