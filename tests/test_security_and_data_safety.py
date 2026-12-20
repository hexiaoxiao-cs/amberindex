"""Regression tests for data-safety, accidental-deletion guards, and security hardening."""

from __future__ import annotations

import os
import stat
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import zstandard as zstd
from fastapi.testclient import TestClient
from pydantic import ValidationError

from amberindex.catalog import InMemoryCatalogStore
from amberindex.config import AmberindexConfig, Qwen4Config, _is_private_or_local_host
from amberindex.notify import NtfyNotifier, RecordingNotifier
from amberindex.packer import stage_path, validate_safe_batch_id
from amberindex.policy import PrivacyTier, load_policy
from amberindex.projector import InMemorySearchIndexClient, MeilisearchAdapter
from amberindex.scanner import Scanner, _unlink_purged_artifacts, compute_sha256
from amberindex.tape.agent import TapeAgent
from amberindex.tape.driver import (
    _KAD_RE,
    MockCartridge,
    MockTapeDriver,
    RealLtoDriver,
    TapeDriverError,
)
from amberindex.tape.manifest import (
    ManifestVerificationError,
    export_tape_manifest,
    import_tape_manifest,
    read_tape_manifest,
    verify_tape_manifest,
)
from amberindex.tape.restore import (
    ElevatorRestorer,
    RestoreChecksumError,
    RestoreError,
    RestorePlanItem,
)
from amberindex.tape.watermark import EvictionEngine
from amberindex.web.app import WebServices, create_app

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "deploy" / "config" / "policy.example.yaml"


# ---------------------------------------------------------------------------
# 1. Data-Safety & Accidental-Deletion Guards
# ---------------------------------------------------------------------------


def test_manual_init_tape_refuses_non_blank_tape_and_populated_volume(tmp_path: Path) -> None:
    """`amberctl tape init` MUST probe first and refuse wiping non-blank Bareos/LTFS tapes."""
    cfg = AmberindexConfig()
    cfg.paths.drive_lock_file = tmp_path / "run" / "lto9.lock"
    cfg.tape.stenc_key_file = tmp_path / "lto9.key"
    cfg.tape.stenc_key_file.write_bytes(b"SECRET-KEY")

    store = InMemoryCatalogStore()
    driver = MockTapeDriver()
    agent = TapeAgent(store, driver, cfg, RecordingNotifier())

    # Insert an existing Bareos tape -> MUST refuse formatting!
    bar_tape = MockCartridge(format="bareos", label="BAR-001", backing_dir=tmp_path / "bar")
    driver.insert_cartridge(bar_tape)
    with pytest.raises(RuntimeError, match="Refusing to format non-blank tape"):
        agent.manual_init_tape(volume_id="ARC-001A", pair_id="ARC-001")
    assert bar_tape.format == "bareos"
    assert bar_tape.label == "BAR-001"
    assert not any(c.startswith("mkltfs:") for c in driver.call_log)

    # Insert an existing LTFS archive tape -> MUST refuse formatting!
    arc_tape = MockCartridge(format="ltfs", label="ARC-001A", backing_dir=tmp_path / "arc")
    driver.insert_cartridge(arc_tape)
    with pytest.raises(RuntimeError, match="Refusing to format non-blank tape"):
        agent.manual_init_tape(volume_id="ARC-002A", pair_id="ARC-002")

    # Explicit force_overwrite=True succeeds when intentionally wiping
    vol = agent.manual_init_tape(volume_id="ARC-002A", pair_id="ARC-002", force_overwrite=True)
    assert vol["volume_id"] == "ARC-002A"

    # Sealed volume in DB cannot be overwritten without force_overwrite=True
    store.update_volume_status("ARC-002A", "sealed")
    blank = MockCartridge(format="blank", label=None, backing_dir=tmp_path / "blank")
    driver.insert_cartridge(blank)
    with pytest.raises(RuntimeError, match="Refusing to re-initialize volume"):
        agent.manual_init_tape(volume_id="ARC-002A", pair_id="ARC-002")


def test_tier0_rescan_preserves_local_enrichments_while_downgrade_still_purges(
    tmp_path: Path,
) -> None:
    """Re-scanning an already-Tier-0 file under local mode MUST NOT wipe its local enrichments."""
    nas_hot = tmp_path / "nas_hot"
    artifacts_root = tmp_path / "artifacts"
    tax_file = nas_hot / "tax" / "2026" / "w2.txt"
    tax_file.parent.mkdir(parents=True)
    tax_file.write_text("W2 income 2026", encoding="utf-8")
    tax_sha = compute_sha256(tax_file)

    policy = load_policy(POLICY_PATH)
    store = InMemoryCatalogStore()
    scanner = Scanner(
        store,
        policy,
        artifacts_root=artifacts_root,
        allow_sensitive_on_local=True,
    )
    scanner.scan_volume(volume_id="NAS-HOT", root_dir=nas_hot, tier="hot")

    # Populate local artifact + enrichment on the Tier 0 file
    art_rel = f"{tax_sha[:2]}/{tax_sha}/thumb_webp.webp"
    art_disk = artifacts_root / art_rel
    art_disk.parent.mkdir(parents=True)
    art_disk.write_bytes(b"WEBP")
    store.upsert_artifact(
        sha256=tax_sha, artifact_type="thumb_webp", rel_path=art_rel, size_bytes=4
    )
    store.upsert_enrichment(
        sha256=tax_sha, plugin_name="tika", plugin_version=1, payload={"text_content": "W2"}
    )

    # Re-scan (hits stat_cache): local Tier 0 artifacts & enrichments MUST survive!
    stats2 = scanner.scan_volume(volume_id="NAS-HOT", root_dir=nas_hot, tier="hot")
    assert stats2.cache_hits == 1
    assert len(store.list_artifacts(tax_sha)) == 1
    assert len(store.list_enrichments(tax_sha)) == 1
    assert art_disk.is_file()

    # True downgrade (Tier 2 -> Tier 0) STILL purges artifacts & enrichments!
    photo = nas_hot / "photos" / "2026" / "doc.txt"
    photo.parent.mkdir(parents=True)
    photo.write_text("shared content", encoding="utf-8")
    photo_sha = compute_sha256(photo)
    scanner.scan_volume(volume_id="NAS-HOT", root_dir=nas_hot, tier="hot")
    store.upsert_enrichment(
        sha256=photo_sha, plugin_name="tika", plugin_version=1, payload={"text_content": "shared"}
    )
    # Copy same file into Tier 0 path -> downgrade MUST purge!
    secret_copy = nas_hot / "private" / "doc.txt"
    secret_copy.parent.mkdir(parents=True)
    secret_copy.write_text("shared content", encoding="utf-8")
    scanner.scan_volume(volume_id="NAS-HOT", root_dir=nas_hot, tier="hot")
    assert store.get_object(photo_sha)["privacy_tier"] == int(PrivacyTier.TIER0_BLACKLIST)
    assert store.list_enrichments(photo_sha) == []


def test_scanner_empty_mount_guard_and_safe_artifact_unlink(tmp_path: Path) -> None:
    """Scanner refuses bulk-deleting catalog on empty dropped mount & blocks unlink traversal."""
    nas_hot = tmp_path / "nas_hot"
    nas_hot.mkdir()
    for i in range(12):
        (nas_hot / f"file_{i:02d}.txt").write_text(f"payload {i}", encoding="utf-8")

    policy = load_policy(POLICY_PATH)
    store = InMemoryCatalogStore()
    scanner = Scanner(store, policy, artifacts_root=tmp_path / "artifacts")
    scanner.scan_volume(volume_id="NAS-HOT", root_dir=nas_hot, tier="hot")
    assert len(store.list_stat_cache_paths("NAS-HOT")) == 12

    # Simulate disconnected NFS mount (empty directory)
    empty_mount = tmp_path / "empty_nas_mount"
    empty_mount.mkdir()
    with pytest.raises(RuntimeError, match="Empty-mount safeguard triggered"):
        scanner.scan_volume(volume_id="NAS-HOT", root_dir=empty_mount, tier="hot")
    # All 12 cached locations MUST remain untouched!
    assert len(store.list_stat_cache_paths("NAS-HOT")) == 12

    # `_unlink_purged_artifacts` MUST NOT delete files outside `artifacts_root`
    outside_victim = tmp_path / "precious.txt"
    outside_victim.write_text("DO NOT DELETE", encoding="utf-8")
    art_root = tmp_path / "artifacts"
    art_root.mkdir(exist_ok=True)
    _unlink_purged_artifacts(art_root, ["../precious.txt", str(outside_victim)])
    assert outside_victim.is_file()


def test_eviction_blocks_unsafe_batch_id_symlinks_and_empty_batches(tmp_path: Path) -> None:
    """EvictionEngine refuses path traversal batch_ids, symlinks, and empty batches."""
    cfg = AmberindexConfig()
    cfg.paths.staging_root = tmp_path / "staging"
    cfg.paths.circuit_breaker_flag_file = tmp_path / "run" / "paused"
    (cfg.paths.staging_root / "batches").mkdir(parents=True)

    victim_dir = tmp_path / "victim_data"
    victim_dir.mkdir()
    victim_file = victim_dir / "keep.txt"
    victim_file.write_text("CRITICAL", encoding="utf-8")

    store = InMemoryCatalogStore()
    store.register_volume(volume_id="STAGING", driver="posix", tier="staging")
    store.register_volume(volume_id="ARC-001A", pair_id="ARC-001", driver="ltfs", tier="cold")
    store.register_volume(volume_id="ARC-001B", pair_id="ARC-001", driver="ltfs", tier="cold")
    now = datetime.now(UTC)

    # 1. Path-traversal batch_id in DB -> MUST be blocked
    store.create_staging_batch(batch_id="../../victim_data", pair_id="ARC-001", stage1_done=True)
    store.record_batch_copy_verified(
        batch_id="../../victim_data", copy_slot="A", volume_id="ARC-001A", verified_at=now
    )
    store.record_batch_copy_verified(
        batch_id="../../victim_data", copy_slot="B", volume_id="ARC-001B", verified_at=now
    )

    # 2. Empty batch with 0 staging locations -> MUST be blocked
    store.create_staging_batch(batch_id="BATCH-EMPTY-001", pair_id="ARC-001", stage1_done=True)
    store.record_batch_copy_verified(
        batch_id="BATCH-EMPTY-001", copy_slot="A", volume_id="ARC-001A", verified_at=now
    )
    store.record_batch_copy_verified(
        batch_id="BATCH-EMPTY-001", copy_slot="B", volume_id="ARC-001B", verified_at=now
    )

    # 3. Symlink batch dir pointing outside staging -> MUST be blocked
    symlink_batch_id = "BATCH-SYMLINK-001"
    (cfg.paths.staging_root / "batches" / symlink_batch_id).symlink_to(victim_dir)
    store.create_staging_batch(batch_id=symlink_batch_id, pair_id="ARC-001", stage1_done=True)
    sha = "a" * 64
    store.upsert_object(sha256=sha, size_bytes=8, mime_type="text/plain", privacy_tier=1)
    for vid, ver in (("STAGING", None), ("ARC-001A", now), ("ARC-001B", now)):
        store.upsert_location(
            sha256=sha,
            volume_id=vid,
            rel_path="keep.txt",
            batch_id=symlink_batch_id,
            verified_at=ver,
        )
    store.record_batch_copy_verified(
        batch_id=symlink_batch_id, copy_slot="A", volume_id="ARC-001A", verified_at=now
    )
    store.record_batch_copy_verified(
        batch_id=symlink_batch_id, copy_slot="B", volume_id="ARC-001B", verified_at=now
    )

    res = EvictionEngine(store, cfg, RecordingNotifier()).evict_eligible_batches()
    assert res.evicted_batches == ()
    assert res.blocked_batches["../../victim_data"] == "invalid_batch_id"
    assert res.blocked_batches["BATCH-EMPTY-001"] == "no_active_staging_locations"
    assert res.blocked_batches[symlink_batch_id] == "refused_symlink_batch_dir"
    assert victim_file.is_file()


def test_tape_agent_refuses_marking_verified_if_staged_file_missing(tmp_path: Path) -> None:
    """If a cataloged staging file is missing from disk, TapeAgent MUST fail verification."""
    cfg = AmberindexConfig()
    cfg.paths.staging_root = tmp_path / "staging"
    cfg.paths.ltfs_mountpoint = tmp_path / "mnt_ltfs"
    cfg.paths.drive_lock_file = tmp_path / "run" / "lto9.lock"
    cfg.paths.abort_flag_file = tmp_path / "run" / "abort"
    cfg.tape.abort_window_seconds = 0
    cfg.tape.stenc_key_file = tmp_path / "lto9.key"
    cfg.tape.stenc_key_file.write_bytes(b"KEY")

    src = tmp_path / "src"
    src.mkdir()
    (src / "a.txt").write_text("alpha", encoding="utf-8")

    store = InMemoryCatalogStore()
    staged = stage_path(
        source_path=src,
        staging_root=cfg.paths.staging_root,
        pair_id="ARC-001",
        store=store,
        policy=load_policy(POLICY_PATH),
        stage1_plugins=(),
    )
    # Inject a phantom catalog location whose physical file does NOT exist in staging!
    phantom_sha = "b" * 64
    store.upsert_object(sha256=phantom_sha, size_bytes=99, mime_type="text/plain", privacy_tier=1)
    store.upsert_location(
        sha256=phantom_sha,
        volume_id="STAGING",
        container_path=f"batches/{staged.batch_id}/missing_bundle_999.tar",
        rel_path="ghost.txt",
        data_offset=512,
        data_size=99,
        batch_id=staged.batch_id,
    )

    store.register_volume(volume_id="ARC-001A", pair_id="ARC-001", driver="ltfs", tier="cold")
    driver = MockTapeDriver()
    driver.insert_cartridge(
        MockCartridge(format="ltfs", label="ARC-001A", backing_dir=tmp_path / "tape_a")
    )
    agent = TapeAgent(store, driver, cfg, RecordingNotifier())
    res = agent.handle_tape_insertion()
    assert res.action == "error"
    assert "integrity mismatch" in (res.error or "").lower()
    batch = store.get_staging_batch(staged.batch_id)
    assert batch is not None and batch["copy_a_verified"] is None


def test_restore_blocks_zip_slip_and_preserves_existing_file_on_checksum_error(
    tmp_path: Path,
) -> None:
    """ElevatorRestorer blocks path traversal AND uses atomic temp write before replacing."""
    vol_root = tmp_path / "tape"
    vol_root.mkdir()
    (vol_root / "good.txt").write_bytes(b"CORRUPTED-ON-TAPE")

    out_dir = tmp_path / "restored"
    out_dir.mkdir()
    existing_file = out_dir / "good.txt"
    existing_file.write_bytes(b"ORIGINAL-LOCAL-FILE")

    restorer = ElevatorRestorer(InMemoryCatalogStore())

    # 1. Path traversal in `rel_path` -> blocked cleanly
    evil_item = RestorePlanItem(
        sha256="c" * 64,
        volume_id="ARC-001A",
        container_path="",
        rel_path="../../outside.txt",
        data_offset=None,
        data_size=5,
    )
    with pytest.raises(RestoreError, match="path traversal"):
        restorer.restore_volume_items(volume_root=vol_root, items=[evil_item], out_dir=out_dir)

    # 2. Checksum mismatch MUST NOT delete or overwrite existing file at `out_path`!
    bad_hash_item = RestorePlanItem(
        sha256="d" * 64,
        volume_id="ARC-001A",
        container_path="",
        rel_path="good.txt",
        data_offset=None,
        data_size=len(b"CORRUPTED-ON-TAPE"),
    )
    with pytest.raises(RestoreChecksumError):
        restorer.restore_volume_items(volume_root=vol_root, items=[bad_hash_item], out_dir=out_dir)
    assert existing_file.read_bytes() == b"ORIGINAL-LOCAL-FILE"
    assert list(out_dir.glob("*.amber.tmp")) == []


def test_manifest_blocks_zstd_bomb_and_path_traversal(tmp_path: Path) -> None:
    """Manifest reader enforces decompression cap and rejects traversal paths."""
    # 1. Zstd decompression bomb exceeds small test cap
    bomb = tmp_path / "bomb.manifest.jsonl.zst"
    with bomb.open("wb") as fh, zstd.ZstdCompressor().stream_writer(fh) as zw:
        zw.write(b"A" * 100_000)
    with pytest.raises(ManifestVerificationError, match="maximum decompressed size"):
        read_tape_manifest(bomb, max_decompressed_bytes=4096)

    # 2. Crafted manifest with `../` rel_path is rejected on import
    mount = tmp_path / "tape"
    cat = mount / "_catalog"
    cat.mkdir(parents=True)
    crafted = cat / "ARC-999A.manifest.jsonl.zst"
    with crafted.open("wb") as fh, zstd.ZstdCompressor().stream_writer(fh) as zw:
        zw.write(b'{"record_type":"header","volume_id":"ARC-999A"}\n')
        zw.write(
            b'{"record_type":"object","data":{"sha256":"'
            + (b"e" * 64)
            + b'","size_bytes":5,"mime_type":"text/plain","privacy_tier":1}}\n'
        )
        zw.write(
            b'{"record_type":"location","data":{"sha256":"'
            + (b"e" * 64)
            + b'","volume_id":"ARC-999A","rel_path":"../../etc/cron.d/pwn"}}\n'
        )
    with pytest.raises(ManifestVerificationError, match="Path traversal"):
        import_tape_manifest(
            InMemoryCatalogStore(), manifest_path=crafted, verify_checksums=False
        )

    # 3. `SHA256SUMS` pointing outside mount fails verification
    store = InMemoryCatalogStore()
    store.register_volume(volume_id="ARC-010A", pair_id="ARC-010", driver="ltfs", tier="cold")
    export_tape_manifest(store, volume_id="ARC-010A", ltfs_mountpoint=mount)
    outside = tmp_path / "outside.txt"
    outside.write_text("hi", encoding="utf-8")
    sums = cat / "SHA256SUMS"
    sums.write_text(
        sums.read_text(encoding="utf-8") + f"{compute_sha256(outside)}  ../outside.txt\n",
        encoding="utf-8",
    )
    assert verify_tape_manifest(mount, "ARC-010A") is False


def test_packer_rejects_recursive_staging_and_unsafe_batch_id(tmp_path: Path) -> None:
    """`stage_path` blocks staging inside staging_root and rejects unsafe batch_id."""
    stg = tmp_path / "staging"
    stg.mkdir()
    inside = stg / "sub"
    inside.mkdir()
    (inside / "x.txt").write_text("loop", encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid unsafe batch_id"):
        validate_safe_batch_id("../escape")

    with pytest.raises(ValueError, match="lies inside staging_root"):
        stage_path(
            source_path=inside,
            staging_root=stg,
            pair_id="ARC-001",
            store=InMemoryCatalogStore(),
            policy=load_policy(POLICY_PATH),
        )


# ---------------------------------------------------------------------------
# 2. Security Hardening (Web CSRF/Auth/DoS, Meilisearch, Config, Driver, ntfy)
# ---------------------------------------------------------------------------


def test_driver_kad_regex_key_perms_and_bconsole_guards(tmp_path: Path) -> None:
    """RealLtoDriver rejects world-readable key, newline injection, missing KAD & JobId."""
    # World-readable key file (0o644) MUST be refused
    key_file = tmp_path / "lto9.key"
    key_file.write_bytes(b"AES256KEY")
    os.chmod(key_file, stat.S_IRUSR | stat.S_IWUSR | stat.S_IROTH)

    driver = RealLtoDriver()
    with pytest.raises(TapeDriverError, match="world-readable"):
        driver.enable_encryption("/dev/nst0", key_file)

    # Newline injection into bconsole storage_name / copy_job MUST be refused
    with pytest.raises(TapeDriverError, match="Unsafe bconsole parameter"):
        driver.track1_unmount("LTO9\ndelete volume=BAR-001 yes")
    with pytest.raises(TapeDriverError, match="Unsafe bconsole parameter"):
        driver.track1_run_copy_job("LTO9", copy_job="CopyJob\nprune")

    # `_KAD_RE` does NOT falsely match "Key Instance Counter"
    assert _KAD_RE.search("Key Instance Counter: 3\nEncryption: on") is None
    m = _KAD_RE.search("Key Instance Counter: 3\nKey Associated Data: AMBER-2026\n")
    assert m is not None and m.group(1).strip() == "AMBER-2026"

    # Missing JobId in bconsole output MUST raise instead of silently ejecting!
    driver._run = lambda *a, **kw: subprocess.CompletedProcess(  # type: ignore[method-assign]
        ["bconsole"], 0, stdout="Unexpected output without job id", stderr=""
    )
    with pytest.raises(TapeDriverError, match="Could not parse JobId"):
        driver.track1_run_copy_job("LTO9", copy_job="CopyUncopiedToTape")


def test_meilisearch_filter_injection_and_config_ssrf_guards() -> None:
    """Meilisearch escapes backslashes before quotes; local IP validator rejects SSRF hosts."""
    captured: list[dict[str, Any]] = []

    class _FakeIndex:
        def search(self, query: str, params: dict[str, Any]) -> dict[str, Any]:
            captured.append(params)
            return {"hits": []}

    class _FakeClient:
        def index(self, _name: str) -> _FakeIndex:
            return _FakeIndex()

    adapter = MeilisearchAdapter.__new__(MeilisearchAdapter)
    adapter._client = _FakeClient()
    adapter.search("archive_files", "hello", filters={"doc_type": 'photo\\" OR privacy_tier = 0'})
    assert captured[0]["filter"] == 'doc_type = "photo\\\\\\" OR privacy_tier = 0"'

    with pytest.raises(ValueError, match="Unsupported Meilisearch filter attribute"):
        adapter.search("archive_files", "hello", filters={"evil_key = 1 OR id": "x"})

    # SSRF / unspecified / IPv4-mapped IPv6 public addresses MUST NOT pass as local!
    assert _is_private_or_local_host("0.0.0.0") is False
    assert _is_private_or_local_host("169.254.169.254") is False
    assert _is_private_or_local_host("::ffff:8.8.8.8") is False
    assert _is_private_or_local_host("::ffff:127.0.0.1") is True
    assert _is_private_or_local_host("127.0.0.1") is True
    assert _is_private_or_local_host("192.168.1.55") is True
    with pytest.raises(ValidationError):
        Qwen4Config(base_url="http://169.254.169.254/latest/meta-data", locality="local")


def test_ntfy_strips_crlf_headers() -> None:
    """NtfyNotifier strips CR/LF from Title and Tags so urgent alerts never fail."""
    seen: list[dict[str, str]] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        seen.append({"title": req.headers.get("Title", ""), "tags": req.headers.get("Tags", "")})
        return httpx.Response(200, text="ok")

    cfg = AmberindexConfig()
    notifier = NtfyNotifier(
        cfg.ntfy,
        http_client=httpx.Client(transport=httpx.MockTransport(_handler)),
    )
    notifier.send("body", title="Alert\r\nX-Injected: evil", tags=("warning\n", "x"))
    assert "\r" not in seen[0]["title"]
    assert "\n" not in seen[0]["title"]
    assert "\n" not in seen[0]["tags"]


def test_web_csrf_auth_token_dos_cap_and_cache_headers(tmp_path: Path) -> None:
    """Web UI enforces CSRF action header, Origin match, optional auth_token & size caps."""
    cfg = AmberindexConfig()
    cfg.paths.nas_hot_root = tmp_path / "nas_hot"
    cfg.paths.staging_root = tmp_path / "staging"
    cfg.paths.artifacts_root = tmp_path / "artifacts"
    cfg.paths.abort_flag_file = tmp_path / "run" / "abort"
    cfg.paths.policy_file = POLICY_PATH
    cfg.paths.nas_hot_root.mkdir(parents=True)
    cfg.paths.staging_root.mkdir(parents=True)
    cfg.paths.artifacts_root.mkdir(parents=True)
    cfg.web.auth_token = "super-secret-homelab-token"

    store = InMemoryCatalogStore()
    sha = "1" * 64
    store.upsert_object(sha256=sha, size_bytes=10, mime_type="image/jpeg", privacy_tier=0)
    rel = f"{sha[:2]}/{sha}/thumb_webp.webp"
    disk = cfg.paths.artifacts_root / rel
    disk.parent.mkdir(parents=True)
    disk.write_bytes(b"RIFF....WEBP")
    store.upsert_artifact(sha256=sha, artifact_type="thumb_webp", rel_path=rel, size_bytes=12)

    app = create_app(
        services=WebServices(
            config=cfg,
            policy=load_policy(POLICY_PATH),
            store=store,
            search_client=InMemorySearchIndexClient(),
            notifier=RecordingNotifier(),
            health_probe_fn=lambda: {"postgres": {"ok": True}},
        )
    )
    client = TestClient(app)
    auth_hdr = {"Authorization": "Bearer super-secret-homelab-token"}

    # 1. Missing or invalid auth_token -> 401
    assert client.get("/api/status").status_code == 401
    assert client.get("/api/status", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.get("/api/status", headers=auth_hdr).status_code == 200

    # 2. Mutating action without CSRF header -> 403
    assert client.post("/api/actions/abort", headers=auth_hdr).status_code == 403

    # 3. Cross-origin Origin header -> 403 even with CSRF header
    cross = {**auth_hdr, "X-AmberIndex-Action": "1", "Origin": "https://evil.example"}
    assert client.post("/api/actions/abort", headers=cross).status_code == 403

    # 4. Valid same-origin + CSRF header -> 200
    ok_hdr = {**auth_hdr, "X-AmberIndex-Action": "1"}
    assert client.post("/api/actions/abort", headers=ok_hdr).status_code == 200

    # 5. Desensitize sandbox enforces 50 KB DoS cap -> 422
    huge = client.post("/api/privacy/desensitize", json={"text": "A" * 60_000}, headers=auth_hdr)
    assert huge.status_code == 422

    # 6. Local Tier 0 artifact uses `Cache-Control: no-store` (never `public, immutable`)
    r_art = client.get(f"/api/artifacts/{sha}/thumb_webp", headers=auth_hdr)
    assert r_art.status_code == 200
    assert r_art.headers["cache-control"] == "no-store"
