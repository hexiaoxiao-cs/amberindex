"""Milestone 2 tests: incremental stat_cache scanner, rename/move zero-recompute & versioning."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path

import pytest

from amberindex.catalog import InMemoryCatalogStore
from amberindex.policy import PrivacyTier, load_policy
from amberindex.scanner import Scanner, compute_sha256

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "deploy" / "config" / "policy.example.yaml"


@pytest.fixture
def policy():
    return load_policy(POLICY_PATH)


def test_rename_and_move_zero_recompute(tmp_path: Path, policy) -> None:
    """Renaming/moving a file creates zero duplicate objects and zero Stage 1/2 re-enqueues."""
    nas_hot = tmp_path / "nas_hot"
    (nas_hot / "photos" / "2026").mkdir(parents=True)
    original = nas_hot / "photos" / "2026" / "sunset.jpg"
    original.write_bytes(b"\xff\xd8\xff\xe0FAKE-JPEG-DATA-FOR-TEST")
    expected_sha = compute_sha256(original)

    store = InMemoryCatalogStore()
    scanner = Scanner(store, policy)

    # First scan: hashes file, creates 1 object, enqueues Stage 1 jobs
    stats1 = scanner.scan_volume(volume_id="NAS-HOT", root_dir=nas_hot, tier="hot")
    assert stats1.scanned_files == 1
    assert stats1.hashed_files == 1
    assert stats1.new_objects == 1
    assert stats1.enqueued_stage1_jobs == 3  # exiftool, tika, proxy
    assert len(store.list_objects()) == 1

    stage1_jobs_before = [j for j in store.list_jobs(sha256=expected_sha, stage=1)]
    assert len(stage1_jobs_before) == 3

    # Re-scan unchanged directory: 100% stat_cache hit, 0 hashes
    stats_cached = scanner.scan_volume(volume_id="NAS-HOT", root_dir=nas_hot, tier="hot")
    assert stats_cached.cache_hits == 1
    assert stats_cached.hashed_files == 0

    # Rename / move file to a new directory
    moved = nas_hot / "photos" / "favorites" / "kyoto_sunset.jpg"
    moved.parent.mkdir(parents=True)
    original.rename(moved)

    stats2 = scanner.scan_volume(volume_id="NAS-HOT", root_dir=nas_hot, tier="hot")
    assert stats2.scanned_files == 1
    assert stats2.new_objects == 0
    assert stats2.reused_objects == 1
    assert stats2.enqueued_stage1_jobs == 0
    assert stats2.vanished_files == 1

    # Still exactly 1 object and ZERO new Stage 1/2 jobs!
    assert len(store.list_objects()) == 1
    assert len(store.list_jobs(sha256=expected_sha, stage=1)) == 3
    assert len(store.list_jobs(sha256=expected_sha, stage=2)) == 0

    # Active location points to moved path; old path marked deleted
    all_locs = store.list_locations_for_sha256(expected_sha, active_only=False)
    by_path = {loc["rel_path"]: loc["state"] for loc in all_locs}
    assert by_path["photos/favorites/kyoto_sunset.jpg"] == "active"
    assert by_path["photos/2026/sunset.jpg"] == "deleted"


def test_file_modification_creates_new_sha256_and_preserves_cold_tape_location(
    tmp_path: Path, policy
) -> None:
    """Modifying a hot file creates a new sha256 while preserving old cold tape copies intact."""
    nas_hot = tmp_path / "nas_hot"
    (nas_hot / "notes").mkdir(parents=True)
    doc = nas_hot / "notes" / "journal.md"
    doc.write_text("Version 1 content", encoding="utf-8")
    v1_sha = compute_sha256(doc)

    store = InMemoryCatalogStore()
    scanner = Scanner(store, policy)
    scanner.scan_volume(volume_id="NAS-HOT", root_dir=nas_hot, tier="hot")

    # Simulate Version 1 already archived & verified on cold LTO-9 tape ARC-001A
    store.register_volume(
        volume_id="ARC-001A",
        pair_id="ARC-001",
        driver="ltfs",
        tier="cold",
        status="open",
    )
    store.upsert_location(
        sha256=v1_sha,
        volume_id="ARC-001A",
        container_path="batches/BATCH-20261219-001/bundle_001.tar",
        rel_path="notes/journal.md",
        data_offset=1024,
        data_size=len(b"Version 1 content"),
        verified_at=datetime.now(UTC),
        state="active",
    )

    # Modify the file on NAS-HOT (ensure size and mtime change)
    doc.write_text("Version 2 expanded content with new facts", encoding="utf-8")
    st = doc.stat()
    os.utime(doc, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))
    v2_sha = compute_sha256(doc)
    assert v2_sha != v1_sha

    stats = scanner.scan_volume(volume_id="NAS-HOT", root_dir=nas_hot, tier="hot")
    assert stats.modified_files == 1
    assert stats.new_objects == 1
    assert stats.enqueued_stage1_jobs == 3

    # Both versions exist as distinct objects
    assert store.get_object(v1_sha) is not None
    assert store.get_object(v2_sha) is not None

    # Old v1 cold tape location is STILL active and untouched!
    v1_active = store.list_locations_for_sha256(v1_sha, active_only=True)
    assert [loc["volume_id"] for loc in v1_active] == ["ARC-001A"]

    # New v2 location is active on NAS-HOT and has fresh Stage 1 jobs
    v2_active = store.list_locations_for_sha256(v2_sha, active_only=True)
    assert [loc["volume_id"] for loc in v2_active] == ["NAS-HOT"]
    assert len(store.list_jobs(sha256=v2_sha, stage=1)) == 3


def test_tier0_file_enqueues_zero_extraction_jobs_and_downgrade_purges_artifacts(
    tmp_path: Path, policy
) -> None:
    """Tier 0 never enqueues Stage 1/2; duplicating a Tier 2 file into Tier 0 purges artifacts."""
    nas_hot = tmp_path / "nas_hot"
    artifacts_root = tmp_path / "artifacts"
    (nas_hot / "tax" / "2026").mkdir(parents=True)
    (nas_hot / "photos").mkdir(parents=True)

    tax_file = nas_hot / "tax" / "2026" / "w2.pdf"
    tax_file.write_bytes(b"%PDF-1.7 confidential tax form")
    tax_sha = compute_sha256(tax_file)

    photo_file = nas_hot / "photos" / "scan.jpg"
    photo_file.write_bytes(b"\xff\xd8\xff\xe0PHOTO-CONTENT")
    photo_sha = compute_sha256(photo_file)

    store = InMemoryCatalogStore()
    scanner = Scanner(store, policy, artifacts_root=artifacts_root)
    scanner.scan_volume(volume_id="NAS-HOT", root_dir=nas_hot, tier="hot")

    # Tax file is Tier 0 and has ZERO Stage 1/2 jobs
    assert store.get_object(tax_sha)["privacy_tier"] == int(PrivacyTier.TIER0_BLACKLIST)
    assert store.list_jobs(sha256=tax_sha, stage=1) == []
    assert store.list_jobs(sha256=tax_sha, stage=2) == []

    # Pretend photo_sha already had proxy artifact + enrichment + embedding generated
    artifact_rel = f"{photo_sha[:2]}/{photo_sha}/thumb_webp.webp"
    artifact_disk = artifacts_root / artifact_rel
    artifact_disk.parent.mkdir(parents=True)
    artifact_disk.write_bytes(b"RIFF....WEBP")
    store.upsert_artifact(
        sha256=photo_sha,
        artifact_type="thumb_webp",
        rel_path=artifact_rel,
        size_bytes=12,
    )
    store.upsert_enrichment(
        sha256=photo_sha,
        plugin_name="qwen4_understand",
        plugin_version=1,
        payload={"summary": "photo"},
    )
    store.upsert_embedding(sha256=photo_sha, model_id="qwen4-embed", embedding=[0.1, 0.2])

    # Now same bytes appear inside `photos/passport/` -> MUST downgrade to Tier 0 and purge!
    (nas_hot / "photos" / "passport").mkdir(parents=True)
    (nas_hot / "photos" / "passport" / "scan.jpg").write_bytes(b"\xff\xd8\xff\xe0PHOTO-CONTENT")

    stats = scanner.scan_volume(volume_id="NAS-HOT", root_dir=nas_hot, tier="hot")
    assert stats.tier0_downgrades == 1
    assert store.get_object(photo_sha)["privacy_tier"] == int(PrivacyTier.TIER0_BLACKLIST)
    assert store.list_artifacts(photo_sha) == []
    assert store.list_enrichments(photo_sha) == []
    assert store.list_embeddings(photo_sha) == []
    assert not artifact_disk.exists()


def test_scanner_refuses_cold_ltfs_volume(tmp_path: Path, policy) -> None:
    """Invariant 2: Scanner must reject cold/LTFS tape volumes."""
    store = InMemoryCatalogStore()
    store.register_volume(volume_id="ARC-001A", driver="ltfs", tier="cold", status="open")
    scanner = Scanner(store, policy)

    with pytest.raises(ValueError, match="Invariant 2"):
        scanner.scan_volume(volume_id="ARC-001A", root_dir=tmp_path, tier="cold")
    with pytest.raises(ValueError, match="Invariant 2"):
        scanner.scan_volume(volume_id="ARC-001A", root_dir=tmp_path, tier="hot")


def test_scanner_skips_os_nas_junk_and_scopes_include_top_dirs(tmp_path: Path, policy) -> None:
    """Scanner skips .DS_Store/.smbdelete*/@eaDir/#recycle and preserves sibling subdirs."""
    nas = tmp_path / "nas_hot"
    (nas / "scanner" / "@eaDir").mkdir(parents=True)
    (nas / "scanner" / "#recycle").mkdir(parents=True)
    (nas / "photos").mkdir(parents=True)

    real_pdf = nas / "scanner" / "doc.pdf"
    real_pdf.write_bytes(b"%PDF-1.7 real-scan")
    (nas / "scanner" / ".DS_Store").write_bytes(b"junk")
    (nas / "scanner" / ".smbdeleteAAA12c").write_bytes(b"junk")
    (nas / "scanner" / "._doc.pdf").write_bytes(b"junk")
    (nas / "scanner" / "@eaDir" / "SYNOFILE_THUMB_S.jpg").write_bytes(b"junk")
    (nas / "scanner" / "#recycle" / "deleted.pdf").write_bytes(b"junk")
    (nas / "photos" / ".stfolder").mkdir(parents=True)
    (nas / "photos" / ".stfolder" / "marker").write_bytes(b"junk")
    (nas / "photos" / ".stfolder.removed-20230514").mkdir(parents=True)
    (nas / "photos" / ".stfolder.removed-20230514" / "old").write_bytes(b"junk")
    (nas / "photos" / ".stversions").mkdir(parents=True)
    (nas / "photos" / ".stversions" / "old.jpg").write_bytes(b"junk")
    (nas / "photos" / ".stignore").write_bytes(b"*.tmp\n")
    (nas / "photos" / ".sync-conflict-20250413-185236.DS_Store").write_bytes(b"junk")

    real_photo = nas / "photos" / "sunset.jpg"
    real_photo.write_bytes(b"\xff\xd8\xff\xe0photo-bytes")

    store = InMemoryCatalogStore()
    scanner = Scanner(store, policy)

    # 1. Scan only `scanner` subdir
    s1 = scanner.scan_volume(
        volume_id="NAS-HOT", root_dir=nas, tier="hot", include_top_dirs=["scanner"]
    )
    assert s1.scanned_files == 1
    assert s1.new_objects == 1
    locs_after_s1 = store.list_locations_for_volume("NAS-HOT", active_only=True)
    assert [loc["rel_path"] for loc in locs_after_s1] == ["scanner/doc.pdf"]

    # 2. Now scan only `photos` subdir -> `scanner/doc.pdf` MUST NOT be marked deleted!
    s2 = scanner.scan_volume(
        volume_id="NAS-HOT", root_dir=nas, tier="hot", include_top_dirs=["photos"]
    )
    assert s2.scanned_files == 1
    assert s2.vanished_files == 0
    active_paths = sorted(
        loc["rel_path"] for loc in store.list_locations_for_volume("NAS-HOT", active_only=True)
    )
    assert active_paths == ["photos/sunset.jpg", "scanner/doc.pdf"]


def test_scanner_normalizes_unsigned_64bit_smb_inodes_and_extreme_mtime() -> None:
    """SMB3 unsigned 64-bit `serverino` and out-of-range `mtime_ns` stay within signed BIGINT."""
    from amberindex.scanner import normalize_stat_int64

    min64 = -(1 << 63)
    max64 = (1 << 63) - 1

    # Normal values unchanged
    assert normalize_stat_int64(1923) == 1923
    assert normalize_stat_int64(max64) == max64
    assert normalize_stat_int64(min64) == min64

    # Unsigned 64-bit SMB3 inodes map bijectively into negative int64 without collision
    u1 = (1 << 63) + 42
    u2 = (1 << 64) - 1
    assert min64 <= normalize_stat_int64(u1) < 0
    assert normalize_stat_int64(u2) == -1
    assert normalize_stat_int64(u1) != normalize_stat_int64(u2)

    # Corrupt SMB/Windows epoch mtime_ns (e.g. year 1601 or year 5000) clamps safely into BIGINT
    assert normalize_stat_int64(-(1 << 65)) == min64
    assert normalize_stat_int64(10**20) == max64


def test_scanner_skips_oversized_files_without_marking_vanished(tmp_path: Path, policy) -> None:
    """`max_file_bytes` skips multi-TB disk images cleanly while indexing normal files."""
    nas = tmp_path / "nas_hot"
    (nas / "drive").mkdir(parents=True)
    small = nas / "drive" / "doc.txt"
    small.write_bytes(b"hello world")
    huge = nas / "drive" / "disk.tibx"
    huge.write_bytes(b"X" * 2048)

    store = InMemoryCatalogStore()
    scanner = Scanner(store, policy)
    s1 = scanner.scan_volume(
        volume_id="NAS-HOT",
        root_dir=nas,
        tier="hot",
        include_top_dirs=["drive"],
        max_file_bytes=1024,
    )
    assert s1.scanned_files == 1
    assert s1.skipped_oversized == 1
    assert [loc["rel_path"] for loc in store.list_locations_for_volume("NAS-HOT")] == [
        "drive/doc.txt"
    ]


def test_scanner_detects_camera_raw_and_modern_image_mimes() -> None:
    """Camera RAW (.arw/.cr3/.dng/.nef) & HEIC/AVIF map to image/* even without /etc/mime.types."""
    from amberindex.scanner import _detect_mime_from_name_and_head

    assert _detect_mime_from_name_and_head("DSC03251.ARW", b"") == "image/x-sony-arw"
    assert _detect_mime_from_name_and_head("IMG_0001.CR3", b"") == "image/x-canon-cr3"
    assert _detect_mime_from_name_and_head("shot.dng", b"") == "image/x-adobe-dng"
    assert _detect_mime_from_name_and_head("photo.HEIC", b"") == "image/heic"
    assert _detect_mime_from_name_and_head("photo.avif", b"") == "image/avif"


def test_select_stage1_plugins_skips_unsupported_mime_prefixes(policy) -> None:
    """Scanner must not flood Stage 1 job queue for unsupported MIME types like .nii.gz."""
    from amberindex.plugins import build_default_registry
    from amberindex.scanner import select_stage1_plugins_for_object

    reg = build_default_registry(discover_entry_points=False)
    gzip_plugins = select_stage1_plugins_for_object(
        policy,
        privacy_tier=PrivacyTier.TIER1_METADATA_ONLY,
        size_bytes=1024,
        mime_type="application/gzip",
        registry=reg,
    )
    assert gzip_plugins == []

    jpeg_plugins = select_stage1_plugins_for_object(
        policy,
        privacy_tier=PrivacyTier.TIER2_AI_ALLOWED,
        size_bytes=1024,
        mime_type="image/jpeg",
        registry=reg,
    )
    assert "exiftool" in jpeg_plugins
    assert "proxy" in jpeg_plugins
    assert "tika" not in jpeg_plugins
