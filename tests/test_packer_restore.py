"""Milestone 2 tests: uncompressed .tar packer, O(1) seek restore, elevator sort & manifest."""

from __future__ import annotations

import inspect
from datetime import UTC, datetime
from pathlib import Path

import pytest

from amberindex.catalog import InMemoryCatalogStore
from amberindex.packer import TarPacker, stage_path
from amberindex.policy import load_policy
from amberindex.scanner import compute_sha256
from amberindex.tape import restore as restore_module
from amberindex.tape.manifest import (
    ManifestVerificationError,
    export_tape_manifest,
    import_tape_manifest,
    read_tape_manifest,
    verify_tape_manifest,
)
from amberindex.tape.restore import ElevatorRestorer, RestoreChecksumError

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "deploy" / "config" / "policy.example.yaml"


@pytest.fixture
def policy():
    return load_policy(POLICY_PATH)


def test_tar_packer_records_exact_offset_data_for_raw_seek_extraction(
    tmp_path: Path, policy
) -> None:
    """Packs mixed small files into uncompressed .tar and extracts via raw seek without tarfile."""
    # Ensure restore module does not even import tarfile
    assert "import tarfile" not in inspect.getsource(restore_module)

    src_dir = tmp_path / "src"
    (src_dir / "projects" / "alpha").mkdir(parents=True)
    (src_dir / "photos" / "2026").mkdir(parents=True)

    long_path = (
        "projects/alpha/"
        + ("very_deep_nested_segment/" * 6)
        + "pax_extended_header_file.txt"
    )
    payloads = {
        "projects/alpha/README.md": b"# Alpha Project\nCold archive test.\n",
        "projects/alpha/main.py": b"print('hello amberindex')\n" * 200,
        "photos/2026/a.bin": bytes(range(256)) * 50,
        "photos/2026/empty.txt": b"",
        long_path: b"PAX-LONG-PATH-PAYLOAD-VERIFIED-1234567890",
    }

    input_files: list[tuple[Path, str]] = []
    for rel, data in payloads.items():
        fpath = src_dir / rel
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_bytes(data)
        input_files.append((fpath, rel))

    out_dir = tmp_path / "packed"
    packer = TarPacker(policy, target_max_bytes=10 * 1024 * 1024)
    bundles = packer.pack_files(
        input_files,
        output_dir=out_dir,
        container_prefix="batches/BATCH-20261219-001",
    )
    assert len(bundles) == 1
    bundle = bundles[0]
    assert len(bundle.members) == len(payloads)
    assert "Alpha Project" in bundle.tree_summary

    # Extract EVERY member purely by raw file.seek(data_offset) + file.read(data_size)
    with bundle.bundle_abs_path.open("rb") as raw_tar:
        for member in bundle.members:
            raw_tar.seek(member.data_offset)
            extracted = raw_tar.read(member.data_size)
            assert extracted == payloads[member.rel_path]
            assert member.data_offset > 0


def test_elevator_sort_ordering_and_verified_o1_restore(tmp_path: Path, policy) -> None:
    """Verifies multi-bundle elevator sort order (container_path ASC, data_offset ASC) + SHA-256."""
    src_root = tmp_path / "dataset"
    src_root.mkdir()
    files_data: dict[str, bytes] = {}
    for idx in range(6):
        name = f"file_{idx:02d}.dat"
        content = f"PAYLOAD-{idx}-".encode() * 1500  # ~16-18 KiB each
        (src_root / name).write_bytes(content)
        files_data[f"dataset/{name}"] = content

    staging_root = tmp_path / "staging"
    store = InMemoryCatalogStore()

    # Force split into multiple uncompressed .tar bundles (~35 KiB max per bundle)
    staged = stage_path(
        source_path=src_root,
        staging_root=staging_root,
        pair_id="ARC-001",
        store=store,
        policy=policy,
        pack_small=True,
        small_file_threshold_bytes=1024 * 1024,
        tar_target_max_bytes=35 * 1024,
    )
    assert len(staged.bundles) >= 2

    # Register cold tape ARC-001A backed by staging_root layout for restore test
    store.register_volume(
        volume_id="ARC-001A",
        pair_id="ARC-001",
        driver="ltfs",
        tier="cold",
        status="open",
    )
    all_members = [m for b in staged.bundles for m in b.members]
    for m in all_members:
        store.upsert_location(
            sha256=m.sha256,
            volume_id="ARC-001A",
            container_path=m.container_path,
            rel_path=m.rel_path,
            data_offset=m.data_offset,
            data_size=m.data_size,
            batch_id=staged.batch_id,
            verified_at=datetime.now(UTC),
            state="active",
        )

    # Request restore in intentionally scrambled reverse order!
    scrambled_shas = [m.sha256 for m in reversed(all_members)]
    restorer = ElevatorRestorer(store)
    plan = restorer.plan_restore(scrambled_shas, preferred_volume="ARC-001A")

    assert list(plan.keys()) == ["ARC-001A"]
    planned_items = plan["ARC-001A"]
    assert len(planned_items) == len(all_members)

    # Verify strict single-pass elevator sort ordering
    sort_keys = [(item.container_path, item.data_offset) for item in planned_items]
    assert sort_keys == sorted(sort_keys)

    # Execute O(1) seek restore & verify SHA-256 + bytes
    restore_out = tmp_path / "restored"
    report = restorer.restore_volume_items(
        volume_root=staging_root,
        items=planned_items,
        out_dir=restore_out,
    )
    assert len(report.items) == len(all_members)
    assert all(r.verified for r in report.items)
    for res in report.items:
        assert compute_sha256(res.output_path) == res.sha256

    # Verify corrupted tape bytes trigger RestoreChecksumError & clean up bad output
    first_bundle = staged.bundles[0]
    first_member = first_bundle.members[0]
    with first_bundle.bundle_abs_path.open("r+b") as fh:
        fh.seek(first_member.data_offset)
        orig = fh.read(1)
        fh.seek(first_member.data_offset)
        fh.write(bytes([orig[0] ^ 0xFF]))

    bad_out = tmp_path / "bad_restore"
    with pytest.raises(RestoreChecksumError):
        restorer.restore_volume_items(
            volume_root=staging_root,
            items=[planned_items[0]],
            out_dir=bad_out,
        )
    assert not (bad_out / planned_items[0].rel_path).exists()


def test_manifest_export_and_self_healing_verification(tmp_path: Path, policy) -> None:
    """Exports /_catalog/<vol>.manifest.jsonl.zst + SHA256SUMS and excludes Tier 0 enrichments."""
    ltfs_mount = tmp_path / "mnt_ltfs"
    batch_file = ltfs_mount / "batches" / "BATCH-20261219-001" / "bundle_001.tar"
    batch_file.parent.mkdir(parents=True)
    batch_file.write_bytes(b"SIMULATED-TAR-BYTES")

    store = InMemoryCatalogStore()
    store.register_volume(volume_id="ARC-001A", pair_id="ARC-001", driver="ltfs", tier="cold")

    sha_ok = "1" * 64
    sha_t0 = "2" * 64
    store.upsert_object(sha256=sha_ok, size_bytes=100, mime_type="image/jpeg", privacy_tier=2)
    store.upsert_object(sha256=sha_t0, size_bytes=50, mime_type="application/pdf", privacy_tier=0)

    store.upsert_location(
        sha256=sha_ok,
        volume_id="ARC-001A",
        container_path="batches/BATCH-20261219-001/bundle_001.tar",
        rel_path="photos/a.jpg",
        data_offset=512,
        data_size=100,
        verified_at=datetime.now(UTC),
    )
    store.upsert_location(
        sha256=sha_t0,
        volume_id="ARC-001A",
        container_path="batches/BATCH-20261219-001/bundle_001.tar",
        rel_path="tax/2026/w2.pdf",
        data_offset=1024,
        data_size=50,
        verified_at=datetime.now(UTC),
    )
    store.upsert_enrichment(
        sha256=sha_ok,
        plugin_name="qwen4_understand",
        plugin_version=1,
        payload={"summary": "Mountain sunrise"},
    )
    # Force-inject a rogue enrichment on Tier 0 to confirm export filters it out too
    store.enrichments[(sha_t0, "tika", 1)] = {
        "sha256": sha_t0,
        "plugin_name": "tika",
        "plugin_version": 1,
        "model_id": None,
        "prompt_hash": None,
        "token_usage": None,
        "payload": {"text": "SHOULD NEVER EXPORT"},
        "extracted_at": datetime.now(UTC),
    }

    res = export_tape_manifest(store, volume_id="ARC-001A", ltfs_mountpoint=ltfs_mount)
    assert res.manifest_path == ltfs_mount / "_catalog" / "ARC-001A.manifest.jsonl.zst"
    assert res.sha256sums_path == ltfs_mount / "_catalog" / "SHA256SUMS"
    assert res.record_counts["objects"] == 2
    assert res.record_counts["locations"] == 2
    assert res.record_counts["enrichments"] == 1  # Tier 0 enrichment excluded!
    assert res.checksummed_files == 2  # manifest + bundle_001.tar

    assert verify_tape_manifest(ltfs_mount, "ARC-001A") is True
    records = read_tape_manifest(res.manifest_path)
    enrichment_shas = [r["data"]["sha256"] for r in records if r["record_type"] == "enrichment"]
    assert enrichment_shas == [sha_ok]

    # Tampering with bundle file MUST break SHA256SUMS verification
    batch_file.write_bytes(b"TAMPERED-TAR-BYTES!")
    assert verify_tape_manifest(ltfs_mount, "ARC-001A") is False


def test_self_healing_manifest_import_roundtrip_and_tamper_protection(
    tmp_path: Path, policy
) -> None:
    """Exports manifest, wipes DB completely, imports manifest, and restores files via O(1) seek."""
    src = tmp_path / "src_photos"
    src.mkdir()
    (src / "kyoto.jpg").write_bytes(b"\xff\xd8\xff\xe0KYOTO-SELF-HEALING-BYTES" * 100)
    (src / "notes.md").write_text("# Disaster Recovery Note\n", encoding="utf-8")

    ltfs_mount = tmp_path / "mnt_ltfs"
    store1 = InMemoryCatalogStore()
    staged = stage_path(
        source_path=src,
        staging_root=ltfs_mount,
        pair_id="ARC-010",
        store=store1,
        policy=policy,
        pack_small=True,
        stage1_plugins=(),
    )

    store1.register_volume(volume_id="ARC-010A", pair_id="ARC-010", driver="ltfs", tier="cold")
    now = datetime.now(UTC)
    member_shas: list[str] = []
    for loc in store1.list_locations_for_batch(staged.batch_id, volume_id="STAGING"):
        store1.upsert_location(
            sha256=loc["sha256"],
            volume_id="ARC-010A",
            container_path=loc["container_path"],
            rel_path=loc["rel_path"],
            data_offset=loc["data_offset"],
            data_size=loc["data_size"],
            batch_id=staged.batch_id,
            verified_at=now,
            state="active",
        )
        member_shas.append(str(loc["sha256"]))
    store1.upsert_enrichment(
        sha256=member_shas[0],
        plugin_name="qwen4_understand",
        plugin_version=1,
        payload={"doc_type": "photo", "summary": "Recovered Kyoto photo"},
    )

    export_tape_manifest(store1, volume_id="ARC-010A", ltfs_mountpoint=ltfs_mount)

    # Simulate total catalog loss: brand-new empty CatalogStore!
    fresh_store = InMemoryCatalogStore()
    imp = import_tape_manifest(fresh_store, ltfs_mountpoint=ltfs_mount)
    assert imp.volume_id == "ARC-010A"
    assert imp.checksums_verified is True
    assert imp.objects_imported == 2
    assert imp.locations_imported == 2
    assert imp.enrichments_imported == 1
    assert fresh_store.get_volume("ARC-010A")["pair_id"] == "ARC-010"

    # O(1) seek restore works immediately from the reconstructed catalog!
    restorer = ElevatorRestorer(fresh_store)
    plan = restorer.plan_restore(member_shas, preferred_volume="ARC-010A")
    restored_dir = tmp_path / "dr_restored"
    report = restorer.restore_volume_items(
        volume_root=ltfs_mount,
        items=plan["ARC-010A"],
        out_dir=restored_dir,
    )
    assert len(report.items) == 2
    assert all(item.verified for item in report.items)

    # Tampered batch tar MUST be rejected by `import_tape_manifest` when `verify_checksums=True`
    bundle_file = staged.bundles[0].bundle_abs_path
    bundle_file.write_bytes(b"CORRUPTED")
    with pytest.raises(ManifestVerificationError, match="SHA256SUMS"):
        import_tape_manifest(InMemoryCatalogStore(), ltfs_mountpoint=ltfs_mount)
