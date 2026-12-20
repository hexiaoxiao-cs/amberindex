"""Regression tests enforcing strictly read-only storage backends & full security hardening."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient
from pydantic import ValidationError

from amberindex.catalog import InMemoryCatalogStore
from amberindex.config import AmberindexConfig, ImmichConfig, PathsConfig
from amberindex.immich import ImmichBackupManager
from amberindex.notify import RecordingNotifier
from amberindex.packer import stage_path
from amberindex.policy import load_policy
from amberindex.projector import InMemorySearchIndexClient
from amberindex.scanner import Scanner, compute_sha256
from amberindex.storage_guard import (
    ReadOnlyStorageViolation,
    assert_not_readonly_storage,
    collect_readonly_storage_roots,
)
from amberindex.tape.driver import DiskUsage
from amberindex.tape.restore import ElevatorRestorer, RestoreError
from amberindex.tape.watermark import EvictionEngine
from amberindex.targets import VOLUME_MARKER_FILENAME, RemovableDiskTarget
from amberindex.web.app import WebServices, create_app

EXAMPLE_POLICY = Path(__file__).resolve().parents[1] / "deploy" / "config" / "policy.example.yaml"
REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_isolated_config(tmp_path: Path) -> AmberindexConfig:
    return AmberindexConfig(
        paths=PathsConfig(
            nas_hot_root=tmp_path / "nas_hot",
            staging_root=tmp_path / "staging",
            artifacts_root=tmp_path / "artifacts",
            ltfs_mountpoint=tmp_path / "ltfs",
            bacula_backup_root=tmp_path / "bacula",
            readonly_storage_roots=[tmp_path / "extra_nas"],
            abort_flag_file=tmp_path / "run" / "abort",
            drive_lock_file=tmp_path / "run" / "lto9.lock",
            circuit_breaker_flag_file=tmp_path / "run" / "paused",
        ),
        immich=ImmichConfig(
            enabled=True,
            upload_location=tmp_path / "immich",
            database_dsn="postgresql://immich:supersecret@127.0.0.1:5432/immich",
        ),
    )


def test_config_rejects_any_overlap_between_writable_paths_and_readonly_storage(
    tmp_path: Path,
) -> None:
    """Writable paths MUST never equal, nest inside, or contain any read-only storage backend."""
    # 1. staging_root == nas_hot_root
    with pytest.raises(ValidationError, match="Unsafe path overlap"):
        AmberindexConfig(
            paths=PathsConfig(
                nas_hot_root=tmp_path / "nas",
                staging_root=tmp_path / "nas",
                artifacts_root=tmp_path / "artifacts",
            )
        )

    # 2. staging_root nested inside nas_hot_root
    with pytest.raises(ValidationError, match="Unsafe path overlap"):
        AmberindexConfig(
            paths=PathsConfig(
                nas_hot_root=tmp_path / "nas",
                staging_root=tmp_path / "nas" / "_staging",
                artifacts_root=tmp_path / "artifacts",
            )
        )

    # 3. artifacts_root nested inside Immich upload_location
    with pytest.raises(ValidationError, match="Unsafe path overlap"):
        AmberindexConfig(
            paths=PathsConfig(
                nas_hot_root=tmp_path / "nas_hot",
                staging_root=tmp_path / "staging",
                artifacts_root=tmp_path / "immich" / "thumbs_amber",
            ),
            immich=ImmichConfig(upload_location=tmp_path / "immich"),
        )

    # 4. ltfs_mountpoint overlapping extra readonly_storage_roots
    with pytest.raises(ValidationError, match="Unsafe path overlap"):
        AmberindexConfig(
            paths=PathsConfig(
                nas_hot_root=tmp_path / "nas_hot",
                staging_root=tmp_path / "staging",
                artifacts_root=tmp_path / "artifacts",
                ltfs_mountpoint=tmp_path / "truenas" / "ltfs",
                readonly_storage_roots=[tmp_path / "truenas"],
            )
        )

    # 5. Symlink pointing into read-only storage backend
    ro_nas = tmp_path / "real_nas"
    ro_nas.mkdir()
    sneaky_link = tmp_path / "sneaky_staging"
    sneaky_link.symlink_to(ro_nas)
    with pytest.raises(ReadOnlyStorageViolation):
        assert_not_readonly_storage(
            sneaky_link, readonly_roots=[("NAS-HOT", ro_nas)], operation="write"
        )


def test_scanner_packer_and_immich_work_strictly_readonly_on_0555_storage(
    tmp_path: Path,
) -> None:
    """AmberIndex scans & stages chmod-0555/0444 storage backends without writing anything."""
    cfg = _make_isolated_config(tmp_path)
    policy = load_policy(EXAMPLE_POLICY)
    store = InMemoryCatalogStore()
    notifier = RecordingNotifier()

    # Populate NAS-HOT & Immich, then lock both to OS read-only (0555 dirs / 0444 files)
    nas_note = cfg.paths.nas_hot_root / "notes" / "immutable.md"
    nas_note.parent.mkdir(parents=True)
    nas_note.write_text("do not modify", encoding="utf-8")

    immich_photo = cfg.immich.upload_location / "library" / "u1" / "pic.jpg"
    immich_db = cfg.immich.upload_location / "backups" / "immich-db-backup-20261220.sql.gz"
    immich_photo.parent.mkdir(parents=True)
    immich_db.parent.mkdir(parents=True)
    immich_photo.write_bytes(b"\xff\xd8\xff\xe0" + b"J" * 64)
    immich_db.write_bytes(b"\x1f\x8b" + b"D" * 32)

    ro_dirs = [
        cfg.paths.nas_hot_root,
        nas_note.parent,
        cfg.immich.upload_location,
        cfg.immich.upload_location / "library",
        immich_photo.parent,
        immich_db.parent,
    ]
    ro_files = [nas_note, immich_photo, immich_db]
    for f in ro_files:
        os.chmod(f, 0o444)
    for d in reversed(ro_dirs):
        os.chmod(d, 0o555)

    try:
        scanner = Scanner(
            store,
            policy,
            artifacts_root=cfg.paths.artifacts_root,
            readonly_roots=collect_readonly_storage_roots(cfg),
        )
        scan_stats = scanner.scan_volume(
            volume_id="NAS-HOT", root_dir=cfg.paths.nas_hot_root, tier="hot"
        )
        assert scan_stats.scanned_files == 1

        stg_res = stage_path(
            source_path=cfg.paths.nas_hot_root,
            staging_root=cfg.paths.staging_root,
            pair_id="ARC-001",
            store=store,
            policy=policy,
            rel_base=cfg.paths.nas_hot_root,
            readonly_roots=collect_readonly_storage_roots(cfg),
        )
        assert len(stg_res.bundles) == 1
        assert nas_note.read_text(encoding="utf-8") == "do not modify"

        mgr = ImmichBackupManager(store, cfg, policy, notifier)
        backup_res = mgr.stage_backup(pair_id="ARC-002")
        assert backup_res.inspection.included_files == 2

        # Staging inside a read-only source backend MUST be rejected
        with pytest.raises(ReadOnlyStorageViolation):
            stage_path(
                source_path=cfg.paths.nas_hot_root,
                staging_root=cfg.paths.nas_hot_root / "nested_staging",
                pair_id="ARC-001",
                store=store,
                policy=policy,
            )

        # Immich pg_dump into read-only Immich or NAS-HOT MUST be rejected
        with pytest.raises(ReadOnlyStorageViolation):
            mgr.take_pg_dump(cfg.immich.upload_location / "backups")
        with pytest.raises(ReadOnlyStorageViolation):
            mgr.take_pg_dump(cfg.paths.nas_hot_root / "dumps")
    finally:
        for d in ro_dirs:
            os.chmod(d, 0o755)
        for f in ro_files:
            os.chmod(f, 0o644)


def test_restore_and_removable_disk_and_eviction_block_readonly_backends(tmp_path: Path) -> None:
    """Restore, RemovableDiskTarget, and EvictionEngine never write/delete storage backends."""
    cfg = _make_isolated_config(tmp_path)
    store = InMemoryCatalogStore()
    notifier = RecordingNotifier()
    cfg.paths.nas_hot_root.mkdir(parents=True)
    cfg.immich.upload_location.mkdir(parents=True)
    cfg.paths.staging_root.mkdir(parents=True)

    # 1. RemovableDiskTarget refuses initializing NAS-HOT, Immich, or non-empty disks
    bad_disk_nas = RemovableDiskTarget(
        volume_id="DISK-BAD",
        pair_id="ARC-001",
        mountpoint=cfg.paths.nas_hot_root,
        store=store,
        config=cfg,
    )
    with pytest.raises(ReadOnlyStorageViolation):
        bad_disk_nas.init_volume()
    assert not (cfg.paths.nas_hot_root / VOLUME_MARKER_FILENAME).exists()

    non_empty_disk = tmp_path / "existing_user_drive"
    non_empty_disk.mkdir()
    (non_empty_disk / "important_family_video.mp4").write_bytes(b"precious")
    disk_non_empty = RemovableDiskTarget(
        volume_id="DISK-NE",
        pair_id="ARC-001",
        mountpoint=non_empty_disk,
        store=store,
        config=cfg,
        usage_provider=lambda _p: DiskUsage(10**12, 0, 10**12),
    )
    with pytest.raises(RuntimeError, match="non-empty mountpoint"):
        disk_non_empty.init_volume()
    assert not (non_empty_disk / VOLUME_MARKER_FILENAME).exists()

    # Flush refuses a disk whose marker is missing (wrong drive mounted)
    unmarked_disk = tmp_path / "wrong_disk"
    unmarked_disk.mkdir()
    store.register_volume(volume_id="DISK-UNMARKED", pair_id="ARC-001", driver="disk", tier="cold")
    disk_unmarked = RemovableDiskTarget(
        volume_id="DISK-UNMARKED",
        pair_id="ARC-001",
        mountpoint=unmarked_disk,
        store=store,
        config=cfg,
        usage_provider=lambda _p: DiskUsage(10**12, 0, 10**12),
    )
    with pytest.raises(RuntimeError, match="Missing .amberindex_volume.json"):
        disk_unmarked.flush_pending_batches(copy_slot="A")

    # 2. ElevatorRestorer refuses restoring into NAS-HOT, Immich, source volume_root, or a symlink
    src_vol = tmp_path / "cold_vol"
    src_vol.mkdir()
    src_file = src_vol / "doc.txt"
    src_file.write_text("archived bytes", encoding="utf-8")
    sha = compute_sha256(src_file)
    store.register_volume(volume_id="ARC-001A", pair_id="ARC-001", driver="ltfs", tier="cold")
    store.upsert_object(sha256=sha, size_bytes=14, mime_type="text/plain", privacy_tier=1)
    store.upsert_location(
        sha256=sha, volume_id="ARC-001A", rel_path="doc.txt", data_size=14, state="active"
    )
    restorer = ElevatorRestorer(store)
    items = restorer.plan_restore([sha], preferred_volume="ARC-001A")["ARC-001A"]
    ro_roots = collect_readonly_storage_roots(cfg)

    with pytest.raises(ReadOnlyStorageViolation):
        restorer.restore_volume_items(
            volume_root=src_vol,
            items=items,
            out_dir=cfg.paths.nas_hot_root,
            readonly_roots=ro_roots,
        )
    with pytest.raises(ReadOnlyStorageViolation):
        restorer.restore_volume_items(
            volume_root=src_vol, items=items, out_dir=src_vol, readonly_roots=ro_roots
        )

    out_with_symlink = tmp_path / "restore_out"
    out_with_symlink.mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("original", encoding="utf-8")
    (out_with_symlink / "doc.txt").symlink_to(victim)
    with pytest.raises(RestoreError, match="overwrite symlink"):
        restorer.restore_volume_items(
            volume_root=src_vol, items=items, out_dir=out_with_symlink, readonly_roots=ro_roots
        )
    assert victim.read_text(encoding="utf-8") == "original"

    # 3. EvictionEngine refuses symlink staging root pointing at NAS-HOT
    symlink_stg = tmp_path / "symlink_staging"
    symlink_stg.symlink_to(cfg.paths.nas_hot_root)
    cfg.paths.staging_root = symlink_stg
    with pytest.raises(ReadOnlyStorageViolation):
        EvictionEngine(store, cfg, notifier).evict_eligible_batches()


def test_web_security_headers_null_origin_readonly_mode_and_artifact_guards(
    tmp_path: Path,
) -> None:
    """Web UI enforces CSP/headers, Origin:null/Referer CSRF, read_only_mode, & artifact safety."""
    cfg = _make_isolated_config(tmp_path)
    cfg.paths.nas_hot_root.mkdir(parents=True)
    cfg.paths.staging_root.mkdir(parents=True)
    cfg.paths.artifacts_root.mkdir(parents=True)
    store = InMemoryCatalogStore()
    policy = load_policy(EXAMPLE_POLICY)

    # Plant an active HTML file disguised as an artifact to verify extension allowlist
    sha = "a" * 64
    store.upsert_object(sha256=sha, size_bytes=20, mime_type="text/plain", privacy_tier=2)
    bad_art_rel = f"{sha[:2]}/{sha}/evil.html"
    bad_art = cfg.paths.artifacts_root / bad_art_rel
    bad_art.parent.mkdir(parents=True, exist_ok=True)
    bad_art.write_text("<script>alert(1)</script>", encoding="utf-8")
    store.upsert_artifact(
        sha256=sha, artifact_type="thumb_webp", rel_path=bad_art_rel, size_bytes=25
    )

    services = WebServices(
        config=cfg,
        policy=policy,
        store=store,
        search_client=InMemorySearchIndexClient(),
        notifier=RecordingNotifier(),
        volume_roots={"NAS-HOT": cfg.paths.nas_hot_root, "STAGING": cfg.paths.staging_root},
        usage_provider=lambda _p: DiskUsage(10**11, 10**10, 9 * 10**10),
        health_probe_fn=lambda: {"postgres": {"ok": True}},
    )
    client = TestClient(create_app(services=services))

    # 1. Security headers present on HTML and API responses
    r_home = client.get("/")
    assert r_home.status_code == 200
    assert r_home.headers["x-content-type-options"] == "nosniff"
    assert r_home.headers["x-frame-options"] == "DENY"
    assert r_home.headers["referrer-policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in r_home.headers["content-security-policy"]

    # 2. Origin: null and cross-origin Referer blocked even with X-AmberIndex-Action: 1
    r_null = client.post(
        "/api/actions/evict",
        headers={"X-AmberIndex-Action": "1", "Origin": "null"},
    )
    assert r_null.status_code == 403

    r_ref = client.post(
        "/api/actions/evict",
        headers={"X-AmberIndex-Action": "1", "Referer": "https://evil.example/csrf"},
    )
    assert r_ref.status_code == 403

    # 3. Malformed sha256 / source_name / HTML artifact blocked
    assert client.get("/api/objects/not-a-sha256").status_code == 400
    assert client.get("/api/sources/../../etc/status").status_code in {400, 404}
    assert client.get(f"/api/artifacts/{sha}/thumb_webp").status_code == 403

    # 4. Web read_only_mode blocks all mutating actions while keeping reads available
    cfg.web.read_only_mode = True
    assert client.get("/api/status").status_code == 200
    assert client.get("/api/sources").status_code == 200
    assert (
        client.post("/api/actions/evict", headers={"X-AmberIndex-Action": "1"}).status_code == 403
    )
    assert (
        client.post("/api/actions/abort", headers={"X-AmberIndex-Action": "1"}).status_code == 403
    )


def test_docker_compose_and_systemd_enforce_os_level_readonly_storage_backends() -> None:
    """Verify Docker Compose mounts and systemd units enforce kernel-level read-only backends."""
    compose = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    svcs = compose["services"]

    for svc_name in ("worker-stage1", "web-ui"):
        vols = [str(v) for v in svcs[svc_name]["volumes"]]
        assert any(":/mnt/nas_hot:ro" in v for v in vols), f"{svc_name} must mount nas_hot :ro"
        assert any(":/mnt/immich:ro" in v for v in vols), f"{svc_name} must mount immich :ro"
        assert any(":/mnt/bacula_backup:ro" in v for v in vols), (
            f"{svc_name} must mount bacula_backup :ro"
        )
        assert "ALL" in svcs[svc_name].get("cap_drop", [])
        assert "no-new-privileges:true" in svcs[svc_name].get("security_opt", [])

    # Web UI defaults staging mount to :ro as well
    web_vols = [str(v) for v in svcs["web-ui"]["volumes"]]
    assert any(":/mnt/tape_staging:${STAGING_WEB_MODE:-ro}" in v for v in web_vols)

    # Systemd units enforce ProtectSystem=strict and ReadOnlyPaths on storage backends
    for unit_rel in (
        "deploy/systemd/amberindex-web.service",
        "deploy/systemd/amberindex-worker-stage1.service",
        "deploy/systemd/amberindex-worker-stage2-ai.service",
        "deploy/systemd/amberindex-projector.service",
        "deploy/lxc/systemd/apache-tika.service",
    ):
        text = (REPO_ROOT / unit_rel).read_text(encoding="utf-8")
        assert "ProtectSystem=strict" in text, f"{unit_rel} missing ProtectSystem=strict"
        assert "ReadOnlyPaths=" in text and "-/mnt/nas_hot" in text and "-/mnt/immich" in text

    for root_unit_rel in (
        "deploy/systemd/amberindex-tape-agent@.service",
        "deploy/systemd/amberindex-tape-watcher.service",
        "deploy/systemd/amberindex-watermark.service",
    ):
        text = (REPO_ROOT / root_unit_rel).read_text(encoding="utf-8")
        assert "ReadOnlyPaths=-/mnt/nas_hot -/mnt/immich -/mnt/bacula_backup" in text
