"""Tests for Protection Profiles, Blu-ray OpticalDiscTarget, RemoteNasTarget & perf tuning."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from amberindex.catalog import InMemoryCatalogStore
from amberindex.compliance import ComplianceEvaluator
from amberindex.config import AmberindexConfig, NtfyConfig, PathsConfig, RemoteNasConfig
from amberindex.notify import NtfyNotifier, RecordingNotifier
from amberindex.policy import load_policy
from amberindex.projector import InMemorySearchIndexClient, MeilisearchProjector
from amberindex.scanner import Scanner
from amberindex.storage_guard import ReadOnlyStorageViolation
from amberindex.tape.driver import DiskUsage
from amberindex.targets import OpticalDiscTarget, RemoteNasTarget
from amberindex.web.app import WebServices, create_app

EXAMPLE_POLICY = Path(__file__).resolve().parents[1] / "deploy" / "config" / "policy.example.yaml"


def _make_cfg(tmp_path: Path) -> AmberindexConfig:
    return AmberindexConfig(
        paths=PathsConfig(
            nas_hot_root=tmp_path / "nas_hot",
            staging_root=tmp_path / "staging",
            artifacts_root=tmp_path / "artifacts",
            ltfs_mountpoint=tmp_path / "ltfs",
            bacula_backup_root=tmp_path / "bacula",
        ),
        remote_targets=[
            RemoteNasConfig(
                volume_id="CN-NAS",
                label="China Home Synology NAS",
                geo_zone="offsite_cn",
                mode="verify_only",
                rclone_remote="cn-nas-crypt:/amberindex",
                encrypted_transport=True,
                bwlimit="4M",
                allow_tier0=False,
            )
        ],
    )


def test_protection_profiles_optical_bluray_and_remote_china_nas_e2e(tmp_path: Path) -> None:
    """Full 3-2-1-1-0 lifecycle: NAS -> Blu-ray WORM (PAR2+ISO+verify) -> China NAS -> Compliant."""
    cfg = _make_cfg(tmp_path)
    cfg.paths.nas_hot_root.mkdir(parents=True)
    cfg.paths.staging_root.mkdir(parents=True)
    cfg.paths.artifacts_root.mkdir(parents=True)

    photo = cfg.paths.nas_hot_root / "photos" / "2026" / "family.jpg"
    tax = cfg.paths.nas_hot_root / "tax" / "2026" / "return.pdf"
    video = cfg.paths.nas_hot_root / "videos" / "clip.mp4"
    for p, content in (
        (photo, b"\xff\xd8\xff\xe0" + b"P" * 1024),
        (tax, b"%PDF-1.7\nconfidential-tax-2026"),
        (video, b"\x00\x00\x00\x18ftypmp42" + b"V" * 2048),
    ):
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)

    store = InMemoryCatalogStore()
    policy = load_policy(EXAMPLE_POLICY)
    scanner = Scanner(store, policy, artifacts_root=cfg.paths.artifacts_root, hash_workers=4)
    stats = scanner.scan_volume(
        volume_id="NAS-HOT", root_dir=cfg.paths.nas_hot_root, tier="hot"
    )
    assert stats.scanned_files == 3

    photo_sha = str(store.get_stat_cache("NAS-HOT", "photos/2026/family.jpg")["sha256"])
    tax_sha = str(store.get_stat_cache("NAS-HOT", "tax/2026/return.pdf")["sha256"])

    # 1. Initial compliance check: crown_jewels missing optical_worm + offsite_cn
    eval0 = ComplianceEvaluator(store, policy).evaluate()
    assert eval0.total_objects == 3
    assert eval0.compliant_objects == 0
    cj = next(p for p in eval0.profiles if p.name == "crown_jewels")
    assert cj.total_objects == 2  # photo + tax
    assert cj.missing_by_media_class["optical_worm"] == 2
    assert cj.missing_by_geo_zone["offsite_cn"] == 2

    # 2. Optical Blu-ray target: plan -> build ISO (mock par2/xorriso) -> corrupt detect -> seal
    invoked_cmds: list[list[str]] = []

    def fake_optical_cmd(cmd: Any) -> subprocess.CompletedProcess[str]:
        cmd_list = [str(x) for x in cmd]
        invoked_cmds.append(cmd_list)
        if "-o" in cmd_list:
            iso_out = Path(cmd_list[cmd_list.index("-o") + 1])
            iso_out.write_bytes(b"FAKE-UDF-2.50-ISO")
        return subprocess.CompletedProcess(cmd_list, 0, stdout="ok", stderr="")

    optical = OpticalDiscTarget(
        store=store,
        config=cfg,
        policy=policy,
        volume_roots={"NAS-HOT": cfg.paths.nas_hot_root},
        cmd_runner=fake_optical_cmd,
    )
    plan = optical.plan_disc(
        volume_id="BD-001", media_profile="mdisc-25g", par2_redundancy_percent=10
    )
    assert len(plan.files) == 2
    assert {f.sha256 for f in plan.files} == {photo_sha, tax_sha}

    # Refuses staging/building ISO inside read-only NAS-HOT
    with pytest.raises(ReadOnlyStorageViolation):
        optical.build_iso(plan, work_dir=cfg.paths.nas_hot_root / "iso_work")

    iso_path = tmp_path / "staging" / "iso" / "BD-001.iso"
    build_res = optical.build_iso(
        plan,
        work_dir=cfg.paths.staging_root / "optical_work",
        output_iso=iso_path,
        generate_par2=True,
        geo_zone="home",
    )
    assert build_res.files_copied == 2
    assert build_res.par2_generated is True
    assert iso_path.is_file()
    assert any("par2" in c[0] for c in invoked_cmds)
    assert any("xorriso" in c[0] and "-udf" in c for c in invoked_cmds)
    # Before post-burn verification, disc is NOT yet sealed and does NOT satisfy compliance
    assert store.get_volume("BD-001")["status"] == "open"
    missing_worm = ComplianceEvaluator(store, policy).evaluate().objects_missing_media_class(
        "optical_worm"
    )
    assert len(missing_worm) == 2

    # Simulate tampered/scratched burned disc -> verification MUST fail
    bad_file = build_res.staging_tree / "files" / "nas-hot" / "photos" / "2026" / "family.jpg"
    orig_bytes = bad_file.read_bytes()
    bad_file.write_bytes(b"BITROT-CORRUPTED")
    with pytest.raises(RuntimeError, match="SHA-256 readback mismatch"):
        optical.verify_burned_disc(volume_id="BD-001", mountpoint=build_res.staging_tree)
    assert store.get_volume("BD-001")["status"] == "open"

    # Restore clean disc bytes -> verification succeeds and permanently SEALS BD-001 (WORM)
    bad_file.write_bytes(orig_bytes)
    verify_res = optical.verify_burned_disc(
        volume_id="BD-001", mountpoint=build_res.staging_tree, geo_zone="vault"
    )
    assert verify_res.verified_files == 2
    assert verify_res.sealed is True
    assert store.get_volume("BD-001")["status"] == "sealed"
    with pytest.raises(RuntimeError, match="already SEALED"):
        optical.build_iso(plan, work_dir=cfg.paths.staging_root / "optical_work")

    # 3. Offsite China NAS target: verify_only refuses push, verify_manifest_text verifies SHA-256
    remote_cfg = cfg.remote_targets[0]
    remote_cmds: list[list[str]] = []

    def fake_rclone_cmd(cmd: Any) -> subprocess.CompletedProcess[str]:
        cmd_list = [str(x) for x in cmd]
        remote_cmds.append(cmd_list)
        if "hashsum" in cmd_list:
            return subprocess.CompletedProcess(
                cmd_list,
                0,
                stdout=f"{photo_sha}  photos/2026/family.jpg\n",
                stderr="",
            )
        return subprocess.CompletedProcess(cmd_list, 0, stdout="", stderr="")

    remote_verify_only = RemoteNasTarget(
        remote_cfg=remote_cfg,
        store=store,
        config=cfg,
        policy=policy,
        volume_roots={"NAS-HOT": cfg.paths.nas_hot_root},
        cmd_runner=fake_rclone_cmd,
    )
    with pytest.raises(PermissionError, match="verify_only"):
        remote_verify_only.push_missing_files()

    # Test rclone_push mode: blocks Tier 0 tax file (`allow_tier0=False`), pushes photo with bwlimit
    rclone_conf = tmp_path / "rclone.conf"
    rclone_conf.write_text("[cn-nas-crypt]\ntype = crypt\n", encoding="utf-8")
    os.chmod(rclone_conf, 0o644)
    push_cfg = RemoteNasConfig(
        volume_id="CN-NAS",
        label="China Home Synology NAS",
        geo_zone="offsite_cn",
        mode="rclone_push",
        rclone_remote="cn-nas-crypt:/amberindex",
        encrypted_transport=True,
        bwlimit="4M",
        allow_tier0=False,
        rclone_config_file=rclone_conf,
    )
    remote_push = RemoteNasTarget(
        remote_cfg=push_cfg,
        store=store,
        config=cfg,
        policy=policy,
        volume_roots={"NAS-HOT": cfg.paths.nas_hot_root},
        cmd_runner=fake_rclone_cmd,
    )
    with pytest.raises(PermissionError, match="overly broad permissions"):
        remote_push.push_missing_files()

    os.chmod(rclone_conf, 0o600)
    push_res = remote_push.push_missing_files(source_volume_id="NAS-HOT")
    assert push_res.files_selected == 1  # photo pushed
    assert push_res.blocked_tier0_files == 1  # tax blocked from remote push!
    assert push_res.verify_result is not None
    assert push_res.verify_result.matched_objects == 1
    assert any("--bwlimit" in c and "4M" in c for c in remote_cmds)

    # 4. Now `photo` has Local NAS + Blu-ray WORM (BD-001) + China NAS (CN-NAS) -> 100% COMPLIANT!
    eval_final = ComplianceEvaluator(store, policy).evaluate()
    photo_status = next(o for o in eval_final.objects if o.sha256 == photo_sha)
    assert photo_status.compliant is True
    assert set(photo_status.present_media_classes) == {"nas_hot", "optical_worm", "nas_offsite"}
    assert set(photo_status.present_geo_zones) == {"home", "vault", "offsite_cn"}

    # 5. Verify Web API `/api/compliance` & batched `/api/search` show all multi-media buckets!
    search_client = InMemorySearchIndexClient()
    MeilisearchProjector(store, search_client).reindex_all(full=True)
    services = WebServices(
        config=cfg,
        policy=policy,
        store=store,
        search_client=search_client,
        notifier=RecordingNotifier(),
        volume_roots={"NAS-HOT": cfg.paths.nas_hot_root},
        usage_provider=lambda _p: DiskUsage(10**11, 10**10, 9 * 10**10),
        health_probe_fn=lambda: {"postgres": {"ok": True}},
    )
    client = TestClient(create_app(services=services))

    r_comp = client.get("/api/compliance")
    assert r_comp.status_code == 200
    comp_data = r_comp.json()
    assert comp_data["compliant_objects"] == 1
    assert comp_data["by_media_class"]["optical_worm"] == 2
    assert comp_data["by_geo_zone"]["offsite_cn"] == 1

    r_search = client.get("/api/search", params={"q": "family"})
    assert r_search.status_code == 200
    wtf = r_search.json()["hits"][0]["where_to_find"]
    assert wtf["online_nas"][0]["volume_id"] == "NAS-HOT"
    assert wtf["optical_worm"][0]["volume_id"] == "BD-001"
    assert wtf["offsite_nas"][0]["volume_id"] == "CN-NAS"
    assert wtf["offsite_nas"][0]["geo_zone"] == "offsite_cn"


def test_performance_lazy_presidio_fast_scandir_and_batched_projector(tmp_path: Path) -> None:
    """Verify lazy Presidio (0 RAM on local), zero-SQL cache hits, parallel hash & batched push."""
    store = InMemoryCatalogStore()
    policy = load_policy(EXAMPLE_POLICY)
    search_client = InMemorySearchIndexClient()

    # 1. Local projector & notifier MUST NOT instantiate Presidio eagerly
    proj = MeilisearchProjector(store, search_client, locality="local")
    assert proj._desensitizer is None
    notif = NtfyNotifier(NtfyConfig(locality="local"))
    assert notif._desensitizer is None

    # 2. Parallel hashing + bulk stat_cache map + zero-SQL second scan on 120 files
    nas = tmp_path / "nas_perf"
    for i in range(120):
        f = nas / f"bucket_{i % 6}" / f"doc_{i:04d}.txt"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(f"payload number {i}", encoding="utf-8")

    scanner = Scanner(store, policy, hash_workers=4)
    s1 = scanner.scan_volume(volume_id="NAS-HOT", root_dir=nas, tier="hot")
    assert s1.scanned_files == 120
    assert s1.hashed_files == 120
    assert s1.new_objects == 120

    # Spy on upsert_object during unchanged rescan -> MUST be 0 calls!
    orig_upsert = store.upsert_object
    upsert_calls = 0

    def counting_upsert(*args: Any, **kwargs: Any) -> Any:
        nonlocal upsert_calls
        upsert_calls += 1
        return orig_upsert(*args, **kwargs)

    store.upsert_object = counting_upsert  # type: ignore[method-assign]
    s2 = scanner.scan_volume(volume_id="NAS-HOT", root_dir=nas, tier="hot")
    assert s2.cache_hits == 120
    assert s2.hashed_files == 0
    assert upsert_calls == 0

    # 3. Single-query volume counts & cold coverage + batched projector drain
    counts = store.get_volume_file_counts()
    assert counts["NAS-HOT"] == 120
    assert store.get_volume_cold_coverage("NAS-HOT") == (120, 0, 0, 120)

    upsert_batches: list[int] = []
    orig_search_upsert = search_client.upsert_documents

    def counting_search_upsert(index_name: str, docs: list[dict[str, Any]]) -> None:
        upsert_batches.append(len(docs))
        orig_search_upsert(index_name, docs)

    search_client.upsert_documents = counting_search_upsert  # type: ignore[method-assign]
    projected = proj.drain(batch_size=50)
    assert projected == 120
    # 120 docs projected in 3 HTTP batches (50, 50, 20), NOT 120 individual HTTP calls!
    assert upsert_batches == [50, 50, 20]
