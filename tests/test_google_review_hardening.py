"""Regression tests proving every P0/P1 performance, concurrency & scalability fix holds."""

from __future__ import annotations

import hashlib
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from fastapi.testclient import TestClient

from amberindex.bareos_sync import (
    BareosCatalogRow,
    BareosCatalogSyncer,
    BareosVolumeStatus,
    bareos_to_base64_int,
    encode_bareos_sha256,
)
from amberindex.catalog import InMemoryCatalogStore
from amberindex.compliance import ComplianceEvaluator
from amberindex.config import AmberindexConfig, BareosSyncConfig, PathsConfig
from amberindex.desensitize.pipeline import build_desensitizer, clear_desensitizer_cache
from amberindex.mtls import MtlsAuthError, clear_mtls_caches, verify_peer_certificate
from amberindex.notify import RecordingNotifier
from amberindex.packer import TarPacker
from amberindex.pki import init_ca, issue_node_cert, revoke_cert
from amberindex.plugins.base import ExtractionContext, ExtractionResult, PluginRegistry
from amberindex.plugins.exiftool_plugin import ExifToolPlugin
from amberindex.policy import PolicyConfig, PrivacyPolicy, PrivacyTier, load_policy
from amberindex.projector import InMemorySearchIndexClient, MeilisearchProjector
from amberindex.scanner import Scanner, compute_sha256
from amberindex.tape import manifest as manifest_mod
from amberindex.tape.manifest import export_tape_manifest, verify_tape_manifest
from amberindex.targets.optical_disc import OpticalDiscTarget
from amberindex.web.app import create_app
from amberindex.web.deps import WebServices
from amberindex.worker import Worker

POLICY_PATH = Path(__file__).resolve().parents[1] / "deploy" / "config" / "policy.example.yaml"


def _make_lstat(size: int, mtime: int = 1_760_000_000) -> str:
    fields = [0, 1, 0o100644, 1, 0, 0, 0, size, 4096, 8, mtime, mtime, mtime]
    return " ".join(bareos_to_base64_int(v) for v in fields)


# ---------------------------------------------------------------------------
# P0.1: Incremental Tape Manifest `_catalog/SHA256SUMS` (Zero Old Tape Re-Read)
# ---------------------------------------------------------------------------


def test_incremental_manifest_export_never_rereads_historical_tape_batches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Appending Batch 2 merges SHA256SUMS incrementally without reading Batch 1 on tape."""
    store = InMemoryCatalogStore()
    store.register_volume(volume_id="ARC-001A", pair_id="ARC-001", driver="ltfs", tier="cold")
    mount = tmp_path / "ltfs"

    b1_file = mount / "batches" / "BATCH-20261201-001" / "bundle_001.tar"
    b1_file.parent.mkdir(parents=True)
    b1_bytes = b"historical-batch-1-tar-data"
    b1_file.write_bytes(b1_bytes)
    b1_sha = hashlib.sha256(b1_bytes).hexdigest()

    # Initial export for Batch 1
    res1 = export_tape_manifest(
        store,
        volume_id="ARC-001A",
        ltfs_mountpoint=mount,
        verified_batch_hashes={"batches/BATCH-20261201-001/bundle_001.tar": b1_sha},
    )
    assert res1.checksummed_files == 2  # manifest + batch 1 tar

    # Now append Batch 2 and spy on `compute_sha256` inside `manifest.py`
    b2_file = mount / "batches" / "BATCH-20261202-001" / "bundle_001.tar"
    b2_file.parent.mkdir(parents=True)
    b2_bytes = b"new-batch-2-tar-data"
    b2_file.write_bytes(b2_bytes)
    b2_sha = hashlib.sha256(b2_bytes).hexdigest()

    hashed_paths: list[Path] = []
    real_compute = manifest_mod.compute_sha256

    def spy_compute(path: Path, *args: Any, **kwargs: Any) -> str:
        hashed_paths.append(Path(path))
        return real_compute(path, *args, **kwargs)

    monkeypatch.setattr(manifest_mod, "compute_sha256", spy_compute)

    res2 = export_tape_manifest(
        store,
        volume_id="ARC-001A",
        ltfs_mountpoint=mount,
        verified_batch_hashes={"batches/BATCH-20261202-001/bundle_001.tar": b2_sha},
    )

    # ONLY `_catalog/ARC-001A.manifest.jsonl.zst` was hashed; ZERO historical `batches/` reads!
    assert len(hashed_paths) == 1
    assert hashed_paths[0].name == "ARC-001A.manifest.jsonl.zst"
    assert res2.checksummed_files == 3  # manifest + batch 1 + batch 2

    # Verify full `SHA256SUMS` integrity still passes on disk (includes both batches!)
    monkeypatch.setattr(manifest_mod, "compute_sha256", real_compute)
    assert verify_tape_manifest(mount, "ARC-001A") is True


# ---------------------------------------------------------------------------
# P0.2: ExifToolPlugin Thread-Safety Lock Around Persistent `-stay_open` Pipe
# ---------------------------------------------------------------------------


def test_exiftool_plugin_serializes_concurrent_stay_open_pipe_access(tmp_path: Path) -> None:
    """8 worker threads sharing one `ExifToolPlugin` must never interleave on the pipe."""
    in_flight = 0
    max_in_flight = 0
    guard = threading.Lock()

    class _FakeHelper:
        def get_metadata(self, paths: list[str]) -> list[dict[str, Any]]:
            nonlocal in_flight, max_in_flight
            with guard:
                in_flight += 1
                max_in_flight = max(max_in_flight, in_flight)
            time.sleep(0.01)
            fname = Path(paths[0]).name
            with guard:
                in_flight -= 1
            return [{"EXIF:Model": fname}]

        def terminate(self) -> None:
            return None

    plugin = ExifToolPlugin()
    plugin._et_helper = _FakeHelper()

    files = []
    for idx in range(8):
        p = tmp_path / f"img_{idx}.jpg"
        p.write_bytes(b"\xff\xd8\xff\xe0test")
        files.append(p)

    def _call(p: Path) -> tuple[str, str]:
        meta = plugin._read_metadata(p)
        return p.name, str(meta.get("EXIF:Model", ""))

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_call, files))

    assert max_in_flight == 1
    for expected_name, got_model in results:
        assert got_model == expected_name
    plugin.close()


# ---------------------------------------------------------------------------
# P0.3: Bulk Projector (`run_batch` + `reindex_all` keyset pagination)
# ---------------------------------------------------------------------------


def test_projector_run_batch_and_reindex_use_bulk_queries_without_n_plus_one() -> None:
    """Projecting & reindexing 12 objects must make ZERO per-object `get_object`/`get_volume`."""
    store = InMemoryCatalogStore()
    store.register_volume(volume_id="NAS-HOT", driver="posix", tier="hot", status="online")
    meili = InMemorySearchIndexClient()

    for i in range(12):
        sha = hashlib.sha256(f"doc-{i}".encode()).hexdigest()
        store.upsert_object(
            sha256=sha,
            size_bytes=100 + i,
            mime_type="text/plain",
            privacy_tier=PrivacyTier.TIER2_AI_ALLOWED,
        )
        store.upsert_location(
            sha256=sha,
            volume_id="NAS-HOT",
            rel_path=f"notes/doc_{i}.txt",
            state="active",
        )
        store.enqueue_job(sha256=sha, stage=3, plugin_name="projector")

    # Instrument single-object getters to prove bulk paths avoid N+1 completely
    single_calls = {"get_object": 0, "get_volume": 0, "list_locations_for_sha256": 0}
    orig_get_obj = store.get_object
    orig_get_vol = store.get_volume
    orig_list_loc = store.list_locations_for_sha256

    def _spy_obj(sha: str) -> Any:
        single_calls["get_object"] += 1
        return orig_get_obj(sha)

    def _spy_vol(vid: str) -> Any:
        single_calls["get_volume"] += 1
        return orig_get_vol(vid)

    def _spy_loc(sha: str, **kw: Any) -> Any:
        single_calls["list_locations_for_sha256"] += 1
        return orig_list_loc(sha, **kw)

    store.get_object = _spy_obj  # type: ignore[method-assign]
    store.get_volume = _spy_vol  # type: ignore[method-assign]
    store.list_locations_for_sha256 = _spy_loc  # type: ignore[method-assign]

    proj = MeilisearchProjector(store, meili)
    pushed = proj.run_batch(batch_size=50)
    assert pushed == 12
    assert single_calls == {"get_object": 0, "get_volume": 0, "list_locations_for_sha256": 0}

    # Keyset-paginated full reindex with small batch_size=5
    reindexed = proj.reindex_all(full=True, batch_size=5)
    assert reindexed == 12
    assert single_calls == {"get_object": 0, "get_volume": 0, "list_locations_for_sha256": 0}


# ---------------------------------------------------------------------------
# P0.4: Bareos Syncer Lazy Fallback Index & Zero N+1 Lookups
# ---------------------------------------------------------------------------


def test_bareos_syncer_skips_fallback_index_when_all_rows_have_sha256(
    tmp_path: Path,
) -> None:
    """When Bareos uses `Signature = SHA256`, fallback scan & per-row `get_object` are skipped."""
    store = InMemoryCatalogStore()
    policy = load_policy(POLICY_PATH)
    cfg = AmberindexConfig(
        paths=PathsConfig(
            nas_hot_root=tmp_path / "hot",
            staging_root=tmp_path / "staging",
            artifacts_root=tmp_path / "artifacts",
        ),
        bareos=BareosSyncConfig(enabled=True, index_offline_files=True),
    )
    sha = hashlib.sha256(b"bareos-sha256-object").hexdigest()
    now = datetime.now(UTC)

    class _FakeReader:
        def fetch_file_volume_rows(self, *, min_job_id: int = 0, limit: int = 50_000):
            return [
                BareosCatalogRow(
                    file_id=1,
                    job_id=42,
                    file_index=1,
                    md5=encode_bareos_sha256(sha),
                    lstat=_make_lstat(size=20),
                    full_path="/photos/a.jpg",
                    job_name="NAS",
                    job_type="B",
                    job_level="F",
                    prior_job_id=0,
                    job_end_time=now,
                    client_name="nas-fd",
                    pool_name="TapePool",
                    volume_name="BAR-001",
                    media_type="LTO-9",
                    slot=1,
                    vol_status="Used",
                    vol_index=1,
                    start_file=0,
                    end_file=0,
                )
            ]

        def fetch_volume_statuses(self):
            return [BareosVolumeStatus("BAR-001", "LTO-9", "TapePool", "Used", True, 1)]

    syncer = BareosCatalogSyncer(store, cfg, policy, reader=_FakeReader())

    fallback_called = False

    def _forbid_fallback() -> dict[tuple[str, int], str]:
        nonlocal fallback_called
        fallback_called = True
        return {}

    syncer._build_existing_fallback_index = _forbid_fallback  # type: ignore[method-assign]

    get_obj_calls = 0
    orig_get_obj = store.get_object

    def _spy_get_obj(s: str) -> Any:
        nonlocal get_obj_calls
        get_obj_calls += 1
        return orig_get_obj(s)

    store.get_object = _spy_get_obj  # type: ignore[method-assign]

    res = syncer.sync()
    assert res.matched_by_sha256 == 1
    assert res.offline_objects_created == 1
    assert fallback_called is False
    assert get_obj_calls == 0


# ---------------------------------------------------------------------------
# P0.6: TarPacker In-Flight `_HashingWriter` (Zero Post-Write Re-Read)
# ---------------------------------------------------------------------------


def test_tar_packer_hashes_bundle_inflight_matching_disk_sha256(tmp_path: Path) -> None:
    """`TarPacker.pack_files()` computes exact bundle SHA-256 in-flight without re-reading tar."""
    import amberindex.packer as packer_mod

    # Ensure `compute_sha256` isn't even needed in `packer.py` anymore!
    assert not hasattr(packer_mod, "compute_sha256")

    policy = load_policy(POLICY_PATH)
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    files = []
    for i in range(4):
        p = src_dir / f"file_{i}.txt"
        p.write_bytes(f"payload-{i}-" .encode() * 1024)
        files.append((p, f"notes/file_{i}.txt"))

    packer = TarPacker(policy)
    bundles = packer.pack_files(files, output_dir=tmp_path / "out")
    assert len(bundles) == 1
    b = bundles[0]
    assert b.bundle_size_bytes == b.bundle_abs_path.stat().st_size
    assert b.bundle_sha256 == compute_sha256(b.bundle_abs_path)


# ---------------------------------------------------------------------------
# P1.1: Independent-Worker Thread Pool (Zero Straggler Head-of-Line Blocking)
# ---------------------------------------------------------------------------


def test_worker_independent_threads_do_not_block_on_slow_straggler(tmp_path: Path) -> None:
    """Fast worker threads drain all fast jobs while one thread processes a slow straggler."""
    store = InMemoryCatalogStore()
    store.register_volume(volume_id="NAS-HOT", driver="posix", tier="hot", status="online")
    policy = load_policy(POLICY_PATH)
    cfg = AmberindexConfig(
        paths=PathsConfig(
            nas_hot_root=tmp_path / "hot",
            staging_root=tmp_path / "staging",
            artifacts_root=tmp_path / "artifacts",
        )
    )
    cfg.paths.nas_hot_root.mkdir()
    cfg.paths.artifacts_root.mkdir()

    slow_sha = ""
    for i in range(6):
        p = cfg.paths.nas_hot_root / "notes" / f"f{i}.txt"
        p.parent.mkdir(parents=True, exist_ok=True)
        raw = f"content-{i}".encode()
        p.write_bytes(raw)
        sha = hashlib.sha256(raw).hexdigest()
        if i == 0:
            slow_sha = sha
        store.upsert_object(
            sha256=sha,
            size_bytes=len(raw),
            mime_type="text/plain",
            privacy_tier=PrivacyTier.TIER2_AI_ALLOWED,
        )
        store.upsert_location(sha256=sha, volume_id="NAS-HOT", rel_path=f"notes/f{i}.txt")
        store.enqueue_job(sha256=sha, stage=1, plugin_name="mock_stage1")

    closed = False
    fast_done_before_slow = 0
    slow_finished = threading.Event()

    class _StragglerPlugin:
        name = "mock_stage1"
        version = 1
        stage = 1
        min_privacy_tier = 1
        depends_on = ()
        mime_prefixes = ("",)

        def run(self, ctx: ExtractionContext) -> ExtractionResult:
            nonlocal fast_done_before_slow
            if ctx.sha256 == slow_sha:
                time.sleep(0.18)
                slow_finished.set()
            else:
                time.sleep(0.01)
                if not slow_finished.is_set():
                    fast_done_before_slow += 1
            return ExtractionResult(payload={"ok": True})

        def close(self) -> None:
            nonlocal closed
            closed = True

    reg = PluginRegistry()
    reg.register(_StragglerPlugin())  # type: ignore[arg-type]

    worker = Worker(store, reg, cfg, policy)
    t0 = time.monotonic()
    processed = worker.drain_stage(1, max_jobs=20, concurrency=3)
    elapsed = time.monotonic() - t0
    worker.close()

    assert processed == 6
    assert fast_done_before_slow == 5  # ALL 5 fast jobs finished while straggler was running!
    assert elapsed < 0.35
    assert closed is True


# ---------------------------------------------------------------------------
# P1.2: Scanner Enqueues Stage 3 Projector When File Vanishes From NAS-HOT
# ---------------------------------------------------------------------------


def test_scanner_enqueues_projector_job_when_file_vanishes(tmp_path: Path) -> None:
    """Deleting a tracked file from NAS-HOT must enqueue Stage 3 `projector` to clear its path."""
    store = InMemoryCatalogStore()
    policy = load_policy(POLICY_PATH)
    hot_root = tmp_path / "hot"
    (hot_root / "notes").mkdir(parents=True)
    f1 = hot_root / "notes" / "keep.txt"
    f2 = hot_root / "notes" / "vanish.txt"
    f1.write_text("keep", encoding="utf-8")
    f2.write_text("vanish", encoding="utf-8")
    vanish_sha = compute_sha256(f2)

    scanner = Scanner(store, policy, stage1_plugins=())
    scanner.scan_volume(volume_id="NAS-HOT", root_dir=hot_root, tier="hot")

    # Complete initial Stage 3 jobs so queue is clean
    for job in store.list_jobs(stage=3):
        if job["status"] == "pending":
            store.complete_job(int(job["id"]), status="done")

    # Delete f2 and re-scan
    f2.unlink()
    stats = scanner.scan_volume(volume_id="NAS-HOT", root_dir=hot_root, tier="hot")
    assert stats.vanished_files == 1

    pending_s3 = [
        j for j in store.list_jobs(sha256=vanish_sha, stage=3) if j["status"] == "pending"
    ]
    assert len(pending_s3) == 1
    assert pending_s3[0]["plugin_name"] == "projector"


# ---------------------------------------------------------------------------
# P1.3: Zero-Import Presidio Check & Cached `build_desensitizer()`
# ---------------------------------------------------------------------------


def test_presidio_status_check_never_imports_spacy_or_presidio() -> None:
    """Calling `presidio_packages_installed()` must NOT import heavy NLP packages."""
    code = (
        "import sys; "
        "from amberindex.desensitize.presidio_local import "
        "presidio_packages_installed, available_spacy_models; "
        "presidio_packages_installed(); "
        "available_spacy_models({'en': 'en_core_web_sm', 'zh': 'zh_core_web_sm'}); "
        "loaded = [m for m in ('spacy', 'presidio_analyzer', 'presidio_anonymizer') "
        "if m in sys.modules]; "
        "print(loaded)"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        check=True,
        capture_output=True,
        text=True,
    )
    assert proc.stdout.strip() == "[]"

    # Also verify cached `build_desensitizer()` returns identical instance for same config
    clear_desensitizer_cache()
    cfg = AmberindexConfig()
    cfg.privacy.desensitizer_engine = "regex"
    d1 = build_desensitizer(privacy_config=cfg.privacy)
    d2 = build_desensitizer(privacy_config=cfg.privacy)
    assert d1 is d2


# ---------------------------------------------------------------------------
# P1.4: mTLS mtime-Cached CA/CRL + Immediate Revocation Reload
# ---------------------------------------------------------------------------


def test_mtls_caches_crl_and_immediately_invalidates_on_revoke(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CA & CRL are cached by stat signature across RPCs and immediately reload after revoke."""
    import amberindex.mtls as mtls_mod

    clear_mtls_caches()
    pki_dir = tmp_path / "pki"
    init_ca(pki_dir)
    node_issued = issue_node_cert(pki_dir, node_id="archiver-fast-01", role="archiver")
    cert = x509.load_pem_x509_certificate(node_issued.cert_path.read_bytes())
    ca_path = pki_dir / "ca.crt"
    crl_path = pki_dir / "crl.pem"

    crl_reads = 0
    real_load_revoked = mtls_mod.load_revoked_serials

    def spy_load_revoked(path: Path, *, ca_cert_path: Path | None = None) -> set[int]:
        nonlocal crl_reads
        crl_reads += 1
        return real_load_revoked(path, ca_cert_path=ca_cert_path)

    monkeypatch.setattr(mtls_mod, "load_revoked_serials", spy_load_revoked)

    # 10 consecutive verifications should parse CRL exactly ONCE!
    for _ in range(10):
        ident = verify_peer_certificate(cert, ca_cert_path=ca_path, crl_path=crl_path)
        assert ident.node_id == "archiver-fast-01"
    assert crl_reads == 1

    # Revoking updates `crl.pem` (size + mtime change) -> MUST immediately reload & block!
    revoke_cert(pki_dir, cert_path=node_issued.cert_path)
    with pytest.raises(MtlsAuthError) as exc_info:
        verify_peer_certificate(cert, ca_cert_path=ca_path, crl_path=crl_path)
    assert exc_info.value.status_code == 403
    assert crl_reads == 2


# ---------------------------------------------------------------------------
# P1.6: Compliance Summary Mode, Zero N+1 Object Detail & Parallel `/api/health`
# ---------------------------------------------------------------------------


def test_compliance_summary_mode_and_web_object_detail_and_parallel_health(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Summary mode bounds object allocations; object detail uses vol_map; health runs parallel."""
    store = InMemoryCatalogStore()
    store.register_volume(volume_id="NAS-HOT", driver="posix", tier="hot", status="online")
    store.register_volume(volume_id="ARC-001A", driver="ltfs", tier="cold", status="open")
    policy = load_policy(POLICY_PATH)
    now = datetime.now(UTC)

    sample_sha = ""
    for i in range(10):
        sha = hashlib.sha256(f"comp-{i}".encode()).hexdigest()
        if i == 0:
            sample_sha = sha
        store.upsert_object(
            sha256=sha,
            size_bytes=512,
            mime_type="text/plain",
            privacy_tier=PrivacyTier.TIER1_METADATA_ONLY,
        )
        store.upsert_location(
            sha256=sha, volume_id="NAS-HOT", rel_path=f"misc/f{i}.txt", state="active"
        )
        if i < 5:
            store.upsert_location(
                sha256=sha,
                volume_id="ARC-001A",
                rel_path=f"misc/f{i}.txt",
                verified_at=now,
                state="active",
            )

    summary = ComplianceEvaluator(store, policy).evaluate(
        include_all_objects=False, sample_limit=2
    )
    assert summary.total_objects == 10
    assert summary.compliant_objects == 5
    assert summary.non_compliant_objects == 5
    assert len(summary.objects) == 2  # bounded non-compliant sample!
    assert all(not o.compliant for o in summary.objects)

    cfg = AmberindexConfig(
        paths=PathsConfig(
            nas_hot_root=tmp_path / "hot",
            staging_root=tmp_path / "staging",
            artifacts_root=tmp_path / "artifacts",
        )
    )
    svc = WebServices(
        config=cfg,
        policy=policy,
        store=store,
        search_client=InMemorySearchIndexClient(),
        notifier=RecordingNotifier(),
    )
    app = create_app(services=svc)
    client = TestClient(app)

    # Verify `/api/objects/{sha}` makes ZERO `get_volume()` N+1 calls
    vol_calls = 0
    orig_get_vol = store.get_volume

    def _spy_get_vol(vid: str) -> Any:
        nonlocal vol_calls
        vol_calls += 1
        return orig_get_vol(vid)

    store.get_volume = _spy_get_vol  # type: ignore[method-assign]
    resp = client.get(f"/api/objects/{sample_sha}")
    assert resp.status_code == 200
    assert vol_calls == 0

    # Verify `/api/health` executes all 3 HTTP probes concurrently
    import amberindex.web.routes.ops as ops_mod

    def _slow_probe(url: str, *, timeout_s: float = 2.0) -> dict[str, Any]:
        time.sleep(0.12)
        return {"ok": True, "url": url}

    monkeypatch.setattr(ops_mod, "probe_http", _slow_probe)
    t0 = time.monotonic()
    hresp = client.get("/api/health")
    elapsed = time.monotonic() - t0
    assert hresp.status_code == 200
    assert hresp.json()["meilisearch"]["ok"] is True
    assert elapsed < 0.28  # 3 x 0.12s sequential would be >= 0.36s


# ---------------------------------------------------------------------------
# P1.7: Optical Disc `par2` Uses `-R -B` (Constant Argv Length, No ARG_MAX)
# ---------------------------------------------------------------------------


def test_optical_disc_par2_uses_recursive_dir_avoiding_arg_max(tmp_path: Path) -> None:
    """`OpticalDiscTarget.build_iso()` must pass `-R -B <root> <root>/files`, not N filenames."""
    store = InMemoryCatalogStore()
    hot_root = tmp_path / "hot"
    (hot_root / "photos").mkdir(parents=True)
    cfg = AmberindexConfig(
        paths=PathsConfig(
            nas_hot_root=hot_root,
            staging_root=tmp_path / "staging",
            artifacts_root=tmp_path / "artifacts",
        )
    )
    policy = PrivacyPolicy(PolicyConfig())  # empty profiles -> plans all files missing optical_worm
    store.register_volume(volume_id="NAS-HOT", driver="posix", tier="hot", status="online")

    for i in range(40):
        p = hot_root / "photos" / f"p_{i:03d}.jpg"
        raw = f"photo-bytes-{i}".encode()
        p.write_bytes(raw)
        sha = hashlib.sha256(raw).hexdigest()
        store.upsert_object(
            sha256=sha,
            size_bytes=len(raw),
            mime_type="image/jpeg",
            privacy_tier=PrivacyTier.TIER2_AI_ALLOWED,
        )
        store.upsert_location(
            sha256=sha, volume_id="NAS-HOT", rel_path=f"photos/p_{i:03d}.jpg", state="active"
        )

    par2_cmds: list[list[str]] = []

    def _fake_cmd(cmd: Any) -> subprocess.CompletedProcess[str]:
        cmd_list = [str(c) for c in cmd]
        if "par2" in cmd_list[0]:
            par2_cmds.append(cmd_list)
        return subprocess.CompletedProcess(cmd_list, 0, stdout="ok", stderr="")

    optical = OpticalDiscTarget(
        store=store,
        config=cfg,
        policy=policy,
        volume_roots={"NAS-HOT": hot_root},
        cmd_runner=_fake_cmd,
    )
    plan = optical.plan_disc(volume_id="BD-040", media_profile="bdr-25g")
    assert len(plan.files) == 40

    res = optical.build_iso(plan, work_dir=tmp_path / "work", generate_par2=True)
    assert res.files_copied == 40
    assert res.par2_generated is True
    assert len(par2_cmds) == 1
    cmd = par2_cmds[0]
    assert "-R" in cmd
    assert "-B" in cmd
    # Constant argv size (never scales with 40 or 50,000 files!)
    assert len(cmd) <= 8
