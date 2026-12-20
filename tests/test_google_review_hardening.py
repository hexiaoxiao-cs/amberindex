"""Regression tests proving every P0/P1 performance, concurrency & scalability fix holds."""

from __future__ import annotations

import hashlib
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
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
from amberindex.config import (
    AmberindexConfig,
    BareosSyncConfig,
    MtlsConfig,
    PathsConfig,
    PrivacyRuntimeConfig,
    TikaConfig,
    WebConfig,
)
from amberindex.desensitize.pipeline import build_desensitizer, clear_desensitizer_cache
from amberindex.location_fmt import format_bareos_container_path
from amberindex.mtls import (
    MtlsAuthError,
    build_server_ssl_context,
    clear_mtls_caches,
    verify_peer_certificate,
)
from amberindex.notify import RecordingNotifier
from amberindex.packer import TarPacker
from amberindex.pki import init_ca, issue_node_cert, issue_server_cert, revoke_cert
from amberindex.plugins.base import (
    ArtifactOutput,
    ExtractionContext,
    ExtractionResult,
    PluginRegistry,
)
from amberindex.plugins.exiftool_plugin import ExifToolPlugin
from amberindex.plugins.tika_plugin import TikaPlugin
from amberindex.policy import PolicyConfig, PrivacyPolicy, PrivacyTier, load_policy
from amberindex.projector import InMemorySearchIndexClient, MeilisearchProjector
from amberindex.scanner import Scanner, compute_sha256
from amberindex.tape import manifest as manifest_mod
from amberindex.tape.manifest import (
    ManifestVerificationError,
    export_tape_manifest,
    import_tape_manifest,
    verify_tape_manifest,
)
from amberindex.tape.restore import ElevatorRestorer, RestoreError
from amberindex.tape.watermark import EvictionEngine
from amberindex.targets.optical_disc import OpticalDiscTarget
from amberindex.targets.removable_disk import RemovableDiskTarget
from amberindex.web.app import create_app, create_node_rpc_app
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

    def _forbid_fallback(*_args: Any, **_kwargs: Any) -> dict[tuple[str, int], str]:
        nonlocal fallback_called
        fallback_called = True
        return {}

    store.find_objects_by_rel_path_and_size = _forbid_fallback  # type: ignore[method-assign]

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


# ---------------------------------------------------------------------------
# DeepInvestigator Round 2 Hardening Regression Tests (P0 & P1)
# ---------------------------------------------------------------------------


def test_atomic_commit_job_result_blocks_stale_write_and_unlinks_artifact_on_tier0_race(
    tmp_path: Path,
) -> None:
    """Mid-flight Tier 0 downgrade during Stage 1/2 MUST abort commit and unlink disk artifact."""
    store = InMemoryCatalogStore()
    store.register_volume(volume_id="NAS-HOT", driver="posix", tier="hot", status="online")
    policy = load_policy(POLICY_PATH)
    cfg = AmberindexConfig(
        paths=PathsConfig(
            nas_hot_root=tmp_path / "hot",
            staging_root=tmp_path / "staging",
            artifacts_root=tmp_path / "artifacts",
        ),
        privacy=PrivacyRuntimeConfig(allow_sensitive_on_local=False),
    )
    (cfg.paths.nas_hot_root / "photos").mkdir(parents=True)
    cfg.paths.artifacts_root.mkdir(parents=True)

    f = cfg.paths.nas_hot_root / "photos" / "race.jpg"
    raw = b"\xff\xd8\xff\xe0race-image-bytes"
    f.write_bytes(raw)
    sha = hashlib.sha256(raw).hexdigest()

    store.upsert_object(
        sha256=sha,
        size_bytes=len(raw),
        mime_type="image/jpeg",
        privacy_tier=PrivacyTier.TIER2_AI_ALLOWED,
    )
    store.upsert_location(sha256=sha, volume_id="NAS-HOT", rel_path="photos/race.jpg")
    store.enqueue_job(sha256=sha, stage=1, plugin_name="race_proxy")

    written_artifact_path = cfg.paths.artifacts_root / sha[:2] / sha / "thumb_webp.webp"

    class _RacePlugin:
        name = "race_proxy"
        version = 1
        stage = 1
        min_privacy_tier = 1
        depends_on = ()
        mime_prefixes = ("image/",)

        def run(self, ctx: ExtractionContext) -> ExtractionResult:
            written_artifact_path.parent.mkdir(parents=True, exist_ok=True)
            written_artifact_path.write_bytes(b"fake-webp")
            # Simulate concurrent Scanner discovering same sha256 under Tier 0 path mid-flight!
            store.upsert_object(
                sha256=ctx.sha256,
                size_bytes=ctx.size_bytes,
                mime_type=ctx.mime_type,
                privacy_tier=PrivacyTier.TIER0_BLACKLIST,
                purge_existing_tier0=True,
            )
            return ExtractionResult(
                payload={"width": 100},
                artifacts=(
                    ArtifactOutput(
                        artifact_type="thumb_webp",
                        rel_path=f"{ctx.sha256[:2]}/{ctx.sha256}/thumb_webp.webp",
                        size_bytes=9,
                    ),
                ),
            )

    reg = PluginRegistry()
    reg.register(_RacePlugin())  # type: ignore[arg-type]
    worker = Worker(store, reg, cfg, policy)
    assert worker.run_once(stage=1) is True

    # Zero stale enrichments/artifacts persisted, job marked skipped, and disk file unlinked!
    assert store.list_enrichments(sha) == []
    assert store.list_artifacts(sha) == []
    assert not written_artifact_path.exists()
    jobs = store.list_jobs(sha256=sha, stage=1)
    assert jobs[0]["status"] == "skipped"


def test_stage3_dirty_flag_requeues_and_reaps_expired_max_attempt_jobs() -> None:
    """Enqueueing Stage 3 while running sets `dirty` so completion re-queues; zombies get reaped."""
    store = InMemoryCatalogStore()
    sha = hashlib.sha256(b"dirty-and-zombie").hexdigest()
    store.upsert_object(
        sha256=sha,
        size_bytes=16,
        mime_type="text/plain",
        privacy_tier=PrivacyTier.TIER2_AI_ALLOWED,
    )

    # 1. Single-job dirty flag
    store.enqueue_job(sha256=sha, stage=3, plugin_name="projector")
    claimed = store.claim_next_job(stage=3)
    assert claimed is not None
    # Concurrent mutation arrives while projector is actively pushing the old snapshot
    store.enqueue_job(sha256=sha, stage=3, plugin_name="projector")
    store.complete_job(int(claimed["id"]), status="done")

    # MUST transition back to `pending` (zero lost Meilisearch updates!)
    reclaimed = store.claim_next_job(stage=3)
    assert reclaimed is not None and reclaimed["id"] == claimed["id"]
    # Batch completion also honors dirty flag
    store.enqueue_jobs_batch([(sha, 3, "projector")])
    store.complete_jobs_batch([int(reclaimed["id"])], status="done")
    reclaimed2 = store.claim_next_job(stage=3)
    assert reclaimed2 is not None and reclaimed2["id"] == claimed["id"]
    store.complete_job(int(reclaimed2["id"]), status="done")
    assert store.claim_next_job(stage=3) is None

    # 2. Max-attempt crash reaper: expired `running` job at `attempts == max_attempts` -> `failed`
    store.enqueue_job(sha256=sha, stage=1, plugin_name="flaky", max_attempts=1)
    j = store.claim_next_job(stage=1)
    assert j is not None and j["attempts"] == 1
    # Force lease expiry into the past
    store.jobs[int(j["id"])]["locked_until"] = datetime.now(UTC) - timedelta(seconds=10)
    assert store.claim_next_job(stage=1) is None
    assert store.jobs[int(j["id"])]["status"] == "failed"


def test_worker_drain_stage2_refunds_empty_slot_and_drains_embedder_child(tmp_path: Path) -> None:
    """`drain_stage(2)` must refund unused slots when queue temporarily empties for child jobs."""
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
    (cfg.paths.nas_hot_root / "notes").mkdir(parents=True)
    p = cfg.paths.nas_hot_root / "notes" / "child.txt"
    p.write_text("hello world", encoding="utf-8")
    sha = compute_sha256(p)
    store.upsert_object(
        sha256=sha,
        size_bytes=11,
        mime_type="text/plain",
        privacy_tier=PrivacyTier.TIER2_AI_ALLOWED,
    )
    store.upsert_location(sha256=sha, volume_id="NAS-HOT", rel_path="notes/child.txt")
    store.enqueue_job(sha256=sha, stage=2, plugin_name="qwen4_understand")

    class _UnderstandPlugin:
        name = "qwen4_understand"
        version = 1
        stage = 2
        min_privacy_tier = 2
        depends_on = ()
        mime_prefixes = ("",)

        def run(self, ctx: ExtractionContext) -> ExtractionResult:
            time.sleep(0.05)
            return ExtractionResult(payload={"doc_type": "note", "summary": "Hello"})

    class _EmbedPlugin:
        name = "embedder"
        version = 1
        stage = 2
        min_privacy_tier = 2
        depends_on = ("qwen4_understand",)
        mime_prefixes = ("",)

        def run(self, ctx: ExtractionContext) -> ExtractionResult:
            return ExtractionResult(
                payload={"model_id": "test-embed"},
                embedding=[0.1, 0.2, 0.3],
                embedding_model_id="test-embed",
            )

    reg = PluginRegistry()
    reg.register(_UnderstandPlugin())  # type: ignore[arg-type]
    reg.register(_EmbedPlugin())  # type: ignore[arg-type]

    worker = Worker(store, reg, cfg, policy)
    processed = worker.drain_stage(2, max_jobs=4, concurrency=4)
    assert processed == 2
    assert len(store.list_embeddings(sha)) == 1


def test_remote_tika_blocks_binary_and_remote_web_redacts_compliance_and_restore_cmd(
    tmp_path: Path,
) -> None:
    """Remote Tika refuses binary docs; remote Web redacts Tier 0 paths and Bareos restore_cmd."""
    policy = load_policy(POLICY_PATH)
    cfg = AmberindexConfig(
        paths=PathsConfig(
            nas_hot_root=tmp_path / "hot",
            staging_root=tmp_path / "staging",
            artifacts_root=tmp_path / "artifacts",
        ),
        tika=TikaConfig(url="https://tika.example.invalid", locality="remote"),
        web=WebConfig(locality="remote"),
        privacy=PrivacyRuntimeConfig(
            allow_sensitive_on_local=True,
            desensitize_remote_requests=True,
            desensitizer_engine="regex",
        ),
    )

    pdf = tmp_path / "invoice.pdf"
    pdf.write_bytes(b"%PDF-1.4\nsecret-tax-id-123-45-6789")

    called_http = False

    def _forbid_http(request: httpx.Request) -> httpx.Response:
        nonlocal called_http
        called_http = True
        return httpx.Response(200, json=[])

    tika_client = httpx.Client(transport=httpx.MockTransport(_forbid_http))
    plugin = TikaPlugin(http_client=tika_client)
    res = plugin.run(
        ExtractionContext(
            sha256="a" * 64,
            size_bytes=pdf.stat().st_size,
            mime_type="application/pdf",
            privacy_tier=PrivacyTier.TIER1_METADATA_ONLY,
            source_path=pdf,
            rel_path="docs/invoice.pdf",
            artifacts_root=cfg.paths.artifacts_root,
            config=cfg,
            policy=policy,
        )
    )
    tika_client.close()
    assert res.skipped is True
    assert "binary document" in (res.skip_reason or "")
    assert called_http is False

    # Remote Web UI: `/api/compliance` masks Tier 0 path and `/api/objects/{sha}` scrubs command
    store = InMemoryCatalogStore()
    store.register_volume(volume_id="NAS-HOT", driver="posix", tier="hot", status="online")
    store.register_volume(volume_id="BAR-001", driver="bareos", tier="cold", status="offline")

    t0_sha = hashlib.sha256(b"tax-secret").hexdigest()
    store.upsert_object(
        sha256=t0_sha,
        size_bytes=10,
        mime_type="text/plain",
        privacy_tier=PrivacyTier.TIER0_BLACKLIST,
    )
    store.upsert_location(
        sha256=t0_sha, volume_id="NAS-HOT", rel_path="tax/john.doe@corp.com-ssn.pdf", state="active"
    )

    t1_sha = hashlib.sha256(b"bareos-doc").hexdigest()
    store.upsert_object(
        sha256=t1_sha,
        size_bytes=10,
        mime_type="text/plain",
        privacy_tier=PrivacyTier.TIER1_METADATA_ONLY,
    )
    store.upsert_location(
        sha256=t1_sha,
        volume_id="BAR-001",
        container_path=format_bareos_container_path(
            job_id=99,
            client_name="nas-fd",
            start_file=0,
            end_file=1,
            part_index=1,
            total_parts=1,
        ),
        rel_path="/mnt/nas/finance/tax/alice@example.com_statement.pdf",
        state="active",
    )

    svc = WebServices(
        config=cfg,
        policy=policy,
        store=store,
        search_client=InMemorySearchIndexClient(),
        notifier=RecordingNotifier(),
    )
    client = TestClient(create_app(services=svc))

    comp = client.get("/api/compliance").json()
    sample_paths = [o["path"] for o in comp["non_compliant_sample"]]
    assert "[REDACTED_TIER0]" in sample_paths
    assert all("john.doe@corp.com" not in p for p in sample_paths)

    obj_resp = client.get(f"/api/objects/{t1_sha}").json()
    restore_cmd = obj_resp["restore_commands"][0]["command"]
    assert "alice@example.com" not in restore_cmd
    assert "finance/tax" not in restore_cmd


def test_optical_disc_manifest_checksums_and_dr_import_preserves_driver_and_verified(
    tmp_path: Path,
) -> None:
    """Optical build checksums ALL files/; DR import restores driver='optical' + verified."""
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
    policy = PrivacyPolicy(PolicyConfig())
    store.register_volume(volume_id="NAS-HOT", driver="posix", tier="hot", status="online")

    f1 = hot_root / "photos" / "keep.jpg"
    f1.write_bytes(b"\xff\xd8\xff\xe0keep-forever")
    sha1 = compute_sha256(f1)
    store.upsert_object(
        sha256=sha1,
        size_bytes=f1.stat().st_size,
        mime_type="image/jpeg",
        privacy_tier=PrivacyTier.TIER2_AI_ALLOWED,
    )
    store.upsert_location(sha256=sha1, volume_id="NAS-HOT", rel_path="photos/keep.jpg")

    optical = OpticalDiscTarget(
        store=store, config=cfg, policy=policy, volume_roots={"NAS-HOT": hot_root}
    )
    plan = optical.plan_disc(volume_id="BD-DR-01", media_profile="bdr-25g")
    build = optical.build_iso(plan, work_dir=tmp_path / "work", generate_par2=False)

    sums_text = (build.staging_tree / "_catalog" / "SHA256SUMS").read_text(encoding="utf-8")
    assert "files/nas-hot/photos/keep.jpg" in sums_text
    # Atomic write must leave zero `.tmp` files behind
    assert list((build.staging_tree / "_catalog").glob("*.tmp")) == []

    # DR import into brand-new empty catalog restores driver='optical', status='sealed', verified!
    fresh_store = InMemoryCatalogStore()
    imp = import_tape_manifest(fresh_store, ltfs_mountpoint=build.staging_tree)
    assert imp.checksums_verified is True
    vol = fresh_store.get_volume("BD-DR-01")
    assert vol is not None
    assert vol["driver"] == "optical"
    assert vol["status"] == "sealed"
    locs = fresh_store.list_locations_for_sha256(sha1, active_only=True)
    assert len(locs) == 1
    assert locs[0]["verified_at"] is not None

    # Tampering with a disc file MUST cause `import_tape_manifest` to reject it!
    (build.staging_tree / "files" / "nas-hot" / "photos" / "keep.jpg").write_bytes(b"BITROT!")
    with pytest.raises(ManifestVerificationError):
        import_tape_manifest(InMemoryCatalogStore(), ltfs_mountpoint=build.staging_tree)


def test_elevator_restorer_skips_non_posix_bareos_volume_in_favor_of_disk() -> None:
    """`ElevatorRestorer.plan_restore()` must skip Bareos/remote_nas non-POSIX locations."""
    store = InMemoryCatalogStore()
    store.register_volume(volume_id="BAR-DISK-1", driver="bareos", tier="staging", status="online")
    store.register_volume(volume_id="DISK-001B", driver="disk", tier="cold", status="offline")
    now = datetime.now(UTC)

    sha = hashlib.sha256(b"restore-me").hexdigest()
    store.upsert_object(
        sha256=sha,
        size_bytes=10,
        mime_type="text/plain",
        privacy_tier=PrivacyTier.TIER1_METADATA_ONLY,
    )
    store.upsert_location(
        sha256=sha,
        volume_id="BAR-DISK-1",
        container_path="bareos:job=10:client=nas:files=0-0:part=1/1:type=B:pool=DiskPool",
        rel_path="/mnt/nas/doc.txt",
        verified_at=now,
    )
    store.upsert_location(
        sha256=sha,
        volume_id="DISK-001B",
        container_path="",
        rel_path="batches/B1/loose/doc.txt",
        verified_at=now,
    )

    restorer = ElevatorRestorer(store)
    plan = restorer.plan_restore([sha])
    assert list(plan.keys()) == ["DISK-001B"]

    # Object ONLY on Bareos -> clear RestoreError guidance instead of invalid path crash
    sha_only_bar = hashlib.sha256(b"bareos-only").hexdigest()
    store.upsert_object(
        sha256=sha_only_bar,
        size_bytes=11,
        mime_type="text/plain",
        privacy_tier=PrivacyTier.TIER1_METADATA_ONLY,
    )
    store.upsert_location(
        sha256=sha_only_bar,
        volume_id="BAR-DISK-1",
        container_path="bareos:job=11:client=nas:files=0-0:part=1/1:type=B:pool=DiskPool",
        rel_path="/mnt/nas/only_bar.txt",
        verified_at=now,
    )
    with pytest.raises(RestoreError, match="non-POSIX volumes"):
        restorer.plan_restore([sha_only_bar])


def test_mtls_role_enforcement_fail_closed_crl_cert_unpin_and_task_lifecycle(
    tmp_path: Path,
) -> None:
    """Fail-closed CRL, operator-vs-archiver RBAC, lease extend, cert unpin, and 409 state guard."""
    clear_mtls_caches()
    pki_dir = tmp_path / "pki"
    init_ca(pki_dir)
    srv = issue_server_cert(pki_dir, common_name="core.local", out_prefix="pg-server")
    assert srv.cert_path.name == "pg-server.crt"
    arch1 = issue_node_cert(pki_dir, node_id="archiver-rot-01", role="archiver")
    op1 = issue_node_cert(pki_dir, node_id="operator-cli-01", role="operator")

    # Missing configured CRL file MUST fail closed (503 in verifier, FileNotFoundError in SSL ctx)
    missing_crl = pki_dir / "does-not-exist.crl"
    cert_obj = x509.load_pem_x509_certificate(arch1.cert_path.read_bytes())
    with pytest.raises(MtlsAuthError) as exc_info:
        verify_peer_certificate(cert_obj, ca_cert_path=pki_dir / "ca.crt", crl_path=missing_crl)
    assert exc_info.value.status_code == 503
    with pytest.raises(FileNotFoundError):
        build_server_ssl_context(
            MtlsConfig(
                enabled=True,
                ca_cert=pki_dir / "ca.crt",
                server_cert=srv.cert_path,
                server_key=srv.key_path,
                crl_file=missing_crl,
            )
        )

    # Set up Node API app with trust_proxy_headers=True and single configured header
    store = InMemoryCatalogStore()
    cfg = AmberindexConfig(
        paths=PathsConfig(
            nas_hot_root=tmp_path / "hot",
            staging_root=tmp_path / "staging",
            artifacts_root=tmp_path / "artifacts",
        ),
        mtls=MtlsConfig(
            enabled=True,
            ca_cert=pki_dir / "ca.crt",
            server_cert=srv.cert_path,
            server_key=srv.key_path,
            crl_file=pki_dir / "crl.pem",
            trust_proxy_headers=True,
            trusted_proxies=["testclient"],
            proxy_cert_header="x-ssl-client-cert",
        ),
    )
    svc = WebServices(
        config=cfg,
        policy=load_policy(POLICY_PATH),
        store=store,
        search_client=InMemorySearchIndexClient(),
        notifier=RecordingNotifier(),
    )
    client = TestClient(create_node_rpc_app(services=svc))

    from urllib.parse import quote

    op_hdr = {"x-ssl-client-cert": quote(op1.cert_path.read_text(encoding="utf-8"))}
    arch_hdr = {"x-ssl-client-cert": quote(arch1.cert_path.read_text(encoding="utf-8"))}

    # Operator cert allowed on `/whoami`, rejected (403) on archiver mutation endpoints!
    assert client.get("/api/node-rpc/whoami", headers=op_hdr).status_code == 200
    assert (
        client.post(
            "/api/node-rpc/heartbeat",
            json={"node_id": "operator-cli-01", "capabilities": ["tape_flush"]},
            headers=op_hdr,
        ).status_code
        == 403
    )

    # Register archiver node -> heartbeat -> enqueue -> claim -> extend -> fail -> 409 guard
    hb = client.post(
        "/api/node-rpc/heartbeat",
        json={"node_id": "archiver-rot-01", "capabilities": ["tape_flush"]},
        headers=arch_hdr,
    )
    assert hb.status_code == 200

    task = store.enqueue_node_task(
        task_type="tape_flush",
        target_node_id="archiver-rot-01",
        required_capability="tape_flush",
        max_attempts=2,
    )
    claimed = client.post(
        "/api/node-rpc/tasks/claim",
        json={"capabilities": ["tape_flush", "optical_build"]},
        headers=arch_hdr,
    ).json()["task"]
    assert claimed is not None and claimed["id"] == task["id"]

    ext = client.post(
        f"/api/node-rpc/tasks/{task['id']}/extend",
        headers=arch_hdr,
    )
    assert ext.status_code == 200 and ext.json()["ok"] is True

    # Failing requeues and clears `claimed_by_node_id`!
    fail_r = client.post(
        f"/api/node-rpc/tasks/{task['id']}/fail",
        json={"error": "transient-scsi"},
        headers=arch_hdr,
    )
    assert fail_r.status_code == 200 and fail_r.json()["task"]["status"] == "pending"
    t_row = store.get_node_task(int(task["id"]))
    assert t_row is not None and t_row["claimed_by_node_id"] is None

    # Completing a non-running task MUST return HTTP 409 Conflict
    dup = client.post(
        f"/api/node-rpc/tasks/{task['id']}/complete",
        json={"result": {}},
        headers=arch_hdr,
    )
    assert dup.status_code == 409

    # Rotate archiver certificate: pinned mismatch blocked until `unpin_archiver_node_cert`!
    arch2 = issue_node_cert(pki_dir, node_id="archiver-rot-01", role="archiver")
    arch2_hdr = {"x-ssl-client-cert": quote(arch2.cert_path.read_text(encoding="utf-8"))}
    assert (
        client.post(
            "/api/node-rpc/heartbeat",
            json={"node_id": "archiver-rot-01"},
            headers=arch2_hdr,
        ).status_code
        == 403
    )
    unpinned = store.unpin_archiver_node_cert("archiver-rot-01")
    assert unpinned is not None and unpinned["cert_fingerprint"] is None
    assert (
        client.post(
            "/api/node-rpc/heartbeat",
            json={"node_id": "archiver-rot-01"},
            headers=arch2_hdr,
        ).status_code
        == 200
    )


def test_bareos_pagination_tier0_downgrade_eviction_stage1_and_disk_same_vol_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Covers Bareos pagination + Tier 0 downgrade, stage1_done eviction gate, disk slot guard."""
    store = InMemoryCatalogStore()
    policy = load_policy(POLICY_PATH)
    cfg = AmberindexConfig(
        paths=PathsConfig(
            nas_hot_root=tmp_path / "hot",
            staging_root=tmp_path / "staging",
            artifacts_root=tmp_path / "artifacts",
            circuit_breaker_flag_file=tmp_path / "run" / "paused",
        ),
        bareos=BareosSyncConfig(enabled=True, index_offline_files=True, sync_batch_limit=2),
        privacy=PrivacyRuntimeConfig(allow_sensitive_on_local=False),
    )
    now = datetime.now(UTC)
    sha1 = hashlib.sha256(b"paged-1").hexdigest()
    sha2 = hashlib.sha256(b"paged-2-tax").hexdigest()
    # Pre-seed sha2 as Tier 2 with an enrichment; Bareos seeing it under `/tax/` MUST downgrade it!
    store.upsert_object(
        sha256=sha2,
        size_bytes=20,
        mime_type="text/plain",
        privacy_tier=PrivacyTier.TIER2_AI_ALLOWED,
    )
    store.upsert_enrichment(
        sha256=sha2, plugin_name="qwen4_understand", plugin_version=1, payload={"summary": "old"}
    )

    all_rows = [
        BareosCatalogRow(
            file_id=1, job_id=10, file_index=1, md5=encode_bareos_sha256(sha1),
            lstat=_make_lstat(size=10), full_path="/photos/a.jpg", job_name="NAS",
            job_type="B", job_level="F", prior_job_id=0, job_end_time=now,
            client_name="nas-fd", pool_name="TapePool", volume_name="BAR-001",
            media_type="LTO-9", slot=1, vol_status="Used", vol_index=1, start_file=0, end_file=0,
        ),
        BareosCatalogRow(
            file_id=2, job_id=10, file_index=2, md5=encode_bareos_sha256(sha2),
            lstat=_make_lstat(size=20), full_path="/tax/2026_return.pdf", job_name="NAS",
            job_type="B", job_level="F", prior_job_id=0, job_end_time=now,
            client_name="nas-fd", pool_name="TapePool", volume_name="BAR-001",
            media_type="LTO-9", slot=1, vol_status="Used", vol_index=1, start_file=1, end_file=1,
        ),
        BareosCatalogRow(
            file_id=3, job_id=10, file_index=2, md5=encode_bareos_sha256(sha2),
            lstat=_make_lstat(size=20), full_path="/tax/2026_return.pdf", job_name="NAS",
            job_type="B", job_level="F", prior_job_id=0, job_end_time=now,
            client_name="nas-fd", pool_name="TapePool", volume_name="BAR-002",
            media_type="LTO-9", slot=2, vol_status="Used", vol_index=2, start_file=0, end_file=0,
        ),
    ]

    class _PagedReader:
        def fetch_file_volume_rows(
            self,
            *,
            min_job_id: int = 0,
            limit: int = 50_000,
            after_job_id: int = 0,
            after_file_index: int = 0,
        ) -> list[BareosCatalogRow]:
            out = [
                r
                for r in all_rows
                if (
                    (after_job_id == 0 and r.job_id > min_job_id)
                    or (
                        after_job_id > 0
                        and (r.job_id, r.file_index) > (after_job_id, after_file_index)
                    )
                )
            ]
            return out[:limit]

        def fetch_volume_statuses(self) -> list[BareosVolumeStatus]:
            return [
                BareosVolumeStatus("BAR-001", "LTO-9", "TapePool", "Used", True, 1),
                BareosVolumeStatus("BAR-002", "LTO-9", "TapePool", "Used", True, 2),
            ]

    res = BareosCatalogSyncer(store, cfg, policy, reader=_PagedReader()).sync()
    assert res.rows_scanned == 3
    assert res.spanning_files_mapped == 1  # spanning file at page boundary stayed intact!
    obj2 = store.get_object(sha2)
    assert obj2 is not None and int(obj2["privacy_tier"]) == int(PrivacyTier.TIER0_BLACKLIST)
    assert store.list_enrichments(sha2) == []

    # EvictionEngine blocks `stage1_done=False`
    store.register_volume(volume_id="STAGING", driver="posix", tier="staging")
    store.register_volume(volume_id="ARC-1A", pair_id="ARC-1", driver="ltfs", tier="cold")
    store.register_volume(volume_id="ARC-1B", pair_id="ARC-1", driver="ltfs", tier="cold")
    store.create_staging_batch(batch_id="BATCH-S1-NO", pair_id="ARC-1", stage1_done=False)
    store.record_batch_copy_verified(
        batch_id="BATCH-S1-NO", copy_slot="A", volume_id="ARC-1A", verified_at=now
    )
    store.record_batch_copy_verified(
        batch_id="BATCH-S1-NO", copy_slot="B", volume_id="ARC-1B", verified_at=now
    )
    can_ev, reason = EvictionEngine(store, cfg, RecordingNotifier()).evaluate_batch_eviction(
        "BATCH-S1-NO"
    )
    assert can_ev is False and reason == "stage1_not_done"

    # RemovableDiskTarget refuses writing Copy B onto the same volume holding Copy A
    disk_mnt = tmp_path / "disk_a"
    disk_mnt.mkdir()
    disk = RemovableDiskTarget(
        volume_id="DISK-1A",
        pair_id="ARC-1",
        mountpoint=disk_mnt,
        store=store,
        config=cfg,
    )
    disk.init_volume()
    store.create_staging_batch(batch_id="BATCH-SAME", pair_id="ARC-1", stage1_done=True)
    store.record_batch_copy_verified(
        batch_id="BATCH-SAME", copy_slot="A", volume_id="DISK-1A", verified_at=now
    )
    with pytest.raises(RuntimeError, match="already holds the other copy"):
        disk.flush_pending_batches(copy_slot="B")

    # Web `/api/sources` default `scan_disk=False` must never call `os.walk`!
    cfg.paths.nas_hot_root.mkdir(parents=True)
    import os as _os

    def _forbid_walk(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("os.walk must not run on default GET /api/sources")

    monkeypatch.setattr(_os, "walk", _forbid_walk)
    svc = WebServices(
        config=cfg,
        policy=policy,
        store=store,
        search_client=InMemorySearchIndexClient(),
        notifier=RecordingNotifier(),
    )
    client = TestClient(create_app(services=svc))
    assert client.get("/api/sources").status_code == 200


def test_scanner_lockdown_purges_once_and_skips_vanished_file_mid_hash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Lockdown purges Tier 0 artifacts once (0 writes on next clean hit) and tolerates ENOENT."""
    store = InMemoryCatalogStore()
    policy = load_policy(POLICY_PATH)
    hot = tmp_path / "hot"
    artifacts = tmp_path / "artifacts"
    (hot / "tax").mkdir(parents=True)
    artifacts.mkdir(parents=True)

    f = hot / "tax" / "w2.txt"
    f.write_text("sensitive-tax-data", encoding="utf-8")
    sha = compute_sha256(f)

    # First scan with local sensitive allowed; pretend proxy artifact + enrichment exist
    Scanner(
        store,
        policy,
        artifacts_root=artifacts,
        allow_sensitive_on_local=True,
        stage1_plugins=(),
    ).scan_volume(volume_id="NAS-HOT", root_dir=hot, tier="hot")
    art_rel = f"{sha[:2]}/{sha}/thumb_webp.webp"
    art_abs = artifacts / art_rel
    art_abs.parent.mkdir(parents=True, exist_ok=True)
    art_abs.write_bytes(b"thumb")
    store.upsert_artifact(sha256=sha, artifact_type="thumb_webp", rel_path=art_rel, size_bytes=5)
    store.upsert_enrichment(
        sha256=sha, plugin_name="tika", plugin_version=1, payload={"text_content": "secret"}
    )

    # Second scan under lockdown (`allow_sensitive_on_local=False`) MUST purge & unlink!
    Scanner(
        store,
        policy,
        artifacts_root=artifacts,
        allow_sensitive_on_local=False,
        stage1_plugins=(),
    ).scan_volume(volume_id="NAS-HOT", root_dir=hot, tier="hot")
    assert store.list_artifacts(sha) == []
    assert store.list_enrichments(sha) == []
    assert not art_abs.exists()

    # Third scan on clean Tier 0 cache hit MUST issue ZERO `upsert_object` writes!
    upsert_calls = 0
    orig_upsert = store.upsert_object

    def _spy_upsert(*args: Any, **kwargs: Any) -> Any:
        nonlocal upsert_calls
        upsert_calls += 1
        return orig_upsert(*args, **kwargs)

    store.upsert_object = _spy_upsert  # type: ignore[method-assign]
    Scanner(
        store,
        policy,
        artifacts_root=artifacts,
        allow_sensitive_on_local=False,
        stage1_plugins=(),
    ).scan_volume(volume_id="NAS-HOT", root_dir=hot, tier="hot")
    assert upsert_calls == 0

    # File vanishing between walk and hash MUST NOT crash the volume scan
    store.upsert_object = orig_upsert  # type: ignore[method-assign]
    vanish = hot / "tax" / "ephemeral.txt"
    vanish.write_text("bye", encoding="utf-8")
    import amberindex.scanner as scanner_mod

    orig_hash = scanner_mod.compute_sha256_and_mime

    def _vanish_then_hash(path: Path, *args: Any, **kwargs: Any) -> tuple[str, str]:
        if path.name == "ephemeral.txt":
            path.unlink(missing_ok=True)
            raise FileNotFoundError(str(path))
        return orig_hash(path, *args, **kwargs)

    monkeypatch.setattr(scanner_mod, "compute_sha256_and_mime", _vanish_then_hash)
    stats = Scanner(
        store,
        policy,
        artifacts_root=artifacts,
        allow_sensitive_on_local=False,
        stage1_plugins=(),
    ).scan_volume(volume_id="NAS-HOT", root_dir=hot, tier="hot")
    assert stats.hashed_files == 0
    assert stats.cache_hits == 1
    assert len(store.list_locations_for_volume("NAS-HOT", active_only=True)) == 1
