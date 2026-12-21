"""Tests for Bareos DiskPool `sha256` bypass + `bextract -b` single-pass batch understanding."""

from __future__ import annotations

import hashlib
import subprocess
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from amberindex.bareos_sync import (
    BareosCatalogRow,
    BareosVolumeStatus,
    bareos_to_base64_int,
    encode_bareos_sha256,
)
from amberindex.bareos_understand import (
    BareosBatchUnderstander,
    BareosBootstrapSegment,
    BareosExtractCandidate,
    build_bareos_bootstrap,
)
from amberindex.catalog import InMemoryCatalogStore
from amberindex.config import (
    AmberindexConfig,
    BareosSyncConfig,
    PathsConfig,
    PrivacyRuntimeConfig,
)
from amberindex.plugins.base import (
    ArtifactOutput,
    ExtractionContext,
    ExtractionResult,
    PluginRegistry,
)
from amberindex.policy import PrivacyTier, load_policy

POLICY_PATH = Path(__file__).resolve().parents[1] / "deploy" / "config" / "policy.example.yaml"


def _make_lstat(size: int, mtime: int = 1_760_000_000) -> str:
    fields = [0, 1, 0o100644, 1, 0, 0, 0, size, 4096, 8, mtime, mtime, mtime]
    return " ".join(bareos_to_base64_int(v) for v in fields)


def _make_row(
    *,
    file_id: int,
    job_id: int,
    file_index: int,
    md5: str,
    size: int,
    full_path: str,
    volume_name: str = "Full-0001",
    media_type: str = "File",
    pool_name: str = "Full",
    client_name: str = "mac-mini",
    vol_session_id: int = 7,
    vol_session_time: int = 1_780_891_559,
    start_file: int = 0,
    end_file: int = 0,
    start_block: int = 212,
    end_block: int = 999_293_135,
) -> BareosCatalogRow:
    return BareosCatalogRow(
        file_id=file_id,
        job_id=job_id,
        file_index=file_index,
        md5=md5,
        lstat=_make_lstat(size=size),
        full_path=full_path,
        job_name="Backup-mac-mini",
        job_type="B",
        job_level="I",
        prior_job_id=0,
        job_end_time=datetime.now(UTC),
        client_name=client_name,
        pool_name=pool_name,
        volume_name=volume_name,
        media_type=media_type,
        slot=0,
        vol_status="Append",
        vol_index=1,
        start_file=start_file,
        end_file=end_file,
        vol_session_id=vol_session_id,
        vol_session_time=vol_session_time,
        start_block=start_block,
        end_block=end_block,
    )


class _StubStage1TextPlugin:
    name = "tika"
    version = 1
    stage = 1
    min_privacy_tier = 1
    depends_on = ()
    mime_prefixes = ("text/",)

    def __init__(self, *, on_run: Any = None) -> None:
        self.seen_paths: list[str] = []
        self._on_run = on_run

    def run(self, ctx: ExtractionContext) -> ExtractionResult:
        assert ctx.source_path is not None
        self.seen_paths.append(ctx.rel_path)
        if self._on_run is not None:
            self._on_run(ctx)
        text = ctx.source_path.read_text(encoding="utf-8", errors="ignore")
        return ExtractionResult(payload={"text_content": text})


class _StubStage1ProxyPlugin:
    name = "proxy"
    version = 1
    stage = 1
    min_privacy_tier = 1
    depends_on = ()
    mime_prefixes = ("image/",)

    def __init__(self, *, on_run: Any = None) -> None:
        self.seen_paths: list[str] = []
        self._on_run = on_run

    def run(self, ctx: ExtractionContext) -> ExtractionResult:
        assert ctx.source_path is not None
        self.seen_paths.append(ctx.rel_path)
        rel = f"{ctx.sha256[:2]}/{ctx.sha256}/thumb_webp.webp"
        out = ctx.artifacts_root / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(b"RIFF-fake-webp")
        if self._on_run is not None:
            self._on_run(ctx)
        return ExtractionResult(
            payload={"width": 320},
            artifacts=(ArtifactOutput(artifact_type="thumb_webp", rel_path=rel, size_bytes=14),),
        )


class _StubStage2QwenPlugin:
    name = "qwen4_understand"
    version = 1
    stage = 2
    min_privacy_tier = 2
    depends_on = ()
    mime_prefixes = ("",)

    def run(self, ctx: ExtractionContext) -> ExtractionResult:
        return ExtractionResult(payload={"summary": "stub"})


class _FakeBareosReader:
    def __init__(self, rows: list[BareosCatalogRow]) -> None:
        self._rows = rows

    def fetch_file_volume_rows(
        self,
        *,
        min_job_id: int = 0,
        limit: int = 50_000,
        after_job_id: int = 0,
        after_file_index: int = 0,
        job_id: int | None = None,
    ) -> list[BareosCatalogRow]:
        out = [
            r
            for r in self._rows
            if (
                (job_id is not None and r.job_id == job_id and r.file_index > after_file_index)
                or (
                    job_id is None
                    and (
                        (after_job_id == 0 and r.job_id > min_job_id)
                        or (
                            after_job_id > 0
                            and (r.job_id, r.file_index) > (after_job_id, after_file_index)
                        )
                    )
                )
            )
        ]
        return out[:limit]

    def fetch_volume_statuses(self) -> list[BareosVolumeStatus]:
        return [
            BareosVolumeStatus("Full-0001", "File", "Full", "Append", True, 0),
            BareosVolumeStatus("BAR-001", "LTO-9", "TapePool", "Used", True, 1),
        ]


def test_build_bareos_bootstrap_compresses_ranges_computes_voladdr_and_blocks_tape() -> None:
    """`.bsr` generator emits sequential extents, compressed ranges, and hard-blocks tape media."""
    seg = BareosBootstrapSegment(
        volume_name="Full-0001",
        media_type="File",
        vol_session_id=3,
        vol_session_time=1_780_000_000,
        start_file=1,
        end_file=1,
        start_block=212,
        end_block=1024,
    )
    cands = [
        BareosExtractCandidate(
            sha256=f"{i:064x}",
            job_id=10,
            file_index=idx,
            full_path=f"/notes/f{idx}.txt",
            rel_norm=f"notes/f{idx}.txt",
            client_name="mac-mini",
            size_bytes=10,
            mime_type="text/plain",
            privacy_tier=PrivacyTier.TIER2_AI_ALLOWED,
            missing_stage1_plugins=("tika",),
            segments=(seg,),
        )
        for i, idx in enumerate([1, 2, 3, 7, 10, 11], start=1)
    ]

    bsr = build_bareos_bootstrap(cands)
    assert 'Volume="Full-0001"' in bsr
    assert 'MediaType="File"' in bsr
    assert "VolSessionId=3" in bsr
    assert "VolSessionTime=1780000000" in bsr
    expected_start = (1 << 32) | 212
    expected_end = (1 << 32) | 1024
    assert f"VolAddr={expected_start}-{expected_end}" in bsr
    assert "FileIndex=1-3\n" in bsr
    assert "FileIndex=7\n" in bsr
    assert "FileIndex=10-11\n" in bsr

    # Hard block: LTO-9 tape MUST raise PermissionError
    tape_seg = BareosBootstrapSegment(
        volume_name="BAR-001",
        media_type="LTO-9",
        vol_session_id=3,
        vol_session_time=1_780_000_000,
        start_file=0,
        end_file=1,
        start_block=0,
        end_block=100,
    )
    tape_cand = BareosExtractCandidate(
        sha256="a" * 64,
        job_id=10,
        file_index=1,
        full_path="/photos/a.jpg",
        rel_norm="photos/a.jpg",
        client_name="mac-mini",
        size_bytes=10,
        mime_type="image/jpeg",
        privacy_tier=PrivacyTier.TIER2_AI_ALLOWED,
        missing_stage1_plugins=("proxy",),
        segments=(tape_seg,),
    )
    with pytest.raises(PermissionError, match="Invariant 2"):
        build_bareos_bootstrap([tape_cand])


def test_bareos_understand_sha256_bypass_filters_online_fastpath_and_batch_extract(
    tmp_path: Path,
) -> None:
    """Only un-understood Tier 2 DiskPool files get extracted; everything else is bypassed."""
    store = InMemoryCatalogStore()
    policy = load_policy(POLICY_PATH)
    hot_root = tmp_path / "nas_hot"
    artifacts_root = tmp_path / "artifacts"
    extract_root = tmp_path / "extract_tmp"
    (hot_root / "notes").mkdir(parents=True)
    artifacts_root.mkdir(parents=True)

    cfg = AmberindexConfig(
        paths=PathsConfig(
            nas_hot_root=hot_root,
            staging_root=tmp_path / "staging",
            artifacts_root=artifacts_root,
        ),
        bareos=BareosSyncConfig(
            enabled=True,
            extract_temp_root=extract_root,
            client_path_prefixes={"mac-mini": "/Users/alice"},
            understand_min_privacy_tier=2,
            understand_max_file_size_mb=1,
        ),
    )

    # Payloads
    new_note_bytes = b"New Bareos backup note about Kyoto travel"
    new_note_sha = hashlib.sha256(new_note_bytes).hexdigest()

    new_photo_bytes = b"\xff\xd8\xff\xe0new-bareos-photo"
    new_photo_sha = hashlib.sha256(new_photo_bytes).hexdigest()

    already_bytes = b"Already understood from another device"
    already_sha = hashlib.sha256(already_bytes).hexdigest()
    store.upsert_object(
        sha256=already_sha,
        size_bytes=len(already_bytes),
        mime_type="text/plain",
        privacy_tier=PrivacyTier.TIER2_AI_ALLOWED,
    )
    store.upsert_enrichment(
        sha256=already_sha,
        plugin_name="qwen4_understand",
        plugin_version=1,
        payload={"summary": "already done"},
    )

    online_bytes = b"Already sitting on NAS-HOT locally"
    online_sha = hashlib.sha256(online_bytes).hexdigest()
    (hot_root / "notes" / "online.txt").write_bytes(online_bytes)
    store.register_volume(volume_id="NAS-HOT", driver="posix", tier="hot", status="online")
    store.upsert_object(
        sha256=online_sha,
        size_bytes=len(online_bytes),
        mime_type="text/plain",
        privacy_tier=PrivacyTier.TIER2_AI_ALLOWED,
    )
    store.upsert_location(sha256=online_sha, volume_id="NAS-HOT", rel_path="notes/online.txt")

    tax_sha = hashlib.sha256(b"tax-secret").hexdigest()
    os_sha = hashlib.sha256(b"os-junk").hexdigest()
    big_sha = hashlib.sha256(b"too-big").hexdigest()
    tape_sha = hashlib.sha256(b"tape-only").hexdigest()

    rows = [
        # 1. Tape media -> HARD SKIPPED
        _make_row(
            file_id=1, job_id=50, file_index=1, md5=encode_bareos_sha256(tape_sha),
            size=100, full_path="/Users/alice/photos/tape.jpg",
            volume_name="BAR-001", media_type="LTO-9", pool_name="TapePool",
        ),
        # 2. Legacy MD5 (22 chars) -> skipped_no_sha256
        _make_row(
            file_id=2, job_id=50, file_index=2, md5="1B2M2Y8AsgTpgAmY7PhCfg",
            size=100, full_path="/Users/alice/notes/old_md5.txt",
        ),
        # 3. Tier 0 secret -> HARD BYPASSED
        _make_row(
            file_id=3, job_id=50, file_index=3, md5=encode_bareos_sha256(tax_sha),
            size=100, full_path="/Users/alice/tax/2026_w2.txt",
        ),
        # 4. Tier 1 OS clutter -> bypassed_policy_tier (min_privacy_tier=2)
        _make_row(
            file_id=4, job_id=50, file_index=4, md5=encode_bareos_sha256(os_sha),
            size=100, full_path="/Applications/MyApp/readme.txt",
        ),
        # 5. Oversized (> 1 MiB limit) -> skipped_too_large
        _make_row(
            file_id=5, job_id=50, file_index=5, md5=encode_bareos_sha256(big_sha),
            size=2 * 1024 * 1024, full_path="/Users/alice/notes/huge.txt",
        ),
        # 6. Already understood sha256 -> BYPASSED (zero extraction!)
        _make_row(
            file_id=6, job_id=50, file_index=6, md5=encode_bareos_sha256(already_sha),
            size=len(already_bytes), full_path="/Users/alice/notes/already_seen.txt",
        ),
        # 7. Online readable on NAS-HOT -> skips bextract, enqueues Stage 1 directly!
        _make_row(
            file_id=7, job_id=50, file_index=7, md5=encode_bareos_sha256(online_sha),
            size=len(online_bytes), full_path="/Users/alice/notes/online.txt",
        ),
        # 8 & 9. Brand-new Tier 2 files ONLY in Bareos DiskPool -> batch extracted!
        _make_row(
            file_id=8, job_id=50, file_index=8, md5=encode_bareos_sha256(new_note_sha),
            size=len(new_note_bytes), full_path="/Users/alice/notes/kyoto.txt",
        ),
        _make_row(
            file_id=9, job_id=50, file_index=9, md5=encode_bareos_sha256(new_photo_sha),
            size=len(new_photo_bytes), full_path="/Users/alice/photos/kyoto.jpg",
        ),
    ]

    extracted_payloads = {
        "Users/alice/notes/kyoto.txt": new_note_bytes,
        "Users/alice/photos/kyoto.jpg": new_photo_bytes,
    }
    bextract_calls: list[tuple[list[str], str]] = []

    def _fake_bextract(cmd: Sequence[str]) -> subprocess.CompletedProcess[str]:
        cmd_list = [str(c) for c in cmd]
        bsr_idx = cmd_list.index("-b") + 1
        bsr_text = Path(cmd_list[bsr_idx]).read_text(encoding="utf-8")
        target_dir = Path(cmd_list[-1])
        bextract_calls.append((cmd_list, bsr_text))
        for rel, content in extracted_payloads.items():
            dst = target_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(content)
        return subprocess.CompletedProcess(cmd_list, 0, stdout="ok", stderr="")

    reg = PluginRegistry()
    tika_stub = _StubStage1TextPlugin()
    proxy_stub = _StubStage1ProxyPlugin()
    reg.register(tika_stub)  # type: ignore[arg-type]
    reg.register(proxy_stub)  # type: ignore[arg-type]
    reg.register(_StubStage2QwenPlugin())  # type: ignore[arg-type]

    understander = BareosBatchUnderstander(
        store,
        cfg,
        policy,
        reader=_FakeBareosReader(rows),
        registry=reg,
        cmd_runner=_fake_bextract,
        volume_roots={"NAS-HOT": hot_root},
    )

    # Dry-run first: zero bextract calls, reports exact 2 candidates!
    dry = understander.understand(job_id=50, dry_run=True, stage1_plugins=("tika", "proxy"))
    assert dry.dry_run is True
    assert dry.batches_extracted == 0
    assert len(bextract_calls) == 0
    assert sorted(dry.selected_candidates) == ["notes/kyoto.txt", "photos/kyoto.jpg"]

    # Real run: single batch extraction for BOTH new files, all others bypassed!
    res = understander.understand(job_id=50, stage1_plugins=("tika", "proxy"))
    assert res.skipped_tape_media == 1
    assert res.skipped_no_sha256 == 1
    assert res.bypassed_tier0 == 1
    assert res.bypassed_policy_tier == 1
    assert res.skipped_too_large == 1
    assert res.bypassed_already_understood == 1
    assert res.enqueued_online_direct == 1
    assert res.batches_extracted == 1
    assert res.files_extracted == 2
    assert res.files_understood == 2
    assert res.stage2_jobs_enqueued == 2
    assert res.stage3_jobs_enqueued == 2
    assert len(bextract_calls) == 1

    # `.bsr` has ONLY FileIndex=8-9 (never tape, never Tier 0, never already-understood)
    _, bsr_used = bextract_calls[0]
    assert "FileIndex=8-9\n" in bsr_used
    assert "BAR-001" not in bsr_used
    assert "FileIndex=3" not in bsr_used
    assert "FileIndex=6" not in bsr_used

    # Verify Stage 1 enrichments & online proxy persisted, and Stage 2 queued for both
    enr_text = store.list_enrichments(new_note_sha)[0]["payload"]["text_content"]
    assert enr_text.startswith("New Bareos")
    assert len(store.list_artifacts(new_photo_sha)) == 1
    assert len(store.list_jobs(sha256=new_note_sha, stage=2)) == 1
    assert len(store.list_jobs(sha256=new_photo_sha, stage=2)) == 1
    # Verify online-hot file got direct Stage 1 job without extraction
    assert len(store.list_jobs(sha256=online_sha, stage=1)) == 1

    # Verify temporary extraction directory was completely shredded!
    assert list(extract_root.iterdir()) == []

    # Re-running the EXACT same JobId=50 MUST now 100% BYPASS both files (0 bextract calls)!
    bextract_calls.clear()
    res2 = understander.understand(job_id=50, stage1_plugins=("tika", "proxy"))
    assert res2.batches_extracted == 0
    assert res2.files_extracted == 0
    assert res2.bypassed_already_understood == 3  # already_sha + new_note + new_photo!
    assert len(bextract_calls) == 0


def test_bareos_understand_cleans_temp_on_failure_and_blocks_midflight_tier0_and_mismatch(
    tmp_path: Path,
) -> None:
    """Verifies temp cleanup on bextract failure, SHA mismatch rejection, and mid-flight Tier 0."""
    store = InMemoryCatalogStore()
    policy = load_policy(POLICY_PATH)
    artifacts_root = tmp_path / "artifacts"
    extract_root = tmp_path / "extract_tmp"
    artifacts_root.mkdir(parents=True)

    cfg = AmberindexConfig(
        paths=PathsConfig(
            nas_hot_root=tmp_path / "hot",
            staging_root=tmp_path / "staging",
            artifacts_root=artifacts_root,
        ),
        bareos=BareosSyncConfig(
            enabled=True,
            extract_temp_root=extract_root,
            understand_min_privacy_tier=2,
        ),
        privacy=PrivacyRuntimeConfig(allow_sensitive_on_local=False),
    )

    good_bytes = b"\xff\xd8\xff\xe0good-photo"
    good_sha = hashlib.sha256(good_bytes).hexdigest()
    bad_sha = hashlib.sha256(b"expected-different-content").hexdigest()

    rows = [
        _make_row(
            file_id=1, job_id=77, file_index=1, md5=encode_bareos_sha256(good_sha),
            size=len(good_bytes), full_path="/photos/race.jpg",
        ),
        _make_row(
            file_id=2, job_id=77, file_index=2, md5=encode_bareos_sha256(bad_sha),
            size=20, full_path="/photos/corrupt.jpg",
        ),
    ]

    # 1. Failing bextract MUST still shred its temp dir
    def _failing_bextract(cmd: Sequence[str]) -> subprocess.CompletedProcess[str]:
        raise subprocess.CalledProcessError(1, list(cmd), stderr="disk read error")

    reg_empty = PluginRegistry()
    reg_empty.register(_StubStage1ProxyPlugin())  # type: ignore[arg-type]
    with pytest.raises(subprocess.CalledProcessError):
        BareosBatchUnderstander(
            store, cfg, policy, reader=_FakeBareosReader(rows),
            registry=reg_empty, cmd_runner=_failing_bextract,
        ).understand(job_id=77, stage1_plugins=("proxy",))
    assert list(extract_root.iterdir()) == []

    # 2. Hash mismatch rejected + mid-flight Tier 0 downgrade aborts commit & unlinks artifact!
    def _extract_mixed(cmd: Sequence[str]) -> subprocess.CompletedProcess[str]:
        target_dir = Path(str(cmd[-1]))
        (target_dir / "photos").mkdir(parents=True, exist_ok=True)
        (target_dir / "photos" / "race.jpg").write_bytes(good_bytes)
        (target_dir / "photos" / "corrupt.jpg").write_bytes(b"TAMPERED-BYTES")
        return subprocess.CompletedProcess(list(cmd), 0, stdout="ok", stderr="")

    def _downgrade_midflight(ctx: ExtractionContext) -> None:
        store.upsert_object(
            sha256=ctx.sha256,
            size_bytes=ctx.size_bytes,
            mime_type=ctx.mime_type,
            privacy_tier=PrivacyTier.TIER0_BLACKLIST,
            purge_existing_tier0=True,
        )

    reg = PluginRegistry()
    reg.register(_StubStage1ProxyPlugin(on_run=_downgrade_midflight))  # type: ignore[arg-type]

    res = BareosBatchUnderstander(
        store, cfg, policy, reader=_FakeBareosReader(rows),
        registry=reg, cmd_runner=_extract_mixed,
    ).understand(job_id=77, stage1_plugins=("proxy",))

    assert res.extraction_mismatches == 1  # corrupt.jpg rejected!
    assert res.files_understood == 0  # race.jpg blocked by atomic Tier 0 check!
    assert store.list_artifacts(good_sha) == []
    assert not (artifacts_root / good_sha[:2] / good_sha / "thumb_webp.webp").exists()
    assert list(extract_root.iterdir()) == []


def test_bareos_understand_splits_bounded_batches_and_registers_node_handler(
    tmp_path: Path,
) -> None:
    """`batch_max_files=1` splits extraction into bounded calls & node_agent exposes handler."""
    from amberindex.archiver.node_agent import build_default_archiver_handlers
    from amberindex.notify import RecordingNotifier

    store = InMemoryCatalogStore()
    policy = load_policy(POLICY_PATH)
    extract_root = tmp_path / "extract_tmp"
    cfg = AmberindexConfig(
        paths=PathsConfig(
            nas_hot_root=tmp_path / "hot",
            staging_root=tmp_path / "staging",
            artifacts_root=tmp_path / "artifacts",
        ),
        bareos=BareosSyncConfig(enabled=True, extract_temp_root=extract_root),
    )

    b1 = b"first-batch-doc"
    b2 = b"second-batch-doc"
    s1 = hashlib.sha256(b1).hexdigest()
    s2 = hashlib.sha256(b2).hexdigest()
    rows = [
        _make_row(
            file_id=1, job_id=88, file_index=1, md5=encode_bareos_sha256(s1),
            size=len(b1), full_path="/notes/b1.txt",
        ),
        _make_row(
            file_id=2, job_id=88, file_index=2, md5=encode_bareos_sha256(s2),
            size=len(b2), full_path="/notes/b2.txt",
        ),
    ]
    calls = 0

    def _fake_bextract(cmd: Sequence[str]) -> subprocess.CompletedProcess[str]:
        nonlocal calls
        calls += 1
        target_dir = Path(str(cmd[-1]))
        (target_dir / "notes").mkdir(parents=True, exist_ok=True)
        (target_dir / "notes" / "b1.txt").write_bytes(b1)
        (target_dir / "notes" / "b2.txt").write_bytes(b2)
        return subprocess.CompletedProcess(list(cmd), 0, stdout="ok", stderr="")

    reg = PluginRegistry()
    reg.register(_StubStage1TextPlugin())  # type: ignore[arg-type]

    res = BareosBatchUnderstander(
        store, cfg, policy, reader=_FakeBareosReader(rows),
        registry=reg, cmd_runner=_fake_bextract,
    ).understand(job_id=88, batch_max_files=1, stage1_plugins=("tika",))

    assert calls == 2
    assert res.batches_extracted == 2
    assert res.files_understood == 2
    assert list(extract_root.iterdir()) == []

    # Verify Archiver node_agent registers `bareos_understand` handler
    class _FakeRt:
        pass

    rt = _FakeRt()
    rt.store = store  # type: ignore[attr-defined]
    rt.config = cfg  # type: ignore[attr-defined]
    rt.policy = policy  # type: ignore[attr-defined]
    rt.notifier = RecordingNotifier()  # type: ignore[attr-defined]
    rt.tape_driver = None  # type: ignore[attr-defined]
    rt.usage_provider = None  # type: ignore[attr-defined]
    rt.volume_roots = {}  # type: ignore[attr-defined]
    handlers = build_default_archiver_handlers(rt)
    assert "bareos_understand" in handlers


def test_bareos_sql_ascii_bytes_text_decoder() -> None:
    """Bareos `SQL_ASCII` PostgreSQL text columns returned as `bytes` by psycopg3 decode cleanly."""
    from amberindex.bareos_sync import _decode_pg_text

    assert _decode_pg_text(b"File") == "File"
    assert _decode_pg_text(b"Full-0001") == "Full-0001"
    utf8_path_bytes = "/photos/京都.jpg".encode()
    assert _decode_pg_text(utf8_path_bytes) == "/photos/京都.jpg"
    assert _decode_pg_text(b"bad\xffbyte") == "bad\ufffdbyte"
    assert _decode_pg_text(None) == ""
