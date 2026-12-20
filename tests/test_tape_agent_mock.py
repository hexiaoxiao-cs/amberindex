"""Milestone 4 tests: full-auto tape-agent state machine, abort, blank rejection & watermarks."""

from __future__ import annotations

from pathlib import Path

import pytest

from amberindex.catalog import InMemoryCatalogStore
from amberindex.config import AmberindexConfig
from amberindex.notify import RecordingNotifier
from amberindex.packer import stage_path
from amberindex.policy import load_policy
from amberindex.tape.agent import TapeAgent, TapeWatcher
from amberindex.tape.bareos import verify_bareos_dir_config, verify_bareos_sd_config
from amberindex.tape.driver import (
    DiskUsage,
    MockCartridge,
    MockTapeDriver,
    _parse_bconsole_job_status,
)
from amberindex.tape.manifest import verify_tape_manifest
from amberindex.tape.watermark import BaculaUncopiedSummary, WatermarkMonitor

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "deploy" / "config" / "policy.example.yaml"


class _FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def _make_config(tmp_path: Path, *, abort_window: int = 30) -> AmberindexConfig:
    cfg = AmberindexConfig()
    cfg.paths.nas_hot_root = tmp_path / "nas_hot"
    cfg.paths.staging_root = tmp_path / "staging"
    cfg.paths.artifacts_root = tmp_path / "artifacts"
    cfg.paths.ltfs_mountpoint = tmp_path / "mnt_ltfs"
    cfg.paths.abort_flag_file = tmp_path / "run" / "abort"
    cfg.paths.drive_lock_file = tmp_path / "run" / "lto9.lock"
    cfg.paths.circuit_breaker_flag_file = tmp_path / "run" / "staging_paused"
    cfg.paths.policy_file = POLICY_PATH
    cfg.tape.abort_window_seconds = abort_window
    cfg.tape.stenc_key_file = tmp_path / "lto9.key"
    cfg.tape.stenc_key_file.write_bytes(b"MOCK-KEY-BYTES")
    return cfg


def test_blank_tape_rejected_never_auto_formatted(tmp_path: Path) -> None:
    """Invariant 4: Blank/unrecognized tapes are immediately ejected and NEVER auto-formatted."""
    cfg = _make_config(tmp_path)
    store = InMemoryCatalogStore()
    driver = MockTapeDriver(tur_failures_before_ready=2)
    notifier = RecordingNotifier()
    clock = _FakeClock()

    blank = MockCartridge(format="blank", label=None, backing_dir=tmp_path / "tape_blank")
    driver.insert_cartridge(blank)

    agent = TapeAgent(
        store,
        driver,
        cfg,
        notifier,
        sleep_fn=clock.sleep,
        monotonic_fn=clock.monotonic,
    )
    res = agent.handle_tape_insertion()

    assert res.action == "rejected_blank"
    assert not any(c.startswith("mkltfs:") for c in driver.call_log)
    # Blank tape is rejected on probe without touching hardware encryption keys
    assert not any(c.startswith("stenc_on:") for c in driver.call_log)
    assert driver.loaded_cartridge is None  # ejected
    assert driver.encryption_status.enabled is False
    assert any(
        m.priority == "high" and "amberctl tape init" in m.message
        for m in notifier.messages
    )


def test_30s_abort_window_cancels_auto_append(tmp_path: Path) -> None:
    """Touching `/run/amberindex/abort` during the 30s countdown safely aborts & ejects tape."""
    cfg = _make_config(tmp_path, abort_window=30)
    policy = load_policy(POLICY_PATH)
    store = InMemoryCatalogStore()
    driver = MockTapeDriver()
    notifier = RecordingNotifier()

    # Prepare initialized tape ARC-001A & a Stage-1-ready batch
    cart_a = MockCartridge(format="blank", label=None, backing_dir=tmp_path / "tape_a")
    driver.insert_cartridge(cart_a)

    src = tmp_path / "photos"
    src.mkdir()
    (src / "img.jpg").write_bytes(b"\xff\xd8\xff\xe0IMAGE")
    stage_path(
        source_path=src,
        staging_root=cfg.paths.staging_root,
        pair_id="ARC-001",
        store=store,
        policy=policy,
        stage1_plugins=(),
    )

    clock = _FakeClock()

    def _sleep_and_abort(secs: float) -> None:
        clock.sleep(secs)
        if clock.now >= 5.0:
            cfg.paths.abort_flag_file.parent.mkdir(parents=True, exist_ok=True)
            cfg.paths.abort_flag_file.write_text("abort")

    agent = TapeAgent(
        store,
        driver,
        cfg,
        notifier,
        sleep_fn=_sleep_and_abort,
        monotonic_fn=clock.monotonic,
    )
    agent.manual_init_tape(volume_id="ARC-001A", pair_id="ARC-001")

    # Trigger full-auto insertion; operator runs `amberctl abort` at t=5s
    res = agent.handle_tape_insertion()
    assert res.action == "aborted"
    assert res.aborted is True
    assert not any(c.startswith("ltfs_mount:") for c in driver.call_log)
    assert not cfg.paths.abort_flag_file.exists()  # flag cleaned up
    assert driver.loaded_cartridge is None  # tape ejected
    assert any("cancelled" in m.message.lower() for m in notifier.messages)


def test_full_auto_copy_a_then_copy_b_manifest_and_automatic_eviction(tmp_path: Path) -> None:
    """Simulates full encrypted Copy A -> manifest -> eject -> Copy B -> automatic eviction."""
    cfg = _make_config(tmp_path, abort_window=30)
    policy = load_policy(POLICY_PATH)
    store = InMemoryCatalogStore()
    driver = MockTapeDriver()
    notifier = RecordingNotifier()
    clock = _FakeClock()

    src = tmp_path / "dataset"
    src.mkdir()
    (src / "photo1.jpg").write_bytes(b"\xff\xd8\xff\xe0PHOTO-ONE" * 200)
    (src / "readme.txt").write_text("Long-term LTO-9 cold archive", encoding="utf-8")

    staged = stage_path(
        source_path=src,
        staging_root=cfg.paths.staging_root,
        pair_id="ARC-001",
        store=store,
        policy=policy,
        pack_small=True,
        stage1_plugins=(),
    )
    assert staged.stage1_done is True

    agent = TapeAgent(
        store,
        driver,
        cfg,
        notifier,
        sleep_fn=clock.sleep,
        monotonic_fn=clock.monotonic,
    )

    # Manually initialize Copy A and Copy B cartridges
    cart_a = MockCartridge(format="blank", label=None, backing_dir=tmp_path / "cart_a")
    driver.insert_cartridge(cart_a)
    agent.manual_init_tape(volume_id="ARC-001A", pair_id="ARC-001")

    cart_b = MockCartridge(format="blank", label=None, backing_dir=tmp_path / "cart_b")
    driver.insert_cartridge(cart_b)
    agent.manual_init_tape(volume_id="ARC-001B", pair_id="ARC-001")

    # --- Insert Copy A (ARC-001A) ---
    driver.call_log.clear()
    driver.insert_cartridge(cart_a)
    res_a = agent.handle_tape_insertion()
    assert res_a.action == "ltfs_flushed"
    assert res_a.volume_id == "ARC-001A"
    assert res_a.batches_written == (staged.batch_id,)
    assert res_a.evicted_batches == ()
    assert driver.loaded_cartridge is None
    # Verify exact hardware safety sequence: probe -> stenc --ckod -> ltfs_mount -> unmount -> eject
    probe_idx = next(i for i, c in enumerate(driver.call_log) if c.startswith("probe:"))
    stenc_idx = next(
        i for i, c in enumerate(driver.call_log) if c.startswith("stenc_on:") and "ckod=True" in c
    )
    mount_idx = next(i for i, c in enumerate(driver.call_log) if c.startswith("ltfs_mount:"))
    assert probe_idx < stenc_idx < mount_idx
    assert driver.encryption_status.enabled is False  # --ckod cleared AES key on eject
    # Manifest & SHA256SUMS exported & valid on Copy A cartridge
    assert verify_tape_manifest(cart_a.backing_dir, "ARC-001A") is True
    # Staging MUST still exist after Copy A only!
    assert staged.batch_dir.is_dir()
    assert any("Insert `ARC-001B` for Copy B" in m.message for m in notifier.messages)

    # --- Insert Copy B (ARC-001B) ---
    driver.insert_cartridge(cart_b)
    res_b = agent.handle_tape_insertion()
    assert res_b.action == "ltfs_flushed"
    assert res_b.volume_id == "ARC-001B"
    assert res_b.batches_written == (staged.batch_id,)
    assert res_b.evicted_batches == (staged.batch_id,)
    assert verify_tape_manifest(cart_b.backing_dir, "ARC-001B") is True
    # Staging batch MUST now be automatically evicted!
    assert not staged.batch_dir.exists()
    assert store.get_staging_batch(staged.batch_id)["evicted_at"] is not None


def test_tape_capacity_93_percent_overflow_and_sealed_guards(tmp_path: Path) -> None:
    """Refuses write if post-write usage exceeds 93% OR if tape status is sealed."""
    cfg = _make_config(tmp_path, abort_window=0)
    policy = load_policy(POLICY_PATH)
    store = InMemoryCatalogStore()
    driver = MockTapeDriver()
    notifier = RecordingNotifier()

    src = tmp_path / "big"
    src.mkdir()
    (src / "blob.bin").write_bytes(b"X" * 20_000)
    stage_path(
        source_path=src,
        staging_root=cfg.paths.staging_root,
        pair_id="ARC-002",
        store=store,
        policy=policy,
        stage1_plugins=(),
    )

    store.register_volume(
        volume_id="ARC-002A", pair_id="ARC-002", driver="ltfs", tier="cold", status="open"
    )
    nearly_full = MockCartridge(
        format="ltfs",
        label="ARC-002A",
        backing_dir=tmp_path / "cart_full",
        capacity_bytes=100_000,
        preexisting_used_bytes=92_000,  # adding ~20 KB exceeds 93%
    )
    driver.insert_cartridge(nearly_full)

    agent = TapeAgent(store, driver, cfg, notifier)
    res_cap = agent.handle_tape_insertion()
    assert res_cap.action == "refused_capacity"
    assert any("amberctl tape seal ARC-002" in m.message for m in notifier.messages)

    # Seal volume and verify sealed tape refuses writes
    store.update_volume_status("ARC-002A", "sealed")
    driver.insert_cartridge(nearly_full)
    res_sealed = agent.handle_tape_insertion()
    assert res_sealed.action == "refused_sealed"


def test_bareos_track1_tape_runs_copy_job_without_forcing_stenc_by_default(tmp_path: Path) -> None:
    """Inserting a Bareos BAR-xxx tape runs CopyUncopiedToTape without altering encryption."""
    cfg = _make_config(tmp_path, abort_window=0)
    store = InMemoryCatalogStore()
    driver = MockTapeDriver()
    notifier = RecordingNotifier()

    bar_cart = MockCartridge(format="bareos", label="BAR-001", backing_dir=tmp_path / "bar")
    driver.insert_cartridge(bar_cart)

    agent = TapeAgent(store, driver, cfg, notifier)
    res = agent.handle_tape_insertion()
    assert res.action == "bareos_flushed"
    assert res.volume_id == "BAR-001"
    assert driver.track1_copy_runs == ["LTO9:CopyUncopiedToTape:BAR-001"]
    assert not any(c.startswith("stenc_on:") for c in driver.call_log)
    assert driver.loaded_cartridge is None

    # Opt-in Track 1 hardware encryption enables stenc --ckod when configured
    cfg.tape.encrypt_track1_tapes = True
    driver.call_log.clear()
    driver.insert_cartridge(bar_cart)
    res_enc = agent.handle_tape_insertion()
    assert res_enc.action == "bareos_flushed"
    assert any(c.startswith("stenc_on:") and "ckod=True" in c for c in driver.call_log)
    assert driver.encryption_status.enabled is False  # cleared on eject


def test_bconsole_job_status_parser() -> None:
    ok_out = "| 1042 | CopyUncopiedToTape | 2026-12-19 | C | F | 12 | 1024 | T |"
    fail_out = "| 1043 | CopyUncopiedToTape | 2026-12-19 | C | F | 0 | 0 | E |"
    assert _parse_bconsole_job_status(ok_out) == "T"
    assert _parse_bconsole_job_status(fail_out) == "E"


def test_lxc_tape_watcher_edge_trigger_and_no_spam_loop(tmp_path: Path) -> None:
    """LXC TapeWatcher fires once on rising edge, re-arms on eject, never loops if stuck loaded."""
    cfg = _make_config(tmp_path, abort_window=0)
    store = InMemoryCatalogStore()
    driver = MockTapeDriver()
    notifier = RecordingNotifier()
    agent = TapeAgent(store, driver, cfg, notifier)
    watcher = TapeWatcher(agent, poll_interval_seconds=1.0, sleep_fn=lambda _: None)

    # 1. Empty drive -> no action
    assert watcher.poll_once() is None
    assert watcher.media_present is False

    # 2. Insert Bareos tape -> fires once, ejects, and automatically re-arms
    bar_cart = MockCartridge(format="bareos", label="BAR-009", backing_dir=tmp_path / "bar9")
    driver.insert_cartridge(bar_cart)
    res1 = watcher.poll_once()
    assert res1 is not None and res1.action == "bareos_flushed"
    assert watcher.media_present is False  # re-armed immediately after eject

    # 3. Insert tape while lock is held (tape stays loaded) -> MUST NOT re-fire until removed!
    cfg.paths.drive_lock_file.parent.mkdir(parents=True, exist_ok=True)
    import fcntl

    with cfg.paths.drive_lock_file.open("a+") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        driver.insert_cartridge(bar_cart)
        res_busy = watcher.poll_once()
        assert res_busy is not None and res_busy.action == "locked_busy"
        assert watcher.media_present is True
        # Second poll while same tape is still sitting in drive returns None (no spam!)
        assert watcher.poll_once() is None
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    # Removing tape resets falling edge; re-inserting fires again cleanly
    driver.loaded_cartridge = None
    assert watcher.poll_once() is None
    assert watcher.media_present is False
    driver.insert_cartridge(bar_cart)
    res2 = watcher.poll_once()
    assert res2 is not None and res2.action == "bareos_flushed"


def test_dynamic_watermark_70_85_90_circuit_breaker_and_bacula_alert(tmp_path: Path) -> None:
    """Tests 70%/85%/90% dynamic watermark tiers, circuit breaker lock, and Bacula reminder."""
    cfg = _make_config(tmp_path)
    policy = load_policy(POLICY_PATH)
    store = InMemoryCatalogStore()
    notifier = RecordingNotifier()
    cfg.paths.staging_root.mkdir(parents=True)

    simulated_pct = {"value": 50.0}

    def _fake_usage(_: Path) -> DiskUsage:
        total = 1_000_000
        used = int(total * simulated_pct["value"] / 100.0)
        return DiskUsage(total_bytes=total, used_bytes=used, free_bytes=total - used)

    monitor = WatermarkMonitor(
        store,
        cfg,
        notifier,
        usage_provider=_fake_usage,
        bacula_provider=lambda: BaculaUncopiedSummary(
            job_count=3, total_bytes=200 * 1024**3, oldest_job_age_days=16.0
        ),
    )

    # 50% -> green (still alerts on Bareos > 14 days)
    s50 = monitor.check()
    assert s50.level == "green"
    assert s50.circuit_breaker_active is False
    assert any("Bareos DiskPool" in m.message for m in notifier.messages)

    # 72% -> warn (default priority)
    notifier.messages.clear()
    simulated_pct["value"] = 72.0
    s72 = monitor.check()
    assert s72.level == "warn"
    assert any(m.priority == "default" and "72.0%" in m.message for m in notifier.messages)

    # 86% -> high priority
    notifier.messages.clear()
    simulated_pct["value"] = 86.0
    s86 = monitor.check()
    assert s86.level == "high"
    assert any(m.priority == "high" and "86.0%" in m.message for m in notifier.messages)

    # 91% -> urgent circuit breaker pauses new staging intake!
    notifier.messages.clear()
    simulated_pct["value"] = 91.0
    s91 = monitor.check()
    assert s91.level == "circuit_breaker"
    assert s91.circuit_breaker_active is True
    assert any(m.priority == "urgent" and "PAUSED" in m.message for m in notifier.messages)

    # Staging MUST refuse intake while circuit breaker flag is active
    sample = tmp_path / "sample.txt"
    sample.write_text("blocked", encoding="utf-8")
    with pytest.raises(RuntimeError, match="circuit breaker"):
        stage_path(
            source_path=sample,
            staging_root=cfg.paths.staging_root,
            pair_id="ARC-001",
            store=store,
            policy=policy,
            circuit_breaker_flag_file=cfg.paths.circuit_breaker_flag_file,
        )


def test_bareos_directory_and_bacula_file_preflight_verifiers(tmp_path: Path) -> None:
    """Modular Bareos deploy/bareos/*.d dirs & legacy single-file configs pass verifier."""
    bareos_sd = verify_bareos_sd_config(REPO_ROOT / "deploy" / "bareos" / "bareos-sd.d")
    assert bareos_sd.ok is True
    bareos_dir = verify_bareos_dir_config(REPO_ROOT / "deploy" / "bareos" / "bareos-dir.d")
    assert bareos_dir.ok is True
    assert bareos_dir.warnings == ()

    # Legacy single-file Bacula snippet still supported cleanly
    legacy_sd = verify_bareos_sd_config(
        REPO_ROOT / "deploy" / "bacula" / "bacula-sd.snippet.conf"
    )
    assert legacy_sd.ok is True

    bad_sd = tmp_path / "bad-sd.conf"
    bad_sd.write_text("Device { Always Open = yes\n AutomaticMount = yes\n }", encoding="utf-8")
    bad_res = verify_bareos_sd_config(bad_sd)
    assert bad_res.ok is False
    assert len(bad_res.errors) == 3
