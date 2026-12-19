"""Milestone 4 tests: Non-negotiable Dual-Copy Eviction Lock (Invariant 3)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from amberindex.catalog import InMemoryCatalogStore
from amberindex.config import AmberindexConfig
from amberindex.notify import RecordingNotifier
from amberindex.packer import stage_path
from amberindex.policy import load_policy
from amberindex.tape.watermark import EvictionEngine

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "deploy" / "config" / "policy.example.yaml"


def _make_config(tmp_path: Path) -> AmberindexConfig:
    cfg = AmberindexConfig()
    cfg.paths.staging_root = tmp_path / "staging"
    cfg.paths.circuit_breaker_flag_file = tmp_path / "run" / "staging_paused"
    cfg.paths.policy_file = POLICY_PATH
    return cfg


def test_eviction_blocked_at_zero_and_one_copy_allowed_only_at_two_verified_copies(
    tmp_path: Path,
) -> None:
    """Staging eviction MUST stay blocked after Copy A and execute ONLY after Copy B verifies."""
    cfg = _make_config(tmp_path)
    policy = load_policy(POLICY_PATH)
    store = InMemoryCatalogStore()
    notifier = RecordingNotifier()

    src_dir = tmp_path / "source_photos"
    src_dir.mkdir()
    (src_dir / "a.jpg").write_bytes(b"\xff\xd8\xff\xe0PHOTO-A-DATA")
    (src_dir / "b.jpg").write_bytes(b"\xff\xd8\xff\xe0PHOTO-B-DATA")

    staged = stage_path(
        source_path=src_dir,
        staging_root=cfg.paths.staging_root,
        pair_id="ARC-001",
        store=store,
        policy=policy,
        pack_small=True,
        stage1_plugins=(),
    )
    assert staged.batch_dir.is_dir()

    store.register_volume(volume_id="ARC-001A", pair_id="ARC-001", driver="ltfs", tier="cold")
    store.register_volume(volume_id="ARC-001B", pair_id="ARC-001", driver="ltfs", tier="cold")

    engine = EvictionEngine(store, cfg, notifier)

    # 0 copies -> strictly blocked
    res0 = engine.evict_eligible_batches()
    assert res0.evicted_batches == ()
    assert res0.blocked_batches[staged.batch_id] == "missing_verified_copy_a"
    assert staged.batch_dir.is_dir()

    # Record Copy A verified for all files -> still strictly blocked (only 1 copy!)
    staging_locs = store.list_locations_for_batch(
        staged.batch_id, volume_id="STAGING", active_only=True
    )
    assert len(staging_locs) == 2
    now = datetime.now(UTC)
    for loc in staging_locs:
        store.upsert_location(
            sha256=loc["sha256"],
            volume_id="ARC-001A",
            container_path=loc["container_path"],
            rel_path=loc["rel_path"],
            data_offset=loc["data_offset"],
            data_size=loc["data_size"],
            batch_id=staged.batch_id,
            verified_at=now,
            state="active",
        )
    store.record_batch_copy_verified(
        batch_id=staged.batch_id, copy_slot="A", volume_id="ARC-001A", verified_at=now
    )

    res1 = engine.evict_eligible_batches()
    assert res1.evicted_batches == ()
    assert res1.blocked_batches[staged.batch_id] == "missing_verified_copy_b"
    assert staged.batch_dir.is_dir()

    # Partial Copy B: only 1 of 2 files verified on ARC-001B, even if batch header marks Copy B!
    first_loc = staging_locs[0]
    store.upsert_location(
        sha256=first_loc["sha256"],
        volume_id="ARC-001B",
        container_path=first_loc["container_path"],
        rel_path=first_loc["rel_path"],
        data_offset=first_loc["data_offset"],
        data_size=first_loc["data_size"],
        batch_id=staged.batch_id,
        verified_at=now,
        state="active",
    )
    store.record_batch_copy_verified(
        batch_id=staged.batch_id, copy_slot="B", volume_id="ARC-001B", verified_at=now
    )

    res_partial = engine.evict_eligible_batches()
    assert res_partial.evicted_batches == ()
    assert res_partial.blocked_batches[staged.batch_id] == "under_replicated_files:1"
    assert staged.batch_dir.is_dir()

    # Unverified 2nd file on ARC-001B (verified_at=None) -> STILL strictly blocked!
    second_loc = staging_locs[1]
    store.upsert_location(
        sha256=second_loc["sha256"],
        volume_id="ARC-001B",
        container_path=second_loc["container_path"],
        rel_path=second_loc["rel_path"],
        data_offset=second_loc["data_offset"],
        data_size=second_loc["data_size"],
        batch_id=staged.batch_id,
        verified_at=None,
        state="active",
    )
    res_unverified = engine.evict_eligible_batches()
    assert res_unverified.evicted_batches == ()
    assert res_unverified.blocked_batches[staged.batch_id] == "under_replicated_files:1"
    assert staged.batch_dir.is_dir()

    # Verify 2nd file on ARC-001B -> NOW Dual-Copy Lock unlocks and evicts staging safely!
    store.upsert_location(
        sha256=second_loc["sha256"],
        volume_id="ARC-001B",
        container_path=second_loc["container_path"],
        rel_path=second_loc["rel_path"],
        data_offset=second_loc["data_offset"],
        data_size=second_loc["data_size"],
        batch_id=staged.batch_id,
        verified_at=now,
        state="active",
    )

    res2 = engine.evict_eligible_batches()
    assert res2.evicted_batches == (staged.batch_id,)
    assert res2.freed_bytes == staged.total_bytes
    assert not staged.batch_dir.exists()
    assert store.get_staging_batch(staged.batch_id)["evicted_at"] is not None

    # Staging locations marked evicted; cold tape copies remain active
    for loc in staging_locs:
        all_locs = store.list_locations_for_sha256(loc["sha256"], active_only=False)
        states = {entry["volume_id"]: entry["state"] for entry in all_locs}
        assert states == {"STAGING": "evicted", "ARC-001A": "active", "ARC-001B": "active"}

    assert any("evicted" in m.message.lower() for m in notifier.messages)


def test_eviction_blocked_if_copy_a_and_copy_b_are_same_volume(tmp_path: Path) -> None:
    """Two writes to the SAME cold volume MUST NEVER satisfy the 2-distinct-volumes lock."""
    cfg = _make_config(tmp_path)
    policy = load_policy(POLICY_PATH)
    store = InMemoryCatalogStore()
    notifier = RecordingNotifier()

    src = tmp_path / "doc.txt"
    src.write_text("hello", encoding="utf-8")
    staged = stage_path(
        source_path=src,
        staging_root=cfg.paths.staging_root,
        pair_id="ARC-001",
        store=store,
        policy=policy,
        stage1_plugins=(),
    )
    store.register_volume(volume_id="ARC-001A", pair_id="ARC-001", driver="ltfs", tier="cold")
    now = datetime.now(UTC)
    store.record_batch_copy_verified(
        batch_id=staged.batch_id, copy_slot="A", volume_id="ARC-001A", verified_at=now
    )
    store.record_batch_copy_verified(
        batch_id=staged.batch_id, copy_slot="B", volume_id="ARC-001A", verified_at=now
    )

    engine = EvictionEngine(store, cfg, notifier)
    res = engine.evict_eligible_batches()
    assert res.evicted_batches == ()
    assert res.blocked_batches[staged.batch_id] == "copy_a_and_b_same_volume"
    assert staged.batch_dir.is_dir()
