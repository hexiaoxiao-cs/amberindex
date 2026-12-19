"""Optional live PostgreSQL 17 + pgvector integration test suite.

Run once PostgreSQL is up (`docker compose up -d` or Proxmox LXC):
    ARCHVAULT_TEST_DB_DSN="postgresql://archvault:archvault-dev-password@127.0.0.1:5432/archvault" \
        uv run pytest tests/test_postgres_integration.py -v
"""

from __future__ import annotations

import os
from datetime import UTC, datetime

import pytest

from archvault.catalog import PostgresCatalogStore
from archvault.db import Database
from archvault.policy import PrivacyTier

TEST_DSN = os.environ.get("ARCHVAULT_TEST_DB_DSN")

pytestmark = pytest.mark.skipif(
    not TEST_DSN,
    reason="Set ARCHVAULT_TEST_DB_DSN to run live PostgreSQL 17 + pgvector integration tests.",
)


def test_postgres_migrations_skip_locked_privacy_purge_and_dual_copy_sql() -> None:
    assert TEST_DSN is not None
    with Database(TEST_DSN, min_size=1, max_size=4) as db:
        assert db.health_check() is True
        db.apply_migrations()
        store = PostgresCatalogStore(db)

        # Verify volume registration, SKIP LOCKED job claim/complete, and dual-copy SQL check
        store.register_volume(
            volume_id="PG-STAGING", driver="posix", tier="staging", status="online"
        )
        store.register_volume(
            volume_id="PG-ARC-999A", pair_id="PG-ARC-999", driver="ltfs", tier="cold"
        )
        store.register_volume(
            volume_id="PG-ARC-999B", pair_id="PG-ARC-999", driver="ltfs", tier="cold"
        )

        sha = "f" * 64
        store.upsert_object(sha256=sha, size_bytes=123, mime_type="image/jpeg", privacy_tier=2)
        store.create_staging_batch(
            batch_id="BATCH-PG-TEST-001", pair_id="PG-ARC-999", total_bytes=123
        )
        store.upsert_location(
            sha256=sha,
            volume_id="PG-STAGING",
            rel_path="photos/pg_test.jpg",
            batch_id="BATCH-PG-TEST-001",
            state="active",
        )

        # 0 cold copies -> under_replicated == 1
        assert store.count_under_replicated_files_in_batch("BATCH-PG-TEST-001") == 1

        now = datetime.now(UTC)
        store.upsert_location(
            sha256=sha,
            volume_id="PG-ARC-999A",
            rel_path="photos/pg_test.jpg",
            batch_id="BATCH-PG-TEST-001",
            verified_at=now,
            state="active",
        )
        # 1 cold copy -> still under_replicated == 1
        assert store.count_under_replicated_files_in_batch("BATCH-PG-TEST-001") == 1

        store.upsert_location(
            sha256=sha,
            volume_id="PG-ARC-999B",
            rel_path="photos/pg_test.jpg",
            batch_id="BATCH-PG-TEST-001",
            verified_at=now,
            state="active",
        )
        # 2 distinct verified cold copies -> under_replicated == 0!
        assert store.count_under_replicated_files_in_batch("BATCH-PG-TEST-001") == 0

        # Test SKIP LOCKED claim + completion
        store.enqueue_job(sha256=sha, stage=1, plugin_name="pg_test_plugin")
        claimed = store.claim_next_job(stage=1, plugin_names=("pg_test_plugin",))
        assert claimed is not None and claimed["sha256"] == sha
        store.complete_job(int(claimed["id"]), status="done")

        # Test Tier 0 downgrade purge
        store.upsert_enrichment(
            sha256=sha, plugin_name="qwen4_understand", plugin_version=1, payload={"summary": "x"}
        )
        res = store.upsert_object(
            sha256=sha,
            size_bytes=123,
            mime_type="image/jpeg",
            privacy_tier=PrivacyTier.TIER0_BLACKLIST,
        )
        assert res.effective_tier == PrivacyTier.TIER0_BLACKLIST
        assert store.list_enrichments(sha) == []
