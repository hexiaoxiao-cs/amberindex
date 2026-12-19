"""Optional live PostgreSQL 17 + pgvector integration test suite.

Executed automatically in GitHub Actions CI (`postgres-integration` job), or locally via:
    AMBERINDEX_TEST_DB_DSN="postgresql://amberindex:dev-pass@127.0.0.1:5432/amberindex" \
        uv run pytest tests/test_postgres_integration.py -v
"""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path

import pytest

from amberindex.catalog import PostgresCatalogStore
from amberindex.db import Database
from amberindex.policy import PrivacyTier
from amberindex.tape.manifest import export_tape_manifest, import_tape_manifest

TEST_DSN = os.environ.get("AMBERINDEX_TEST_DB_DSN")

pytestmark = pytest.mark.skipif(
    not TEST_DSN,
    reason="Set AMBERINDEX_TEST_DB_DSN to run live PostgreSQL 17 + pgvector integration tests.",
)


def test_postgres_migrations_skip_locked_embeddings_privacy_purge_and_dual_copy(
    tmp_path: Path,
) -> None:
    assert TEST_DSN is not None
    with Database(TEST_DSN, min_size=1, max_size=4) as db:
        assert db.health_check() is True
        # Idempotent migrations
        db.apply_migrations()
        assert db.apply_migrations() == []

        store = PostgresCatalogStore(db)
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
            container_path="batches/BATCH-PG-TEST-001/bundle_001.tar",
            rel_path="photos/pg_test.jpg",
            data_offset=512,
            data_size=123,
            batch_id="BATCH-PG-TEST-001",
            verified_at=now,
            state="active",
        )
        # 1 cold copy -> still under_replicated == 1
        assert store.count_under_replicated_files_in_batch("BATCH-PG-TEST-001") == 1

        store.upsert_location(
            sha256=sha,
            volume_id="PG-ARC-999B",
            container_path="batches/BATCH-PG-TEST-001/bundle_001.tar",
            rel_path="photos/pg_test.jpg",
            data_offset=512,
            data_size=123,
            batch_id="BATCH-PG-TEST-001",
            verified_at=now,
            state="active",
        )
        # 2 distinct verified cold copies -> under_replicated == 0!
        assert store.count_under_replicated_files_in_batch("BATCH-PG-TEST-001") == 0

        # Verify pgvector `halfvec(1536)` insert & readback
        vec = [0.001 * (i % 10) for i in range(1536)]
        store.upsert_embedding(sha256=sha, model_id="qwen4-embed-local", embedding=vec)
        embeddings = store.list_embeddings(sha)
        assert len(embeddings) == 1
        assert len(embeddings[0]["embedding"]) == 1536

        # Verify SKIP LOCKED claim, retry, and completion
        store.enqueue_job(sha256=sha, stage=1, plugin_name="pg_test_plugin")
        claimed = store.claim_next_job(stage=1, plugin_names=("pg_test_plugin",))
        assert claimed is not None and claimed["sha256"] == sha
        assert store.fail_job(int(claimed["id"]), "transient") == "pending"
        claimed2 = store.claim_next_job(stage=1, plugin_names=("pg_test_plugin",))
        assert claimed2 is not None and claimed2["attempts"] == 2
        store.complete_job(int(claimed2["id"]), status="done")

        # Verify manifest export -> import round-trip on live PostgreSQL
        store.upsert_enrichment(
            sha256=sha,
            plugin_name="qwen4_understand",
            plugin_version=1,
            payload={"doc_type": "photo", "summary": "PG integration photo"},
        )
        ltfs_mount = tmp_path / "pg_ltfs"
        export_tape_manifest(store, volume_id="PG-ARC-999A", ltfs_mountpoint=ltfs_mount)
        imp = import_tape_manifest(store, ltfs_mountpoint=ltfs_mount)
        assert imp.volume_id == "PG-ARC-999A"
        assert imp.checksums_verified is True
        assert imp.objects_imported == 1

        # Verify Tier 0 downgrade atomically purges enrichments, artifacts, and embeddings
        store.upsert_artifact(
            sha256=sha,
            artifact_type="thumb_webp",
            rel_path="ff/" + sha + "/thumb_webp.webp",
            size_bytes=42,
        )
        res = store.upsert_object(
            sha256=sha,
            size_bytes=123,
            mime_type="image/jpeg",
            privacy_tier=PrivacyTier.TIER0_BLACKLIST,
        )
        assert res.effective_tier == PrivacyTier.TIER0_BLACKLIST
        assert res.downgraded_to_tier0 is True
        assert store.list_artifacts(sha) == []
        assert store.list_enrichments(sha) == []
        assert store.list_embeddings(sha) == []
