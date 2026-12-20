"""Optional live PostgreSQL 17 + pgvector integration test suite.

Executed automatically in GitHub Actions CI (`postgres-integration` job), or locally via:
    AMBERINDEX_TEST_DB_DSN="postgresql://amberindex:dev-pass@127.0.0.1:5432/amberindex" \
        uv run pytest tests/test_postgres_integration.py -v
"""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from amberindex.catalog import PostgresCatalogStore
from amberindex.db import Database
from amberindex.policy import PrivacyTier

try:
    from amberindex.tape.manifest import export_tape_manifest, import_tape_manifest
except ModuleNotFoundError:  # Read-only Core LXC intentionally omits amberindex-archiver
    export_tape_manifest = None  # type: ignore[assignment]
    import_tape_manifest = None  # type: ignore[assignment]

TEST_DSN = os.environ.get("AMBERINDEX_TEST_DB_DSN")

pytestmark = pytest.mark.skipif(
    not TEST_DSN,
    reason="Set AMBERINDEX_TEST_DB_DSN to run live PostgreSQL 17 + pgvector integration tests.",
)


def _cleanup_pg_test_rows(
    db: Database,
    *,
    sha_list: list[str],
    vol_ids: list[str],
    batch_ids: list[str],
    node_ids: list[str],
) -> None:
    """Remove synthetic test rows so live DB integration runs leave zero residue."""
    with db.transaction() as cur:
        cur.execute(
            "DELETE FROM node_tasks WHERE target_node_id = ANY(%s) OR claimed_by_node_id = ANY(%s)",
            (node_ids, node_ids),
        )
        cur.execute("DELETE FROM archiver_nodes WHERE node_id = ANY(%s)", (node_ids,))
        cur.execute("DELETE FROM jobs WHERE sha256 = ANY(%s)", (sha_list,))
        cur.execute("DELETE FROM object_embeddings WHERE sha256 = ANY(%s)", (sha_list,))
        cur.execute("DELETE FROM enrichments WHERE sha256 = ANY(%s)", (sha_list,))
        cur.execute("DELETE FROM artifacts WHERE sha256 = ANY(%s)", (sha_list,))
        cur.execute(
            "DELETE FROM object_relations "
            "WHERE source_sha256 = ANY(%s) OR derived_sha256 = ANY(%s)",
            (sha_list, sha_list),
        )
        cur.execute("DELETE FROM stat_cache WHERE volume_id = ANY(%s)", (vol_ids,))
        cur.execute(
            "DELETE FROM locations WHERE sha256 = ANY(%s) OR volume_id = ANY(%s)",
            (sha_list, vol_ids),
        )
        cur.execute("DELETE FROM staging_batches WHERE batch_id = ANY(%s)", (batch_ids,))
        cur.execute("DELETE FROM objects WHERE sha256 = ANY(%s)", (sha_list,))
        cur.execute("DELETE FROM volumes WHERE volume_id = ANY(%s)", (vol_ids,))


def test_postgres_migrations_skip_locked_embeddings_privacy_purge_and_dual_copy(
    tmp_path: Path,
) -> None:
    assert TEST_DSN is not None
    sha = "f" * 64
    sha_race = "e" * 64
    vol_ids = [
        "PG-STAGING",
        "PG-ARC-999A",
        "PG-ARC-999B",
        "PG-BAR-001",
        "PG-DISK-001",
        "PG-BD-001",
        "PG-CN-NAS",
        "PG-S3-001",
        "PG-BAC-001",
    ]
    batch_ids = ["BATCH-PG-TEST-001"]
    node_ids = ["pg-test-archiver-01"]

    with Database(TEST_DSN, min_size=1, max_size=4) as db:
        assert db.health_check() is True
        # Idempotent migrations (001, 002, 003)
        db.apply_migrations()
        assert db.apply_migrations() == []

        _cleanup_pg_test_rows(
            db,
            sha_list=[sha, sha_race],
            vol_ids=vol_ids,
            batch_ids=batch_ids,
            node_ids=node_ids,
        )
        try:
            # Verify Migration 003 hardening indexes exist in PostgreSQL catalog
            with db.connection() as conn, conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT indexname
                    FROM pg_indexes
                    WHERE indexname IN (
                        'idx_jobs_runnable_v2',
                        'idx_jobs_stage_status',
                        'idx_object_relations_derived',
                        'idx_locations_volume_active'
                    )
                    """
                )
                found_indexes = {str(r["indexname"]) for r in cur.fetchall()}
            assert found_indexes == {
                "idx_jobs_runnable_v2",
                "idx_jobs_stage_status",
                "idx_object_relations_derived",
                "idx_locations_volume_active",
            }

            store = PostgresCatalogStore(db)
            # Verify Migration 003 expanded `volumes.driver` CHECK constraint across all 8 drivers
            store.register_volume(
                volume_id="PG-STAGING", driver="posix", tier="staging", status="online"
            )
            store.register_volume(
                volume_id="PG-ARC-999A", pair_id="PG-ARC-999", driver="ltfs", tier="cold"
            )
            store.register_volume(
                volume_id="PG-ARC-999B", pair_id="PG-ARC-999", driver="ltfs", tier="cold"
            )
            store.register_volume(volume_id="PG-BAC-001", driver="bacula", tier="cold")
            store.register_volume(volume_id="PG-BAR-001", driver="bareos", tier="cold")
            store.register_volume(volume_id="PG-DISK-001", driver="disk", tier="cold")
            store.register_volume(volume_id="PG-BD-001", driver="optical", tier="cold")
            store.register_volume(volume_id="PG-CN-NAS", driver="remote_nas", tier="cold")
            store.register_volume(volume_id="PG-S3-001", driver="s3", tier="cold")

            store.upsert_object(sha256=sha, size_bytes=123, mime_type="image/jpeg", privacy_tier=2)
            store.create_staging_batch(
                batch_id="BATCH-PG-TEST-001", pair_id="PG-ARC-999", total_bytes=123
            )
            assert store.has_active_staging_locations_for_batch("BATCH-PG-TEST-001") is False

            store.upsert_location(
                sha256=sha,
                volume_id="PG-STAGING",
                rel_path="photos/pg_test.jpg",
                batch_id="BATCH-PG-TEST-001",
                state="active",
            )
            assert store.get_volume_summary_stats("PG-STAGING") == (1, 123)
            assert store.find_objects_by_rel_path_and_size([("photos/pg_test.jpg", 123)]) == {
                ("photos/pg_test.jpg", 123): sha
            }
            assert len(
                store.list_active_locations_matching_patterns(
                    "PG-STAGING", prefixes=("photos/",), suffixes=(".jpg",)
                )
            ) == 1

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
            assert store.count_under_replicated_files_in_batch("BATCH-PG-TEST-001") == 0

            # Streaming compliance iterator works over live server-side cursor
            streamed = [
                r
                for r in store.iter_active_object_locations_for_compliance()
                if r["sha256"] == sha
            ]
            assert len(streamed) == 3

            # Verify pgvector `halfvec(1536)` insert & readback
            vec = [0.001 * (i % 10) for i in range(1536)]
            store.upsert_embedding(sha256=sha, model_id="qwen4-embed-local", embedding=vec)
            embeddings = store.list_embeddings(sha)
            assert len(embeddings) == 1
            assert len(embeddings[0]["embedding"]) == 1536

            # Verify Stage 3 `dirty` flag re-enqueue and max-attempt reaper on live PG 17
            store.enqueue_job(sha256=sha, stage=3, plugin_name="pg_dirty_proj")
            c3 = store.claim_next_job(stage=3, plugin_names=("pg_dirty_proj",))
            assert c3 is not None
            store.enqueue_job(sha256=sha, stage=3, plugin_name="pg_dirty_proj")
            store.complete_job(int(c3["id"]), status="done")
            c3_again = store.claim_next_job(stage=3, plugin_names=("pg_dirty_proj",))
            assert c3_again is not None and c3_again["id"] == c3["id"]
            store.complete_job(int(c3_again["id"]), status="done")
            assert store.claim_next_job(stage=3, plugin_names=("pg_dirty_proj",)) is None

            store.enqueue_job(
                sha256=sha, stage=1, plugin_name="pg_zombie_plugin", max_attempts=1
            )
            cz = store.claim_next_job(stage=1, plugin_names=("pg_zombie_plugin",))
            assert cz is not None
            with db.transaction() as cur:
                cur.execute(
                    "UPDATE jobs SET locked_until = %s WHERE id = %s",
                    (datetime.now(UTC) - timedelta(seconds=30), int(cz["id"])),
                )
            assert store.claim_next_job(stage=1, plugin_names=("pg_zombie_plugin",)) is None
            with db.connection() as conn, conn.cursor() as cur:
                cur.execute("SELECT status FROM jobs WHERE id = %s", (int(cz["id"]),))
                zrow = cur.fetchone()
            assert zrow is not None and zrow["status"] == "failed"

            # Verify atomic `commit_job_result` blocks stale writes after Tier 0 downgrade
            store.upsert_object(
                sha256=sha_race, size_bytes=50, mime_type="text/plain", privacy_tier=2
            )
            store.enqueue_job(sha256=sha_race, stage=1, plugin_name="pg_atomic_plugin")
            cr = store.claim_next_job(stage=1, plugin_names=("pg_atomic_plugin",))
            assert cr is not None
            store.upsert_object(
                sha256=sha_race,
                size_bytes=50,
                mime_type="text/plain",
                privacy_tier=PrivacyTier.TIER0_BLACKLIST,
            )
            committed, eff_tier = store.commit_job_result(
                job_id=int(cr["id"]),
                sha256=sha_race,
                plugin_name="pg_atomic_plugin",
                plugin_version=1,
                min_allowed_tier=1,
                allow_tier0=False,
                payload={"k": "v"},
            )
            assert committed is False
            assert eff_tier == PrivacyTier.TIER0_BLACKLIST
            assert store.list_enrichments(sha_race) == []

            # Verify archiver node cert unpin + lease extension + fail clears claimed_by_node_id
            store.upsert_archiver_node(
                node_id="pg-test-archiver-01",
                display_name="PG Test Archiver",
                cert_fingerprint="aa" * 32,
                capabilities=["tape_flush"],
            )
            unpinned = store.unpin_archiver_node_cert("pg-test-archiver-01")
            assert unpinned is not None and unpinned["cert_fingerprint"] is None
            task = store.enqueue_node_task(
                task_type="tape_flush",
                target_node_id="pg-test-archiver-01",
                required_capability="tape_flush",
                max_attempts=2,
            )
            ct = store.claim_next_node_task(
                node_id="pg-test-archiver-01",
                capabilities=["tape_flush"],
                lock_timeout_seconds=60,
            )
            assert ct is not None and ct["id"] == task["id"]
            assert store.extend_node_task_lease(
                int(task["id"]), node_id="pg-test-archiver-01", lock_timeout_seconds=180
            ) is True
            fail_row = store.fail_node_task(
                int(task["id"]), node_id="pg-test-archiver-01", error_message="pg-test-retry"
            )
            assert fail_row["status"] == "pending"
            t_after = store.get_node_task(int(task["id"]))
            assert t_after is not None and t_after["claimed_by_node_id"] is None

            # Verify manifest export -> import round-trip on live PostgreSQL (when archiver present)
            store.upsert_enrichment(
                sha256=sha,
                plugin_name="qwen4_understand",
                plugin_version=1,
                payload={"doc_type": "photo", "summary": "PG integration photo"},
            )
            if export_tape_manifest is not None and import_tape_manifest is not None:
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
        finally:
            _cleanup_pg_test_rows(
                db,
                sha_list=[sha, sha_race],
                vol_ids=vol_ids,
                batch_ids=batch_ids,
                node_ids=node_ids,
            )
