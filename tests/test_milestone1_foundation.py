"""Milestone 1 foundation checks: config, SQL schema, Tika XML, and Docker Compose topology."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from amberindex.config import AmberindexConfig, Qwen4Config, WatermarkConfig, load_config
from amberindex.db import (
    Database,
    apply_object_privacy_tier,
    default_migrations_dir,
)
from amberindex.policy import PrivacyTier

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestConfigLoader:
    def test_load_example_config_yaml(self) -> None:
        cfg = load_config(REPO_ROOT / "deploy" / "config" / "amberindex.example.yaml", env={})
        assert isinstance(cfg, AmberindexConfig)
        assert cfg.paths.staging_root == Path("/mnt/tape_staging")
        assert cfg.tika.url == "http://127.0.0.1:9998"
        assert cfg.tika.skip_ocr is True
        assert cfg.meilisearch.index_name == "archive_files"
        assert cfg.watermark.warn_percent == 70.0
        assert cfg.watermark.high_percent == 85.0
        assert cfg.watermark.circuit_breaker_percent == 90.0
        assert cfg.tape.abort_window_seconds == 30
        assert cfg.tape.max_tape_usage_ratio == pytest.approx(0.93)

    def test_env_overrides_yaml_values(self) -> None:
        cfg = load_config(
            REPO_ROOT / "deploy" / "config" / "amberindex.example.yaml",
            env={
                "AMBERINDEX_DATABASE__DSN": "postgresql://u:p@127.0.0.1:5432/testdb",
                "AMBERINDEX_MEILISEARCH__API_KEY": "super-secret-key",
                "AMBERINDEX_POLICY_FILE": "/tmp/custom-policy.yaml",
                "AMBERINDEX_NTFY__ENABLED": "false",
            },
        )
        assert cfg.database.dsn == "postgresql://u:p@127.0.0.1:5432/testdb"
        assert cfg.meilisearch.api_key == "super-secret-key"
        assert cfg.paths.policy_file == Path("/tmp/custom-policy.yaml")
        assert cfg.ntfy.enabled is False

    @pytest.mark.parametrize(
        "public_url",
        [
            "https://api.openai.com/v1",
            "https://generativelanguage.googleapis.com/v1",
            "http://8.8.8.8:8000/v1",
        ],
    )
    def test_qwen4_rejects_public_internet_endpoints_by_default(self, public_url: str) -> None:
        with pytest.raises(ValidationError, match="private/local"):
            Qwen4Config(base_url=public_url)

    @pytest.mark.parametrize(
        "private_url",
        [
            "http://127.0.0.1:8000/v1",
            "http://localhost:8000/v1",
            "http://10.0.0.10:8000/v1",
            "http://192.168.1.50:8000/v1",
            "http://172.16.0.5:8000/v1",
            "http://qwen4.internal:8000/v1",
            "http://vllm:8000/v1",
        ],
    )
    def test_qwen4_accepts_private_local_endpoints(self, private_url: str) -> None:
        cfg = Qwen4Config(base_url=private_url)
        assert cfg.base_url == private_url

    def test_watermark_threshold_order_validation(self) -> None:
        with pytest.raises(ValidationError, match="warn_percent < high_percent"):
            WatermarkConfig(warn_percent=85.0, high_percent=70.0, circuit_breaker_percent=90.0)


class TestMilestone1Artifacts:
    def test_initial_schema_contains_all_required_tables_and_indexes(self) -> None:
        sql = (REPO_ROOT / "migrations" / "001_initial_schema.sql").read_text(encoding="utf-8")

        assert "CREATE EXTENSION IF NOT EXISTS vector;" in sql
        assert "CREATE EXTENSION IF NOT EXISTS pg_trgm;" in sql

        required_tables = (
            "schema_migrations",
            "volumes",
            "objects",
            "locations",
            "stat_cache",
            "artifacts",
            "enrichments",
            "object_embeddings",
            "object_relations",
            "jobs",
            "staging_batches",
        )
        for table in required_tables:
            assert f"CREATE TABLE IF NOT EXISTS {table}" in sql

        required_indexes = (
            "idx_locations_sha256_active",
            "idx_locations_vol_offset",
            "idx_locations_batch",
            "idx_jobs_runnable",
        )
        for idx in required_indexes:
            assert idx in sql

        assert "halfvec(1536)" in sql

    def test_tika_config_disables_ocr(self) -> None:
        tree = ET.parse(REPO_ROOT / "deploy" / "tika" / "tika-config.xml")
        root = tree.getroot()
        excluded = [el.attrib.get("class") for el in root.findall(".//parser-exclude")]
        assert "org.apache.tika.parser.ocr.TesseractOCRParser" in excluded

        ocr_params = [
            el.text
            for el in root.findall(".//param[@name='ocrStrategy']")
        ]
        assert ocr_params == ["no_ocr"]

    def test_docker_compose_enforces_ai_network_isolation(self) -> None:
        compose = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
        services = compose["services"]
        networks = compose["networks"]

        # Core Milestone 1 infrastructure services exist without requiring profiles
        for svc in ("postgres", "meilisearch", "tika", "ntfy"):
            assert svc in services
            assert "profiles" not in services[svc]

        assert services["postgres"]["image"] == "pgvector/pgvector:pg17"
        assert any(
            "./migrations:/docker-entrypoint-initdb.d:ro" in vol
            for vol in services["postgres"]["volumes"]
        )

        # AI network MUST be strictly internal (zero outbound internet routing)
        assert networks["amberindex_ai_internal"]["internal"] is True
        assert services["worker-stage2-ai"]["networks"] == ["amberindex_ai_internal"]


class _FakeCursor:
    def __init__(self, responses: list[object]) -> None:
        self._responses = list(responses)
        self.executed: list[tuple[str, object]] = []

    def __enter__(self) -> _FakeCursor:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def execute(self, sql: str, params: object = None) -> None:
        self.executed.append((sql.strip(), params))

    def fetchone(self) -> object:
        return self._responses.pop(0)

    def fetchall(self) -> object:
        return self._responses.pop(0)


class _FakeConn:
    def __init__(self, cursor: _FakeCursor) -> None:
        self._cursor = cursor

    def cursor(self) -> _FakeCursor:
        return self._cursor


class TestDatabaseHelpers:
    def test_default_migrations_dir_contains_initial_schema(self) -> None:
        mig_dir = default_migrations_dir()
        assert (mig_dir / "001_initial_schema.sql").is_file()

    def test_database_from_config_lazy_pool(self) -> None:
        cfg = load_config(REPO_ROOT / "deploy" / "config" / "amberindex.example.yaml", env={})
        db = Database.from_config(cfg.database, open_pool=False)
        assert db.dsn == cfg.database.dsn

    def test_apply_object_privacy_tier_downgrade_to_tier0_purges_derived_data(self) -> None:
        sha = "b" * 64
        cursor = _FakeCursor(
            responses=[
                {"privacy_tier": 2},
                [{"rel_path": "bb/" + sha + "/thumb_webp.webp"}],
            ]
        )
        result = apply_object_privacy_tier(
            _FakeConn(cursor),  # type: ignore[arg-type]
            sha256=sha,
            candidate_tier=PrivacyTier.TIER0_BLACKLIST,
        )
        assert result.previous_tier == PrivacyTier.TIER2_AI_ALLOWED
        assert result.effective_tier == PrivacyTier.TIER0_BLACKLIST
        assert result.downgraded_to_tier0 is True
        assert result.purged_artifact_paths == ("bb/" + sha + "/thumb_webp.webp",)

        sql_statements = [sql for sql, _ in cursor.executed]
        assert any("UPDATE objects SET privacy_tier" in s for s in sql_statements)
        assert any("DELETE FROM artifacts" in s for s in sql_statements)
        assert any("DELETE FROM enrichments" in s for s in sql_statements)
        assert any("DELETE FROM object_embeddings" in s for s in sql_statements)
        assert any("SET status = 'skipped'" in s for s in sql_statements)

    def test_apply_object_privacy_tier_keeps_most_restrictive_without_upgrade(self) -> None:
        sha = "c" * 64
        cursor = _FakeCursor(responses=[{"privacy_tier": 1}])
        result = apply_object_privacy_tier(
            _FakeConn(cursor),  # type: ignore[arg-type]
            sha256=sha,
            candidate_tier=PrivacyTier.TIER2_AI_ALLOWED,
        )
        assert result.previous_tier == PrivacyTier.TIER1_METADATA_ONLY
        assert result.effective_tier == PrivacyTier.TIER1_METADATA_ONLY
        assert result.downgraded_to_tier0 is False
        assert not any("DELETE FROM" in sql for sql, _ in cursor.executed)
