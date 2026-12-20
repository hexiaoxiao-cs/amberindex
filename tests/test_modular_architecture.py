"""Tests verifying full P0/P1/P2 architectural modularity and plug-and-play extensibility."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from amberindex.catalog import InMemoryCatalogStore
from amberindex.cli import CliRuntime, app, runtime_override
from amberindex.config import AmberindexConfig, EndpointLocality
from amberindex.desensitize import DesensitizationReport, build_desensitizer
from amberindex.notify import RecordingNotifier
from amberindex.packer import stage_path
from amberindex.plugins.base import ExtractionContext, ExtractionResult, PluginRegistry
from amberindex.policy import PrivacyTier, load_policy
from amberindex.projector import InMemorySearchIndexClient, MeilisearchProjector
from amberindex.scanner import Scanner, compute_sha256
from amberindex.sources import build_default_source_registry
from amberindex.tape.agent import TapeAgent
from amberindex.tape.driver import DiskUsage, MockCartridge, MockTapeDriver
from amberindex.tape.manifest import verify_tape_manifest
from amberindex.tape.restore import ElevatorRestorer
from amberindex.targets import LtfsTapeTarget, RemovableDiskTarget, TargetRegistry
from amberindex.web.app import WebServices, create_app
from amberindex.worker import Worker

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "deploy" / "config" / "policy.example.yaml"
runner = CliRunner()


# ---------------------------------------------------------------------------
# 1. Zero-edit custom ExtractorPlugin (dynamic Stage 1/2 DAG + Search Projection)
# ---------------------------------------------------------------------------


class _CustomStage1OcrPlugin:
    name = "custom_ocr"
    version = 1
    stage: Literal[1, 2] = 1
    min_privacy_tier = int(PrivacyTier.TIER1_METADATA_ONLY)
    depends_on: tuple[str, ...] = ()
    mime_prefixes = ("text/",)

    def endpoint_locality(self, config: AmberindexConfig) -> EndpointLocality:
        return "local"

    def run(self, ctx: ExtractionContext) -> ExtractionResult:
        assert ctx.source_path is not None
        return ExtractionResult(payload={"ocr_text": ctx.source_path.read_text(encoding="utf-8")})

    def to_search_fields(self, payload: dict[str, Any]) -> dict[str, Any]:
        return {"text_content": str(payload.get("ocr_text") or "")}


class _CustomStage2TaggerPlugin:
    name = "custom_tagger"
    version = 1
    stage: Literal[1, 2] = 2
    min_privacy_tier = int(PrivacyTier.TIER2_AI_ALLOWED)
    depends_on: tuple[str, ...] = ()
    mime_prefixes = ("",)

    def endpoint_locality(self, config: AmberindexConfig) -> EndpointLocality:
        return config.ai.locality

    def run(self, ctx: ExtractionContext) -> ExtractionResult:
        text = ctx.existing_enrichments.get("custom_ocr", {}).get("ocr_text", "")
        return ExtractionResult(
            payload={"summary": f"Tagged: {text[:40]}", "tags": ["custom-plugin-tag"]}
        )

    def to_search_fields(self, payload: dict[str, Any]) -> dict[str, Any]:
        return {
            "summary": payload.get("summary"),
            "tags": list(payload.get("tags") or []),
        }


class _CustomStage2DownstreamPlugin:
    name = "custom_downstream"
    version = 1
    stage: Literal[1, 2] = 2
    min_privacy_tier = int(PrivacyTier.TIER2_AI_ALLOWED)
    depends_on: tuple[str, ...] = ("custom_tagger",)
    mime_prefixes = ("",)

    def endpoint_locality(self, config: AmberindexConfig) -> EndpointLocality:
        return "local"

    def run(self, ctx: ExtractionContext) -> ExtractionResult:
        assert "custom_tagger" in ctx.existing_enrichments
        return ExtractionResult(payload={"linked_entity": "ProjectOrion"})

    def to_search_fields(self, payload: dict[str, Any]) -> dict[str, Any]:
        return {"entities": [str(payload["linked_entity"])]}


def test_custom_plugins_plug_into_scanner_worker_dag_and_projector_zero_core_edits(
    tmp_path: Path,
) -> None:
    """Dropping new Stage 1 & chained Stage 2 plugins into PluginRegistry works end-to-end."""
    cfg = AmberindexConfig()
    cfg.paths.nas_hot_root = tmp_path / "nas_hot"
    cfg.paths.artifacts_root = tmp_path / "artifacts"
    cfg.paths.ltfs_mountpoint = tmp_path / "mnt_ltfs"
    cfg.paths.policy_file = POLICY_PATH

    note = cfg.paths.nas_hot_root / "notes" / "orion.txt"
    note.parent.mkdir(parents=True)
    note.write_text("Apollo modular plugin pipeline check", encoding="utf-8")
    note_sha = compute_sha256(note)

    registry = PluginRegistry()
    registry.register(_CustomStage1OcrPlugin())
    registry.register(_CustomStage2TaggerPlugin())
    registry.register(_CustomStage2DownstreamPlugin())

    policy = load_policy(POLICY_PATH)
    store = InMemoryCatalogStore()
    scanner = Scanner(
        store,
        policy,
        artifacts_root=cfg.paths.artifacts_root,
        registry=registry,
        config=cfg,
    )
    stats = scanner.scan_volume(volume_id="NAS-HOT", root_dir=cfg.paths.nas_hot_root, tier="hot")
    assert stats.enqueued_stage1_jobs == 1

    worker = Worker(store, registry, cfg, policy)
    assert worker.drain_stage(1) == 1
    # Stage 1 finishing dynamically enqueued `custom_tagger`, then `custom_downstream`
    assert worker.drain_stage(2) == 2

    enr_names = {e["plugin_name"] for e in store.list_enrichments(note_sha)}
    assert enr_names == {"custom_ocr", "custom_tagger", "custom_downstream"}

    meili = InMemorySearchIndexClient()
    projector = MeilisearchProjector(store, meili, embedding_dimensions=4, registry=registry)
    projector.configure_index()
    projector.drain()

    # Search finds custom plugin's OCR text, custom tag, AND downstream entity!
    assert [h["id"] for h in meili.search("archive_files", "custom-plugin-tag")] == [note_sha]
    assert [h["id"] for h in meili.search("archive_files", "ProjectOrion")] == [note_sha]
    assert [h["id"] for h in meili.search("archive_files", "Apollo")] == [note_sha]


# ---------------------------------------------------------------------------
# 2. Composable RedactionBackend + Config `ai:` Alias & Dynamic Endpoints
# ---------------------------------------------------------------------------


class _CodewordRedactionBackend:
    name = "codeword"

    def redact_text(
        self, text: str, *, report: DesensitizationReport | None = None
    ) -> str:
        if "PROJECT_OMEGA" in text:
            if report is not None:
                report.add("codeword", 1)
            return text.replace("PROJECT_OMEGA", "[REDACTED_CODEWORD]")
        return text


def test_composable_redaction_backend_and_config_ai_alias() -> None:
    """Custom RedactionBackend composes cleanly; `ai:` config alias & `iter_endpoints` work."""
    des = build_desensitizer(extra_backends=[_CodewordRedactionBackend()])
    assert des.backend_names == ("regex", "codeword")
    rep = DesensitizationReport()
    out = des.desensitize_text("SSN 123-45-6789 on PROJECT_OMEGA", report=rep)
    assert out == "SSN [REDACTED_SSN] on [REDACTED_CODEWORD]"
    assert rep.counts["ssn"] == 1
    assert rep.counts["codeword"] == 1

    cfg = AmberindexConfig.model_validate(
        {
            "ai": {
                "base_url": "http://127.0.0.1:11434/v1",
                "vlm_model": "qwen-vl",
                "locality": "local",
            },
            "immich": {
                "enabled": True,
                "api_url": "http://127.0.0.1:2283",
                "locality": "local",
            },
        }
    )
    assert cfg.ai.base_url == "http://127.0.0.1:11434/v1"
    assert cfg.qwen4.base_url == "http://127.0.0.1:11434/v1"
    keys = {ep.key for ep in cfg.iter_endpoints()}
    assert {"exiftool", "proxy", "tika", "qwen4", "meilisearch", "ntfy", "web", "immich"} == keys


# ---------------------------------------------------------------------------
# 3. Unified BackupSource Registry (CLI + Web `/api/sources/*`)
# ---------------------------------------------------------------------------


def test_unified_backup_source_registry_cli_and_web(tmp_path: Path) -> None:
    """`SourceRegistry` unifies `nas-hot` and `immich` across CLI & Web `/api/sources/*`."""
    cfg = AmberindexConfig()
    cfg.paths.nas_hot_root = tmp_path / "nas_hot"
    cfg.paths.staging_root = tmp_path / "staging"
    cfg.paths.artifacts_root = tmp_path / "artifacts"
    cfg.paths.policy_file = POLICY_PATH
    cfg.immich.upload_location = tmp_path / "immich"
    (cfg.paths.nas_hot_root / "notes").mkdir(parents=True)
    (cfg.paths.nas_hot_root / "notes" / "hello.md").write_text("hi", encoding="utf-8")
    cfg.paths.staging_root.mkdir(parents=True)
    cfg.paths.artifacts_root.mkdir(parents=True)

    policy = load_policy(POLICY_PATH)
    store = InMemoryCatalogStore()
    meili = InMemorySearchIndexClient()
    notifier = RecordingNotifier()

    reg = build_default_source_registry(store=store, config=cfg, policy=policy, notifier=notifier)
    assert reg.names() == ["immich", "nas-hot"]

    rt = CliRuntime(
        config=cfg,
        policy=policy,
        store=store,
        search_client=meili,
        tape_driver=MockTapeDriver(),
        notifier=notifier,
        volume_roots={"NAS-HOT": cfg.paths.nas_hot_root},
    )
    with runtime_override(rt):
        assert "nas-hot" in runner.invoke(app, ["source", "list"]).stdout
        r_scan = runner.invoke(app, ["source", "scan", "nas-hot"])
        assert r_scan.exit_code == 0
        assert "scanned=1" in r_scan.stdout
        r_st = runner.invoke(app, ["source", "status", "nas-hot"])
        assert r_st.exit_code == 0
        assert "NAS-HOT" in r_st.stdout

    client = TestClient(
        create_app(
            services=WebServices(
                config=cfg,
                policy=policy,
                store=store,
                search_client=meili,
                notifier=notifier,
                volume_roots={"NAS-HOT": cfg.paths.nas_hot_root},
                usage_provider=lambda _: DiskUsage(1_000_000, 100_000, 900_000),
                health_probe_fn=lambda: {"postgres": {"ok": True}},
            )
        )
    )
    srcs = client.get("/api/sources").json()["sources"]
    assert {s["name"] for s in srcs} == {"nas-hot", "immich"}
    assert client.get("/api/sources/nas-hot/status").json()["included_files"] == 1
    assert client.post("/api/actions/sources/nas-hot/scan").status_code == 403
    r_ok = client.post(
        "/api/actions/sources/nas-hot/scan", headers={"X-AmberIndex-Action": "1"}
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["scanned_files"] == 1


# ---------------------------------------------------------------------------
# 4. Storage-Agnostic Cold ArchiveTarget: LTO-9 Copy A + Offline Cold HDD Copy B!
# ---------------------------------------------------------------------------


def test_cross_media_dual_copy_lto_copy_a_plus_removable_disk_copy_b(tmp_path: Path) -> None:
    """Copy A on LTO-9 LTFS tape + Copy B on offline cold HDD unlocks Dual-Copy Eviction Lock!"""
    cfg = AmberindexConfig()
    cfg.paths.nas_hot_root = tmp_path / "nas_hot"
    cfg.paths.staging_root = tmp_path / "staging"
    cfg.paths.artifacts_root = tmp_path / "artifacts"
    cfg.paths.ltfs_mountpoint = tmp_path / "mnt_ltfs"
    cfg.paths.abort_flag_file = tmp_path / "run" / "abort"
    cfg.paths.drive_lock_file = tmp_path / "run" / "lto9.lock"
    cfg.paths.circuit_breaker_flag_file = tmp_path / "run" / "paused"
    cfg.paths.policy_file = POLICY_PATH
    cfg.tape.abort_window_seconds = 0
    cfg.tape.stenc_key_file = tmp_path / "lto9.key"
    cfg.tape.stenc_key_file.write_bytes(b"MOCK-KEY")

    src_dir = cfg.paths.nas_hot_root / "notes"
    src_dir.mkdir(parents=True)
    f1 = src_dir / "plan.txt"
    f1.write_text("Hybrid LTO-9 + Offline Cold Disk Archive!", encoding="utf-8")
    f1_sha = compute_sha256(f1)

    policy = load_policy(POLICY_PATH)
    store = InMemoryCatalogStore()
    notifier = RecordingNotifier()

    staged = stage_path(
        source_path=src_dir,
        staging_root=cfg.paths.staging_root,
        pair_id="ARC-001",
        store=store,
        policy=policy,
        pack_small=True,
        stage1_plugins=(),
        rel_base=cfg.paths.nas_hot_root,
    )
    assert staged.stage1_done is True

    # Copy A -> LTO-9 LTFS Tape (`ARC-001A`)
    driver = MockTapeDriver()
    tape_a_cart = MockCartridge(format="blank", label=None, backing_dir=tmp_path / "tape_a")
    driver.insert_cartridge(tape_a_cart)
    TapeAgent(store, driver, cfg, notifier).manual_init_tape(
        volume_id="ARC-001A", pair_id="ARC-001"
    )
    lto_target = LtfsTapeTarget(
        volume_id="ARC-001A", store=store, driver=driver, config=cfg, notifier=notifier
    )

    # Copy B -> Offline Removable Cold Disk (`DISK-001B`)
    cold_disk_mount = tmp_path / "cold_hdd_b"
    cold_disk_mount.mkdir()
    disk_target = RemovableDiskTarget(
        volume_id="DISK-001B",
        pair_id="ARC-001",
        mountpoint=cold_disk_mount,
        store=store,
        config=cfg,
        notifier=notifier,
        usage_provider=lambda _: DiskUsage(10_000_000_000, 100_000, 9_999_900_000),
    )

    treg = TargetRegistry()
    treg.register(lto_target)
    treg.register(disk_target)
    assert [t.volume_id for t in treg.list_targets()] == ["ARC-001A", "DISK-001B"]

    # Flush Copy A to LTFS tape -> staging MUST stay locked (1 copy only!)
    driver.insert_cartridge(tape_a_cart)
    res_a = lto_target.flush_pending_batches(copy_slot="A")
    assert res_a.batches_written == (staged.batch_id,)
    assert res_a.evicted_batches == ()
    assert staged.batch_dir.is_dir()

    # Initialize & flush Copy B to offline cold HDD via CLI `amberctl target ...`
    rt = CliRuntime(
        config=cfg,
        policy=policy,
        store=store,
        search_client=InMemorySearchIndexClient(),
        tape_driver=driver,
        notifier=notifier,
        usage_provider=lambda _: DiskUsage(10_000_000_000, 100_000, 9_999_900_000),
    )
    with runtime_override(rt):
        r_init = runner.invoke(
            app,
            [
                "target",
                "init-disk",
                "DISK-001B",
                "--pair",
                "ARC-001",
                "--mount",
                str(cold_disk_mount),
            ],
        )
        assert r_init.exit_code == 0

        r_flush = runner.invoke(
            app,
            [
                "target",
                "flush-disk",
                "DISK-001B",
                "--pair",
                "ARC-001",
                "--mount",
                str(cold_disk_mount),
                "--slot",
                "B",
            ],
        )
        assert r_flush.exit_code == 0
        assert staged.batch_id in r_flush.stdout

    # Dual-Copy Eviction Lock automatically unlocked & evicted staging!
    assert not staged.batch_dir.exists()
    # Offline cold disk carries its own verified self-healing `_catalog/` manifest!
    assert verify_tape_manifest(cold_disk_mount, "DISK-001B") is True

    # O(1) ElevatorRestorer extracts directly from offline cold HDD `DISK-001B` + verifies SHA-256!
    restorer = ElevatorRestorer(store)
    plan = restorer.plan_restore([f1_sha], preferred_volume="DISK-001B")
    restore_out = tmp_path / "restored_from_hdd"
    report = restorer.restore_volume_items(
        volume_root=cold_disk_mount, items=plan["DISK-001B"], out_dir=restore_out
    )
    assert len(report.items) == 1
    assert report.items[0].verified is True
    assert (restore_out / "notes" / "plan.txt").read_text(encoding="utf-8") == f1.read_text(
        encoding="utf-8"
    )
