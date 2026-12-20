"""Milestone 5 end-to-end smoke test via `amberctl` CLI.

Exercises the complete lifecycle:
    scan -> stage -> Stage 1/2/3 workers -> tape init A & B -> mock flush Copy A
    -> mock flush Copy B -> verify eviction -> search -> locate -> restore -> verify SHA-256
    -> link-av1 -> reindex --full -> policy check -> status -> abort -> tape seal
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Sequence
from pathlib import Path

import httpx
from PIL import Image
from typer.testing import CliRunner

from amberindex.catalog import InMemoryCatalogStore
from amberindex.cli import CliRuntime, app, runtime_override
from amberindex.config import AmberindexConfig
from amberindex.notify import RecordingNotifier
from amberindex.plugins.base import PluginRegistry
from amberindex.plugins.exiftool_plugin import ExifToolPlugin
from amberindex.plugins.proxy_plugin import ProxyPlugin
from amberindex.plugins.qwen4_plugin import Qwen4EmbedderPlugin, Qwen4UnderstandPlugin
from amberindex.plugins.tika_plugin import TikaPlugin
from amberindex.policy import load_policy
from amberindex.projector import InMemorySearchIndexClient, MeilisearchProjector
from amberindex.scanner import compute_sha256
from amberindex.tape.driver import MockCartridge, MockTapeDriver
from amberindex.tape.manifest import verify_tape_manifest
from amberindex.worker import Worker

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "deploy" / "config" / "policy.example.yaml"
runner = CliRunner()


def test_amberctl_full_end_to_end_smoke(tmp_path: Path) -> None:
    cfg = AmberindexConfig()
    cfg.paths.nas_hot_root = tmp_path / "nas_hot"
    cfg.paths.staging_root = tmp_path / "staging"
    cfg.paths.artifacts_root = tmp_path / "artifacts"
    cfg.paths.ltfs_mountpoint = tmp_path / "mnt_ltfs"
    cfg.paths.abort_flag_file = tmp_path / "run" / "abort"
    cfg.paths.drive_lock_file = tmp_path / "run" / "lto9.lock"
    cfg.paths.circuit_breaker_flag_file = tmp_path / "run" / "staging_paused"
    cfg.paths.policy_file = POLICY_PATH
    cfg.tape.abort_window_seconds = 0
    cfg.tape.stenc_key_file = tmp_path / "lto9.key"
    cfg.tape.stenc_key_file.write_bytes(b"MOCK-LTO9-AES256-KEY")
    cfg.qwen4.embedding_dimensions = 4
    cfg.meilisearch.embedding_dimensions = 4
    cfg.privacy.allow_sensitive_on_local = False

    # Prepare NAS-HOT sample files (Tier 2 photo, Tier 2 note, Tier 0 tax secret)
    photo_file = cfg.paths.nas_hot_root / "photos" / "2026" / "fuji.jpg"
    photo_file.parent.mkdir(parents=True)
    Image.new("RGB", (640, 480), color=(20, 90, 180)).save(photo_file, format="JPEG")
    photo_sha = compute_sha256(photo_file)

    note_file = cfg.paths.nas_hot_root / "notes" / "lto9.md"
    note_file.parent.mkdir(parents=True)
    note_file.write_text("# LTO-9 Dual Track Notes\nKeep two verified copies.\n", encoding="utf-8")
    note_sha = compute_sha256(note_file)

    tax_file = cfg.paths.nas_hot_root / "tax" / "2026" / "ssn.txt"
    tax_file.parent.mkdir(parents=True)
    tax_file.write_text("SSN-999-00-1234", encoding="utf-8")
    tax_sha = compute_sha256(tax_file)

    # Derived online AV1 sample for Phase 2 `link-av1` check
    av1_file = cfg.paths.nas_hot_root / "videos" / "fuji_av1.mp4"
    av1_file.parent.mkdir(parents=True)
    av1_file.write_bytes(b"\x00\x00\x00\x18ftypmp42DERIVED-AV1")
    av1_sha = compute_sha256(av1_file)

    policy = load_policy(POLICY_PATH)
    store = InMemoryCatalogStore()
    meili = InMemorySearchIndexClient()
    driver = MockTapeDriver()
    notifier = RecordingNotifier()

    rt = CliRuntime(
        config=cfg,
        policy=policy,
        store=store,
        search_client=meili,
        tape_driver=driver,
        notifier=notifier,
        volume_roots={
            "NAS-HOT": cfg.paths.nas_hot_root,
            "STAGING": cfg.paths.staging_root,
        },
        embed_query_fn=lambda _: [0.2, 0.4, 0.6, 0.8],
    )

    # Mock Stage 1 & Stage 2 HTTP plugins for worker drain
    def _tika_handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json=[{"dc:title": "Note", "X-TIKA:content": req.content.decode("utf-8", "ignore")}],
        )

    def _qwen_handler(req: httpx.Request) -> httpx.Response:
        if str(req.url).endswith("/chat/completions"):
            content = json.dumps(
                {
                    "doc_type": "photo",
                    "summary": "Mount Fuji archive photo and LTO-9 notes",
                    "entities": ["Mount Fuji", "LTO-9"],
                    "tags": ["fuji", "archive"],
                    "inferred_date": "2026-05",
                    "extracted_key_text": "",
                }
            )
            return httpx.Response(
                200,
                json={"model": "qwen4-vl-local", "choices": [{"message": {"content": content}}]},
            )
        return httpx.Response(
            200,
            json={"model": "qwen4-embed-local", "data": [{"embedding": [0.2, 0.4, 0.6, 0.8]}]},
        )

    def _mock_ffmpeg(cmd: Sequence[str]) -> subprocess.CompletedProcess[str]:
        if cmd[0] == "ffprobe":
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        out_path = Path(cmd[-1])
        out_path.parent.mkdir(parents=True, exist_ok=True)
        Image.new("RGB", (300, 300), color=(10, 10, 10)).save(out_path, format="WEBP")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    registry = PluginRegistry()
    registry.register(
        ExifToolPlugin(metadata_runner=lambda _: {"EXIF:DateTimeOriginal": "2026:05:01"})
    )
    registry.register(
        TikaPlugin(http_client=httpx.Client(transport=httpx.MockTransport(_tika_handler)))
    )
    registry.register(ProxyPlugin(cmd_runner=_mock_ffmpeg))
    registry.register(
        Qwen4UnderstandPlugin(
            http_client=httpx.Client(transport=httpx.MockTransport(_qwen_handler))
        )
    )
    registry.register(
        Qwen4EmbedderPlugin(
            http_client=httpx.Client(transport=httpx.MockTransport(_qwen_handler))
        )
    )

    with runtime_override(rt):
        # 1. `amberctl policy check`
        r_pol = runner.invoke(app, ["policy", "check", "photos/private/passport.jpg"])
        assert r_pol.exit_code == 0
        assert "Tier 0" in r_pol.stdout

        # 2. `amberctl scan --volume NAS-HOT`
        r_scan = runner.invoke(app, ["scan", "--volume", "NAS-HOT"])
        assert r_scan.exit_code == 0
        assert "new=4" in r_scan.stdout

        # 3. `amberctl stage` (packs photos + notes + tax into uncompressed .tar bundle)
        r_stage = runner.invoke(
            app, ["stage", str(cfg.paths.nas_hot_root), "--pair", "ARC-001", "--pack-small"]
        )
        assert r_stage.exit_code == 0
        assert "Staged BATCH-" in r_stage.stdout

        # 4. Run Stage 1, Stage 2, and Stage 3 workers (unblocks `stage1_done = TRUE`)
        worker = Worker(store, registry, cfg, policy)
        worker.drain_stage(1)
        worker.drain_stage(2)
        projector = MeilisearchProjector(store, meili, embedding_dimensions=4)
        projector.configure_index()
        projector.drain()

        batches = store.list_staging_batches(pair_id="ARC-001")
        assert len(batches) == 1
        batch_id = str(batches[0]["batch_id"])
        assert batches[0]["stage1_done"] is True

        # 5. `amberctl tape init` for ARC-001A and ARC-001B
        cart_a = MockCartridge(format="blank", label=None, backing_dir=tmp_path / "tape_a")
        driver.insert_cartridge(cart_a)
        r_init_a = runner.invoke(app, ["tape", "init", "ARC-001A", "--pair", "ARC-001", "--yes"])
        assert r_init_a.exit_code == 0

        cart_b = MockCartridge(format="blank", label=None, backing_dir=tmp_path / "tape_b")
        driver.insert_cartridge(cart_b)
        r_init_b = runner.invoke(app, ["tape", "init", "ARC-001B", "--pair", "ARC-001", "--yes"])
        assert r_init_b.exit_code == 0

        # 6. Mock flush Copy A -> staging MUST NOT be evicted yet
        driver.insert_cartridge(cart_a)
        r_flush_a = runner.invoke(app, ["tape", "run-once"])
        assert r_flush_a.exit_code == 0
        assert "ltfs_flushed" in r_flush_a.stdout
        assert (cfg.paths.staging_root / "batches" / batch_id).is_dir()
        assert verify_tape_manifest(cart_a.backing_dir, "ARC-001A") is True

        # 7. Mock flush Copy B -> automatic dual-copy eviction deletes staging batch!
        driver.insert_cartridge(cart_b)
        r_flush_b = runner.invoke(app, ["tape", "run-once"])
        assert r_flush_b.exit_code == 0
        assert not (cfg.paths.staging_root / "batches" / batch_id).exists()
        assert verify_tape_manifest(cart_b.backing_dir, "ARC-001B") is True

        # 8. `amberctl link-av1` + `amberctl reindex --full`
        r_link = runner.invoke(
            app, ["link-av1", photo_sha, av1_sha, "--immich-id", "immich-007", "--crf", "28"]
        )
        assert r_link.exit_code == 0

        r_reindex = runner.invoke(app, ["reindex", "--full"])
        assert r_reindex.exit_code == 0
        assert "Reindexed 4" in r_reindex.stdout

        # 9. `amberctl search` (hybrid & cold volume filter; Tier 0 secret never matches!)
        r_search = runner.invoke(
            app, ["search", "Fuji", "--vol", "ARC-001A", "--hybrid"]
        )
        assert r_search.exit_code == 0
        assert photo_sha[:16] in r_search.stdout
        assert "ARC-001A" in r_search.stdout

        r_secret = runner.invoke(app, ["search", "SSN-999-00-1234"])
        assert r_secret.exit_code == 0
        assert "Search Results (0)" in r_secret.stdout
        assert tax_sha[:16] not in r_secret.stdout

        # 10. `amberctl locate`
        r_loc = runner.invoke(app, ["locate", photo_sha])
        assert r_loc.exit_code == 0
        assert "ARC-001A" in r_loc.stdout
        assert "ARC-001B" in r_loc.stdout
        assert "av1_transcode" in r_loc.stdout

        # 11. `amberctl restore` directly from Copy A cartridge (`--mount cart_a.backing_dir`)
        restore_dir = tmp_path / "restored"
        r_restore = runner.invoke(
            app,
            [
                "restore",
                photo_sha,
                note_sha,
                "--out",
                str(restore_dir),
                "--volume",
                "ARC-001A",
                "--mount",
                str(cart_a.backing_dir),
            ],
        )
        assert r_restore.exit_code == 0
        restore_norm = " ".join(r_restore.stdout.split())
        assert "Restored 2 file(s)" in restore_norm
        assert "SHA-256 verified" in restore_norm

        restored_files = {compute_sha256(p) for p in restore_dir.rglob("*") if p.is_file()}
        assert restored_files == {photo_sha, note_sha}

        # 12. `amberctl status`, `amberctl watermark`, `amberctl abort`, `amberctl tape seal`
        assert runner.invoke(app, ["status"]).exit_code == 0
        assert runner.invoke(app, ["watermark"]).exit_code == 0
        assert runner.invoke(app, ["abort"]).exit_code == 0
        assert cfg.paths.abort_flag_file.exists()

        r_seal = runner.invoke(app, ["tape", "seal", "ARC-001"])
        assert r_seal.exit_code == 0
        assert store.get_volume("ARC-001A")["status"] == "sealed"
        assert store.get_volume("ARC-001B")["status"] == "sealed"

        # 13. `amberctl tape check-bareos` (modular directory layout)
        r_bar = runner.invoke(
            app,
            [
                "tape",
                "check-bareos",
                str(REPO_ROOT / "deploy" / "bareos" / "bareos-sd.d"),
                "--dir-conf",
                str(REPO_ROOT / "deploy" / "bareos" / "bareos-dir.d"),
            ],
        )
        assert r_bar.exit_code == 0
        assert "Bareos coexistence safeguards verified OK" in r_bar.stdout

    # 14. Self-healing DR test via `amberctl tape import-manifest` into a brand-new empty store!
    dr_store = InMemoryCatalogStore()
    dr_rt = CliRuntime(
        config=cfg,
        policy=policy,
        store=dr_store,
        search_client=InMemorySearchIndexClient(),
        tape_driver=driver,
        notifier=notifier,
    )
    with runtime_override(dr_rt):
        r_imp = runner.invoke(app, ["tape", "import-manifest", str(cart_a.backing_dir)])
        assert r_imp.exit_code == 0
        assert "Imported manifest for ARC-001A" in r_imp.stdout
        assert "checksums_verified=True" in r_imp.stdout

        dr_restore_dir = tmp_path / "dr_restored"
        r_dr_restore = runner.invoke(
            app,
            [
                "restore",
                photo_sha,
                "--out",
                str(dr_restore_dir),
                "--volume",
                "ARC-001A",
                "--mount",
                str(cart_a.backing_dir),
            ],
        )
        assert r_dr_restore.exit_code == 0
        assert "SHA-256 verified" in " ".join(r_dr_restore.stdout.split())
