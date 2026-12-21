"""Tests verifying plug-and-play module Protocols, centralized factories, and entry-point hooks."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import Any

import pytest

from amberindex.archiver.node_agent import (
    ArchiverNodeAgent,
    NodeControlPlaneClient,
    build_default_archiver_handlers,
)
from amberindex.bareos_sync import (
    BareosCatalogRow,
    bareos_to_base64_int,
    encode_bareos_sha256,
)
from amberindex.bareos_understand import (
    BareosBatchUnderstander,
    BareosExtractCandidate,
    DiskPoolExtractor,
)
from amberindex.catalog import InMemoryCatalogStore
from amberindex.config import AmberindexConfig
from amberindex.desensitize import DesensitizationReport, Desensitizer
from amberindex.factories import build_catalog_store, build_notifier, build_search_client
from amberindex.notify import NullNotifier, RecordingNotifier
from amberindex.plugins import build_default_registry
from amberindex.plugins.base import ExtractionContext, ExtractionResult
from amberindex.policy import PolicyConfig, PrivacyPolicy
from amberindex.projector import InMemorySearchIndexClient
from amberindex.tape.driver import MockTapeDriver
from amberindex.targets import (
    ArchiveTarget,
    LtfsTapeTarget,
    OpticalArchiveTarget,
    OpticalDiscTarget,
    RemoteNasTarget,
    RemoteSyncTarget,
    RemovableDiskTarget,
)


class _FakeEntryPoint:
    def __init__(self, name: str, obj: Any) -> None:
        self.name = name
        self._obj = obj

    def load(self) -> Any:
        return self._obj


def test_centralized_factories_swap_providers_via_entry_points(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    custom_store = InMemoryCatalogStore()
    custom_search = InMemorySearchIndexClient()
    custom_notifier = RecordingNotifier()

    ep_map = {
        "amberindex.catalog_stores": [_FakeEntryPoint("mem_store", lambda **_: custom_store)],
        "amberindex.search_clients": [
            _FakeEntryPoint("opensearch_fake", lambda **_: custom_search)
        ],
        "amberindex.notifiers": [_FakeEntryPoint("gotify_fake", lambda **_: custom_notifier)],
    }

    def fake_entry_points(*, group: str):
        return ep_map.get(group, [])

    monkeypatch.setattr(importlib_metadata, "entry_points", fake_entry_points)

    cfg = AmberindexConfig()
    cfg.database.provider = "mem_store"
    cfg.meilisearch.provider = "opensearch_fake"
    cfg.ntfy.provider = "gotify_fake"

    store, db = build_catalog_store(cfg)
    assert store is custom_store
    assert db is None
    assert build_search_client(cfg) is custom_search
    assert build_notifier(cfg) is custom_notifier

    # Disabled ntfy falls back cleanly to NullNotifier
    cfg.ntfy.provider = "ntfy"
    cfg.ntfy.enabled = False
    assert isinstance(build_notifier(cfg), NullNotifier)

    # Unknown provider fails loudly with actionable message
    cfg.meilisearch.provider = "nonexistent_engine"
    with pytest.raises(ValueError, match="amberindex.search_clients"):
        build_search_client(cfg)


def test_plugin_and_redaction_entry_points_auto_discover(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _CustomPlugin:
        name = "custom_audio_whisper"
        version = 1
        stage = 1
        min_privacy_tier = 1
        mime_prefixes = ("audio/",)

        def run(self, ctx: ExtractionContext) -> ExtractionResult:
            return ExtractionResult(payload={"transcript": "hello"})

    class _CustomRedactor:
        name = "custom_employee_id"

        def redact_text(
            self, text: str, *, report: DesensitizationReport | None = None
        ) -> str:
            if "EMP-9999" in text:
                if report is not None:
                    report.add("employee_id", 1)
                return text.replace("EMP-9999", "[REDACTED_EMP]")
            return text

    ep_map = {
        "amberindex.plugins": [_FakeEntryPoint("whisper", _CustomPlugin)],
        "amberindex.redaction_backends": [_FakeEntryPoint("emp_id", _CustomRedactor)],
    }
    monkeypatch.setattr(
        importlib_metadata, "entry_points", lambda *, group: ep_map.get(group, [])
    )

    reg = build_default_registry()
    assert "custom_audio_whisper" in reg.names_for_stage(1)

    des = Desensitizer(engine="regex")
    rep = DesensitizationReport()
    out = des.desensitize_text("Assigned to EMP-9999", report=rep)
    assert out == "Assigned to [REDACTED_EMP]"
    assert rep.counts.get("employee_id") == 1


def test_node_agent_protocol_and_handler_entry_point(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _InMemoryControlPlane:
        """Minimal `NodeControlPlaneClient` implementation without HTTP/TLS."""

        def __init__(self) -> None:
            self.tasks: list[dict[str, Any]] = [
                {"id": 7, "task_type": "custom_s3_glacier", "payload": {"bucket": "deep-vault"}}
            ]
            self.completed: list[tuple[int, dict[str, Any]]] = []
            self.heartbeats: int = 0

        def whoami(self) -> dict[str, Any]:
            return {"node_id": "test-node"}

        def heartbeat(self, **_: Any) -> dict[str, Any]:
            self.heartbeats += 1
            return {"ok": True}

        def claim_task(self, *, capabilities: list[str] | None = None) -> dict[str, Any] | None:
            return self.tasks.pop(0) if self.tasks else None

        def extend_task_lease(self, task_id: int) -> dict[str, Any]:
            return {"task_id": task_id}

        def complete_task(
            self, task_id: int, *, result: dict[str, Any] | None = None
        ) -> dict[str, Any]:
            self.completed.append((task_id, dict(result or {})))
            return {"status": "done"}

        def fail_task(self, task_id: int, *, error: str) -> dict[str, Any]:
            raise AssertionError(f"Unexpected task failure: {error}")

    client: NodeControlPlaneClient = _InMemoryControlPlane()
    monkeypatch.setattr(
        importlib_metadata,
        "entry_points",
        lambda *, group: (
            [
                _FakeEntryPoint(
                    "custom_s3_glacier",
                    lambda _rt: lambda payload: {"archived_to": payload["bucket"]},
                )
            ]
            if group == "amberindex.node_handlers"
            else []
        ),
    )

    handlers = build_default_archiver_handlers(rt=object())
    assert "custom_s3_glacier" in handlers

    cfg = AmberindexConfig()
    agent = ArchiverNodeAgent(config=cfg, client=client, handlers=handlers)
    res = agent.poll_and_execute_once()
    assert res is not None
    assert res.status == "done"
    assert res.result == {"archived_to": "deep-vault"}


def test_disk_pool_extractor_protocol_swappable(tmp_path: Path) -> None:
    payload = b"portable-extractor-test-content"
    sha = hashlib.sha256(payload).hexdigest()

    class _FakeReader:
        def fetch_file_volume_rows(self, **_: Any) -> list[BareosCatalogRow]:
            lstat_fields = [0, 1, 0o100644, 1, 0, 0, 0, len(payload), 4096, 8, 1760000000]
            lstat = " ".join(bareos_to_base64_int(v) for v in lstat_fields)
            return [
                BareosCatalogRow(
                    file_id=101,
                    job_id=42,
                    job_name="Backup-Test",
                    job_type="B",
                    job_level="F",
                    prior_job_id=0,
                    client_name="client-a",
                    volume_name="Disk-0001",
                    media_type="File",
                    pool_name="DiskPool",
                    slot=0,
                    vol_status="Append",
                    full_path="/data/notes/hello.txt",
                    lstat=lstat,
                    md5=encode_bareos_sha256(sha),
                    job_end_time=None,
                    file_index=1,
                    vol_session_id=1,
                    vol_session_time=100,
                    start_file=0,
                    end_file=0,
                    start_block=1,
                    end_block=100,
                    vol_index=1,
                )
            ]

    class _StubDiskExtractor:
        """Custom `DiskPoolExtractor` proving `bextract` can be swapped cleanly."""

        def __init__(self) -> None:
            self.called_batches = 0

        def extract_batch(
            self,
            candidates: Sequence[BareosExtractCandidate],
            *,
            batch_dir: Path,
            files_dir: Path,
            allowed_media_types: Sequence[str],
        ) -> None:
            self.called_batches += 1
            for cand in candidates:
                out = files_dir / cand.full_path.lstrip("/")
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(payload)

    class _StubStage1Plugin:
        name = "stub_meta"
        version = 1
        stage = 1
        min_privacy_tier = 1
        mime_prefixes = ("text/",)

        def run(self, ctx: ExtractionContext) -> ExtractionResult:
            return ExtractionResult(payload={"length": ctx.size_bytes})

    from amberindex.plugins.base import PluginRegistry

    cfg = AmberindexConfig()
    cfg.paths.artifacts_root = tmp_path / "artifacts"
    cfg.paths.nas_hot_root = tmp_path / "nas_hot"
    cfg.paths.staging_root = tmp_path / "staging"
    cfg.bareos.extract_temp_root = tmp_path / "tmp_extract"
    cfg.bareos.client_path_prefixes = {"client-a": "/data"}
    cfg.bareos.understand_min_privacy_tier = 1

    store = InMemoryCatalogStore()
    policy = PrivacyPolicy(PolicyConfig())
    reg = PluginRegistry()
    reg.register(_StubStage1Plugin())
    extractor: DiskPoolExtractor = _StubDiskExtractor()

    understander = BareosBatchUnderstander(
        store,
        cfg,
        policy,
        reader=_FakeReader(),
        registry=reg,
        extractor=extractor,
    )
    res = understander.understand(sync_first=False, stage1_plugins=["stub_meta"])
    assert extractor.called_batches == 1
    assert res.files_extracted == 1
    assert res.files_understood == 1


def test_all_media_targets_expose_uniform_protocol_attributes(tmp_path: Path) -> None:
    store = InMemoryCatalogStore()
    cfg = AmberindexConfig()
    policy = PrivacyPolicy(PolicyConfig())

    tape_target: ArchiveTarget = LtfsTapeTarget(
        volume_id="ARC-001A",
        store=store,
        driver=MockTapeDriver(),
        config=cfg,
        notifier=NullNotifier(),
    )
    disk_target: ArchiveTarget = RemovableDiskTarget(
        volume_id="DISK-001A",
        pair_id="DISK-001",
        mountpoint=tmp_path / "disk",
        store=store,
        config=cfg,
    )
    optical_target: OpticalArchiveTarget = OpticalDiscTarget(
        store=store, config=cfg, policy=policy
    )
    from amberindex.config import RemoteNasConfig

    remote_target: RemoteSyncTarget = RemoteNasTarget(
        remote_cfg=RemoteNasConfig(volume_id="NAS-OFFSITE", geo_zone="offsite_cn"),
        store=store,
        config=cfg,
        policy=policy,
    )

    assert (tape_target.driver_name, tape_target.media_class) == ("ltfs", "tape_ltfs")
    assert (disk_target.driver_name, disk_target.media_class) == ("disk", "hdd_offline")
    assert (optical_target.driver_name, optical_target.media_class) == ("optical", "optical_worm")
    assert (remote_target.driver_name, remote_target.media_class) == ("remote_nas", "nas_offsite")
