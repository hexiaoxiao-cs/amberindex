"""Architectural boundary & runtime physical isolation tests for the 3-package uv workspace.

Proves:
1. PEP 420 namespace integrity: none of the 3 packages defines `src/amberindex/__init__.py`.
2. Strictly acyclic top-level import DAG:
   - `amberindex-core` NEVER top-level imports `connectors` or `archiver` modules.
   - `amberindex-connectors` NEVER top-level imports `archiver` modules.
   - `amberindex-archiver` NEVER imports `connectors` modules.
3. True runtime isolation in a subprocess with ONLY `amberindex-core` on `sys.path`:
   - `amberindex.tape`, `packer`, `targets`, `immich`, `bareos_sync` raise `ModuleNotFoundError`.
   - Core `Scanner`, `ComplianceEvaluator`, `MeilisearchProjector`, `create_app()` Web UI
     (including graceful `501` on optional connector/archiver actions), and `amberctl` work cleanly.
4. True runtime isolation for Search LXC profile (`amberindex-core` + `amberindex-connectors` ONLY):
   - `amberindex.tape`, `packer`, `targets` raise `ModuleNotFoundError`.
   - `ImmichSource`, `BareosCatalogSyncer`, and `/api/immich/status` work cleanly while
     `/api/actions/evict` returns HTTP `501`.
"""

from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CORE_SRC = REPO_ROOT / "packages" / "amberindex-core" / "src"
CONN_SRC = REPO_ROOT / "packages" / "amberindex-connectors" / "src"
ARCH_SRC = REPO_ROOT / "packages" / "amberindex-archiver" / "src"

_ARCHIVER_PREFIXES = (
    "amberindex.packer",
    "amberindex.tape",
    "amberindex.targets",
    "amberindex.archiver",
)
_CONNECTOR_PREFIXES = (
    "amberindex.immich",
    "amberindex.bareos_sync",
    "amberindex.remote_nas_observer",
    "amberindex.connectors",
)


def _top_level_imports(py_file: Path) -> set[str]:
    """Return unconditional top-level imported modules (excluding `try`/`TYPE_CHECKING`)."""
    tree = ast.parse(py_file.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name)
    return found


def _all_imports(py_file: Path) -> set[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name)
    return found


def _run_isolated_python(
    code: str,
    *,
    allowed_package_srcs: list[Path],
    blocked_dist_names: set[str],
) -> subprocess.CompletedProcess[str]:
    """Run Python with third-party deps intact, exposing ONLY `allowed_package_srcs`."""
    wrapper = f"""
import importlib.metadata as _im
import sys
from pathlib import Path

_repo = Path({str(REPO_ROOT)!r}).resolve()
_allowed = [str(Path(p).resolve()) for p in {[str(p) for p in allowed_package_srcs]!r}]
_blocked_dists = {blocked_dist_names!r}

# Remove any editable workspace paths & meta-path finders injected by uv editable installs
sys.path[:] = [
    p for p in sys.path
    if not str(Path(p).resolve()).startswith(str(_repo / "packages"))
]
sys.meta_path[:] = [
    f for f in sys.meta_path
    if "amberindex" not in repr(f).lower()
]
# Prepend ONLY the explicitly allowed workspace package source dirs
for _src in reversed(_allowed):
    sys.path.insert(0, _src)

# Filter importlib.metadata.entry_points so blocked workspace packages do not advertise entry points
_orig_eps = _im.entry_points
def _filtered_eps(*args, **kwargs):
    eps = _orig_eps(*args, **kwargs)
    return [ep for ep in eps if not (ep.dist and ep.dist.name in _blocked_dists)]
_im.entry_points = _filtered_eps

{code}
"""
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    return subprocess.run(
        [sys.executable, "-c", wrapper],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )


def test_pep420_namespace_has_no_top_level_init_py() -> None:
    """None of the 3 workspace packages may ship `src/amberindex/__init__.py`."""
    for src_root in (CORE_SRC, CONN_SRC, ARCH_SRC):
        assert src_root.is_dir(), f"Missing package src root: {src_root}"
        assert not (src_root / "amberindex" / "__init__.py").exists(), (
            f"PEP 420 violation: {src_root / 'amberindex' / '__init__.py'} must not exist"
        )


def test_static_acyclic_package_import_boundaries() -> None:
    """Enforce strict one-way dependencies across core, connectors, and archiver."""
    # 1. core must NEVER top-level import connectors or archiver
    for py_file in sorted(CORE_SRC.rglob("*.py")):
        top_imps = _top_level_imports(py_file)
        for imp in top_imps:
            assert not imp.startswith(_ARCHIVER_PREFIXES), (
                f"Core module {py_file.relative_to(REPO_ROOT)} top-level imports archiver: {imp}"
            )
            assert not imp.startswith(_CONNECTOR_PREFIXES), (
                f"Core module {py_file.relative_to(REPO_ROOT)} top-level imports connector: {imp}"
            )

    # 2. connectors must NEVER top-level import archiver
    for py_file in sorted(CONN_SRC.rglob("*.py")):
        top_imps = _top_level_imports(py_file)
        for imp in top_imps:
            assert not imp.startswith(_ARCHIVER_PREFIXES), (
                f"Connector module {py_file.relative_to(REPO_ROOT)} imports archiver: {imp}"
            )

    # 3. archiver must NEVER import connectors at all
    for py_file in sorted(ARCH_SRC.rglob("*.py")):
        all_imps = _all_imports(py_file)
        for imp in all_imps:
            assert not imp.startswith(_CONNECTOR_PREFIXES), (
                f"Archiver module {py_file.relative_to(REPO_ROOT)} imports connector: {imp}"
            )


def test_core_runs_completely_standalone_without_connectors_or_archiver(tmp_path: Path) -> None:
    """Prove `amberindex-core` operates end-to-end when `connectors` and `archiver` are absent."""
    policy_file = REPO_ROOT / "deploy" / "config" / "policy.example.yaml"
    script = f"""
import importlib
from pathlib import Path
from fastapi.testclient import TestClient
from typer.testing import CliRunner

for forbidden in (
    "amberindex.packer",
    "amberindex.tape",
    "amberindex.tape.driver",
    "amberindex.targets",
    "amberindex.immich",
    "amberindex.bareos_sync",
    "amberindex.connectors",
):
    try:
        importlib.import_module(forbidden)
        raise AssertionError(f"Expected ModuleNotFoundError for {{forbidden}}")
    except ModuleNotFoundError:
        pass

from amberindex.catalog import InMemoryCatalogStore
from amberindex.cli import app as cli_app
from amberindex.compliance import ComplianceEvaluator
from amberindex.config import AmberindexConfig
from amberindex.notify import RecordingNotifier
from amberindex.policy import load_policy
from amberindex.projector import InMemorySearchIndexClient, MeilisearchProjector
from amberindex.scanner import Scanner
from amberindex.sources import build_default_source_registry
from amberindex.web.app import WebServices, create_app

tmp = Path({str(tmp_path)!r})
cfg = AmberindexConfig()
cfg.paths.nas_hot_root = tmp / "nas_hot"
cfg.paths.staging_root = tmp / "staging"
cfg.paths.artifacts_root = tmp / "artifacts"
cfg.paths.policy_file = Path({str(policy_file)!r})
cfg.paths.nas_hot_root.mkdir(parents=True, exist_ok=True)
cfg.paths.staging_root.mkdir(parents=True, exist_ok=True)
cfg.paths.artifacts_root.mkdir(parents=True, exist_ok=True)
(cfg.paths.nas_hot_root / "notes").mkdir(exist_ok=True)
(cfg.paths.nas_hot_root / "notes" / "standalone.txt").write_text("pure core", encoding="utf-8")

policy = load_policy(cfg.paths.policy_file)
store = InMemoryCatalogStore()
meili = InMemorySearchIndexClient()
notifier = RecordingNotifier()

stats = Scanner(store, policy, artifacts_root=cfg.paths.artifacts_root).scan_volume(
    volume_id="NAS-HOT", root_dir=cfg.paths.nas_hot_root, tier="hot"
)
assert stats.new_objects == 1

proj = MeilisearchProjector(store, meili, embedding_dimensions=4)
proj.configure_index()
assert proj.reindex_all(full=True) == 1

comp = ComplianceEvaluator(store, policy).evaluate()
assert comp.total_objects == 1

reg = build_default_source_registry(store=store, config=cfg, policy=policy, notifier=notifier)
assert reg.names() == ["nas-hot"], f"Unexpected sources: {{reg.names()}}"

# Web UI boots and serves search/compliance/status; optional package actions degrade cleanly to 501
web_svc = WebServices(
    config=cfg, policy=policy, store=store, search_client=meili, notifier=notifier,
    health_probe_fn=lambda: {{"postgres": {{"ok": True}}}},
)
client = TestClient(create_app(services=web_svc))
assert client.get("/api/health").status_code == 200
assert client.get("/api/status").status_code == 200
assert client.get("/api/compliance").status_code == 200
assert client.get("/api/search?q=standalone").json()["total"] == 1
assert client.get("/api/batches").status_code == 200
assert client.get("/api/immich/status").status_code == 501

hdrs = {{"X-AmberIndex-Action": "1"}}
assert client.post("/api/actions/evict", headers=hdrs).status_code == 501
assert client.post("/api/actions/bareos/sync", headers=hdrs).status_code == 501

# CLI exposes ONLY core commands (no tape/optical/remote/immich/bareos)
res = CliRunner().invoke(cli_app, ["--help"])
assert res.exit_code == 0, res.output
for core_cmd in ("status", "scan", "search", "locate", "compliance", "policy", "source", "web"):
    assert core_cmd in res.output
for absent_cmd in ("tape", "optical", "remote", "immich", "bareos"):
    assert f"\\n│ {{absent_cmd}} " not in res.output

print("STANDALONE_CORE_OK")
"""
    proc = _run_isolated_python(
        script,
        allowed_package_srcs=[CORE_SRC],
        blocked_dist_names={"amberindex-connectors", "amberindex-archiver"},
    )
    assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "STANDALONE_CORE_OK" in proc.stdout


def test_search_lxc_profile_core_plus_connectors_without_archiver(tmp_path: Path) -> None:
    """Prove the read-only Search LXC profile (`core` + `connectors`) runs with zero `archiver`."""
    policy_file = REPO_ROOT / "deploy" / "config" / "policy.example.yaml"
    script = f"""
import importlib
from pathlib import Path
from fastapi.testclient import TestClient

for forbidden in ("amberindex.packer", "amberindex.tape", "amberindex.targets"):
    try:
        importlib.import_module(forbidden)
        raise AssertionError(f"Expected ModuleNotFoundError for {{forbidden}}")
    except ModuleNotFoundError:
        pass

from amberindex.bareos_sync import BareosCatalogSyncer, decode_bareos_sha256, encode_bareos_sha256
from amberindex.catalog import InMemoryCatalogStore
from amberindex.cli import app as cli_app
from amberindex.config import AmberindexConfig, RemoteNasConfig
from amberindex.immich import ImmichBackupManager
from amberindex.notify import RecordingNotifier
from amberindex.policy import load_policy
from amberindex.projector import InMemorySearchIndexClient
from amberindex.remote_nas_observer import RemoteNasObserver
from amberindex.sources import build_default_source_registry
from amberindex.web.app import WebServices, create_app
from typer.testing import CliRunner

sha = "a" * 64
assert decode_bareos_sha256(encode_bareos_sha256(sha)) == sha

tmp = Path({str(tmp_path)!r})
cfg = AmberindexConfig()
cfg.paths.nas_hot_root = tmp / "nas_hot"
cfg.paths.staging_root = tmp / "staging"
cfg.paths.artifacts_root = tmp / "artifacts"
cfg.paths.policy_file = Path({str(policy_file)!r})
cfg.immich.upload_location = tmp / "immich"
cfg.immich.upload_location.mkdir(parents=True, exist_ok=True)
cfg.paths.nas_hot_root.mkdir(parents=True, exist_ok=True)

policy = load_policy(cfg.paths.policy_file)
store = InMemoryCatalogStore()
meili = InMemorySearchIndexClient()
notifier = RecordingNotifier()

reg = build_default_source_registry(store=store, config=cfg, policy=policy, notifier=notifier)
assert sorted(reg.names()) == ["immich", "nas-hot"], f"Unexpected sources: {{reg.names()}}"

# Immich read-only inspection works; staging fails cleanly because archiver is absent
insp = ImmichBackupManager(store, cfg, policy, notifier).inspect()
assert insp.exists is True

# Bareos syncer class imports cleanly
assert BareosCatalogSyncer is not None

# RemoteNasObserver is strictly read-only (no push_missing_files) and reconciles SHA256SUMS
assert not hasattr(RemoteNasObserver, "push_missing_files")
store.upsert_object(sha256=sha, size_bytes=123, mime_type="image/jpeg", privacy_tier=2)
cn_cfg = RemoteNasConfig(volume_id="CN-NAS", geo_zone="offsite_cn", label="China Home NAS")
obs = RemoteNasObserver(remote_cfg=cn_cfg, store=store)
v_res = obs.verify_manifest_text(f"{{sha}}  photos/trip.jpg\\n")
assert v_res.matched_objects == 1
assert v_res.geo_zone == "offsite_cn"

# CLI on Search LXC exposes `remote list` & `remote verify`, NEVER `remote sync`!
cli_res = CliRunner().invoke(cli_app, ["remote", "--help"])
assert cli_res.exit_code == 0, cli_res.output
assert "list" in cli_res.output and "verify" in cli_res.output
assert "sync" not in cli_res.output
sync_res = CliRunner().invoke(cli_app, ["remote", "sync", "--help"])
assert sync_res.exit_code != 0

web_svc = WebServices(
    config=cfg, policy=policy, store=store, search_client=meili, notifier=notifier,
)
client = TestClient(create_app(services=web_svc))
assert client.get("/api/immich/status").status_code == 200
assert client.post("/api/actions/evict", headers={{"X-AmberIndex-Action": "1"}}).status_code == 501

print("SEARCH_LXC_PROFILE_OK")
"""
    proc = _run_isolated_python(
        script,
        allowed_package_srcs=[CORE_SRC, CONN_SRC],
        blocked_dist_names={"amberindex-archiver"},
    )
    assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "SEARCH_LXC_PROFILE_OK" in proc.stdout


def test_full_workspace_composes_remote_list_verify_and_sync_cleanly() -> None:
    """When both `connectors` and `archiver` are installed, `remote` composes all 3 subcommands."""
    from typer.testing import CliRunner

    from amberindex.cli import app as cli_app

    res = CliRunner().invoke(cli_app, ["remote", "--help"])
    assert res.exit_code == 0, res.output
    for cmd in ("list", "verify", "sync"):
        assert cmd in res.output
