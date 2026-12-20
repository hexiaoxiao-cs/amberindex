"""End-to-end tests for distributed multi-Archiver node fleet & Zero-Trust mTLS communication.

Includes a REAL live TLS 1.3 Uvicorn mTLS TCP server test proving:
- Connections without a client certificate are rejected at the TLS handshake layer.
- Connections presenting a rogue/untrusted CA certificate are rejected at the TLS handshake layer.
- Cross-node identity spoofing (cert CN != heartbeat node_id) is rejected with HTTP 403.
- Heterogeneous Archiver nodes (`tape_ltfs` vs `optical_worm`) concurrently heartbeat and claim
  ONLY tasks matching their declared capabilities.
- Cross-node task hijacking (node B completing node A's claimed task) is rejected with HTTP 403.
- Certificate fingerprint pinning blocks a newly issued cert for the same CN from impersonating.
- Immediate PostgreSQL revocation and CA-signed CRL revocation both block access immediately.
- PostgreSQL `Database.from_config()` supports native mTLS `sslmode=verify-full` + `0600` guard.
"""

from __future__ import annotations

import os
import socket
import ssl
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from amberindex.archiver.node_agent import ArchiverNodeAgent, MtlsNodeClient
from amberindex.catalog import InMemoryCatalogStore
from amberindex.cli import CliRuntime, app, runtime_override
from amberindex.config import AmberindexConfig, DatabaseConfig
from amberindex.db import Database
from amberindex.mtls import build_mtls_uvicorn_config
from amberindex.notify import RecordingNotifier
from amberindex.pki import (
    assert_private_key_permissions,
    init_ca,
    inspect_cert,
    issue_node_cert,
    issue_server_cert,
    load_revoked_serials,
    revoke_cert,
)
from amberindex.policy import load_policy
from amberindex.projector import InMemorySearchIndexClient
from amberindex.web.app import WebServices, create_app, create_node_rpc_app

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "deploy" / "config" / "policy.example.yaml"
runner = CliRunner()


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_for_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"mTLS server did not start listening on 127.0.0.1:{port}")


def test_pki_ca_server_node_certs_permissions_and_crl(tmp_path: Path) -> None:
    pki_dir = tmp_path / "pki"
    ca = init_ca(pki_dir)
    assert ca.cert_path.is_file()
    assert ca.key_path.is_file()
    assert (ca.key_path.stat().st_mode & 0o777) == 0o600

    # Refuses accidental CA overwrite unless force=True
    with pytest.raises(FileExistsError):
        init_ca(pki_dir)

    srv = issue_server_cert(pki_dir, common_name="amber-core", san_ips=("127.0.0.1",))
    srv_info = inspect_cert(srv.cert_path)
    assert srv_info.common_name == "amber-core"
    assert srv_info.is_ca is False
    assert "IP:127.0.0.1" in srv_info.sans

    node_a = issue_node_cert(pki_dir, node_id="archiver-tape-01", role="archiver")
    node_b = issue_node_cert(pki_dir, node_id="archiver-bluray-01", role="archiver")
    info_a = inspect_cert(node_a.cert_path)
    assert info_a.common_name == "archiver-tape-01"
    assert info_a.role == "archiver"
    assert info_a.fingerprint_sha256 == node_a.fingerprint_sha256

    # Broad key permissions MUST be rejected
    os.chmod(node_b.key_path, 0o644)
    with pytest.raises(PermissionError, match="chmod 0600"):
        assert_private_key_permissions(node_b.key_path)
    os.chmod(node_b.key_path, 0o600)

    # Revoking node B adds serial to CA-signed CRL
    crl_path, rev_serial = revoke_cert(pki_dir, cert_path=node_b.cert_path)
    revoked = load_revoked_serials(crl_path, ca_cert_path=ca.cert_path)
    assert int(rev_serial, 16) in revoked
    assert int(node_a.serial_hex, 16) not in revoked


def test_real_live_mtls_multi_archiver_fleet_e2e(tmp_path: Path) -> None:
    """Real TCP + TLS 1.3 mTLS handshake, multi-node capability routing, pinning & revocation."""
    pki_dir = tmp_path / "pki"
    ca = init_ca(pki_dir)
    srv = issue_server_cert(
        pki_dir,
        common_name="amber-core",
        san_dns=("localhost",),
        san_ips=("127.0.0.1",),
    )
    tape_cert = issue_node_cert(pki_dir, node_id="archiver-tape-01", role="archiver")
    bluray_cert = issue_node_cert(pki_dir, node_id="archiver-bluray-01", role="archiver")

    # Separate untrusted Rogue CA for negative handshake test
    rogue_dir = tmp_path / "rogue_pki"
    init_ca(rogue_dir, common_name="Rogue CA")
    rogue_cert = issue_node_cert(rogue_dir, node_id="archiver-tape-01", role="archiver")

    cfg = AmberindexConfig()
    cfg.paths.nas_hot_root = tmp_path / "nas_hot"
    cfg.paths.staging_root = tmp_path / "staging"
    cfg.paths.artifacts_root = tmp_path / "artifacts"
    cfg.paths.policy_file = POLICY_PATH
    cfg.mtls.enabled = True
    cfg.mtls.pki_dir = pki_dir
    cfg.mtls.ca_cert = ca.cert_path
    cfg.mtls.server_cert = srv.cert_path
    cfg.mtls.server_key = srv.key_path
    cfg.mtls.crl_file = pki_dir / "crl.pem"
    cfg.mtls.min_tls_version = "TLSv1.2"

    store = InMemoryCatalogStore()
    policy = load_policy(POLICY_PATH)
    meili = InMemorySearchIndexClient()
    notifier = RecordingNotifier()
    web_svc = WebServices(
        config=cfg, policy=policy, store=store, search_client=meili, notifier=notifier
    )

    port = _free_tcp_port()
    rpc_app = create_node_rpc_app(services=web_svc)
    u_cfg = build_mtls_uvicorn_config(
        rpc_app, cfg.mtls, host="127.0.0.1", port=port, log_level="warning"
    )
    server = uvicorn.Server(u_cfg)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    _wait_for_port(port)

    base_url = f"https://127.0.0.1:{port}"
    try:
        tls_errors = (
            httpx.ConnectError,
            httpx.ReadError,
            httpx.RemoteProtocolError,
            ssl.SSLError,
        )
        # 1. Negative: client WITHOUT client cert MUST fail TLS handshake
        no_cert_ctx = ssl.create_default_context(cafile=str(ca.cert_path))
        with (
            httpx.Client(base_url=base_url, verify=no_cert_ctx, trust_env=False) as plain_client,
            pytest.raises(tls_errors),
        ):
            plain_client.get("/api/node-rpc/whoami")

        # 2. Negative: client presenting cert signed by a ROGUE CA MUST fail TLS handshake
        with (
            MtlsNodeClient(
                base_url=base_url,
                ca_cert=ca.cert_path,
                client_cert=rogue_cert.cert_path,
                client_key=rogue_cert.key_path,
                min_tls_version="TLSv1.2",
            ) as rogue_client,
            pytest.raises(tls_errors),
        ):
            rogue_client.whoami()

        # 3. Positive: TWO heterogeneous Archiver nodes authenticate over real mTLS
        with (
            MtlsNodeClient(
                base_url=base_url,
                ca_cert=ca.cert_path,
                client_cert=tape_cert.cert_path,
                client_key=tape_cert.key_path,
                min_tls_version="TLSv1.2",
            ) as tape_client,
            MtlsNodeClient(
                base_url=base_url,
                ca_cert=ca.cert_path,
                client_cert=bluray_cert.cert_path,
                client_key=bluray_cert.key_path,
                min_tls_version="TLSv1.2",
            ) as bluray_client,
        ):
            who_tape = tape_client.whoami()
            assert who_tape["node_id"] == "archiver-tape-01"
            assert who_tape["role"] == "archiver"
            assert who_tape["fingerprint_sha256"] == tape_cert.fingerprint_sha256

            # 4. Negative: cross-node identity spoofing rejected with 403
            with pytest.raises(httpx.HTTPStatusError) as spoof_exc:
                tape_client.heartbeat(
                    node_id="archiver-bluray-01",
                    display_name="Spoofed",
                    capabilities=["optical_worm"],
                )
            assert spoof_exc.value.response.status_code == 403

            # Build real ArchiverNodeAgents for Tape Node and Blu-ray Node
            tape_cfg = cfg.model_copy(deep=True)
            tape_cfg.node_agent.node_id = "archiver-tape-01"
            tape_cfg.node_agent.display_name = "Proxmox LTO-9 Tape Node"
            tape_cfg.node_agent.capabilities = ["tape_ltfs", "restore"]
            tape_cfg.node_agent.geo_zone = "home"

            bluray_cfg = cfg.model_copy(deep=True)
            bluray_cfg.node_agent.node_id = "archiver-bluray-01"
            bluray_cfg.node_agent.display_name = "Workstation M-DISC Burner"
            bluray_cfg.node_agent.capabilities = ["optical_worm"]
            bluray_cfg.node_agent.geo_zone = "home"

            executed_log: list[tuple[str, dict[str, object]]] = []

            tape_agent = ArchiverNodeAgent(
                config=tape_cfg,
                client=tape_client,
                handlers={
                    "tape_flush": lambda p: (
                        executed_log.append(("tape", p)) or {"flushed_pair": p.get("pair_id")}
                    )
                },
            )
            bluray_agent = ArchiverNodeAgent(
                config=bluray_cfg,
                client=bluray_client,
                handlers={
                    "optical_plan": lambda p: (
                        executed_log.append(("bluray", p)) or {"disc": p.get("volume_id")}
                    )
                },
            )

            tape_agent.send_heartbeat()
            bluray_agent.send_heartbeat()

            # Operator Web UI sees both nodes online with pinned cert fingerprints
            ui_client = TestClient(create_app(services=web_svc))
            nodes_resp = ui_client.get("/api/nodes").json()
            assert len(nodes_resp["nodes"]) == 2
            by_id = {n["node_id"]: n for n in nodes_resp["nodes"]}
            assert by_id["archiver-tape-01"]["health"] == "online"
            assert by_id["archiver-tape-01"]["cert_fingerprint"] == tape_cert.fingerprint_sha256
            assert by_id["archiver-bluray-01"]["capabilities"] == ["optical_worm"]

            # Dispatch 2 heterogeneous tasks via operator Web API
            hdrs = {"X-AmberIndex-Action": "1"}
            t1 = ui_client.post(
                "/api/actions/nodes/dispatch",
                headers=hdrs,
                json={
                    "task_type": "tape_flush",
                    "required_capability": "tape_ltfs",
                    "payload": {"pair_id": "ARC-001"},
                },
            )
            assert t1.status_code == 200
            t2 = ui_client.post(
                "/api/actions/nodes/dispatch",
                headers=hdrs,
                json={
                    "task_type": "optical_plan",
                    "required_capability": "optical_worm",
                    "payload": {"volume_id": "BD-001"},
                },
            )
            assert t2.status_code == 200

            # Blu-ray agent polls FIRST -> MUST only claim Task #2 (`optical_worm`), NOT Task #1!
            res_bd = bluray_agent.poll_and_execute_once()
            assert res_bd is not None
            assert res_bd.task_type == "optical_plan"
            assert res_bd.status == "done"
            assert res_bd.result == {"disc": "BD-001"}
            # Second poll returns None (Task #1 is tape_ltfs, invisible to Blu-ray node)
            assert bluray_agent.poll_and_execute_once() is None

            # Tape agent polls -> claims Task #1 (`tape_ltfs`) and completes it
            res_tape = tape_agent.poll_and_execute_once()
            assert res_tape is not None
            assert res_tape.task_type == "tape_flush"
            assert res_tape.status == "done"
            assert res_tape.result == {"flushed_pair": "ARC-001"}

            # 5. Negative: cross-node task completion hijacking rejected with 403
            t3 = store.enqueue_node_task(
                task_type="tape_flush", required_capability="tape_ltfs", payload={}
            )
            claimed = tape_client.claim_task(capabilities=["tape_ltfs"])
            assert claimed is not None and claimed["id"] == t3["id"]
            with pytest.raises(httpx.HTTPStatusError) as hijack_exc:
                bluray_client.complete_task(int(t3["id"]), result={"stolen": True})
            assert hijack_exc.value.response.status_code == 403

            # 6. Negative: re-issued cert for same CN from same CA blocked by fingerprint pin!
            reissued_dir = tmp_path / "reissued"
            reissued_tape = issue_node_cert(
                pki_dir, node_id="archiver-tape-01", role="archiver", out_dir=reissued_dir
            )
            with (
                MtlsNodeClient(
                    base_url=base_url,
                    ca_cert=ca.cert_path,
                    client_cert=reissued_tape.cert_path,
                    client_key=reissued_tape.key_path,
                    min_tls_version="TLSv1.2",
                ) as reissued_client,
                pytest.raises(httpx.HTTPStatusError) as pin_exc,
            ):
                reissued_client.whoami()
            assert pin_exc.value.response.status_code == 403
            assert "fingerprint" in pin_exc.value.response.text.lower()

            # 7. Immediate DB revocation blocks Blu-ray node immediately
            rev_resp = ui_client.post(
                "/api/actions/nodes/archiver-bluray-01/status",
                headers=hdrs,
                json={"status": "revoked"},
            )
            assert rev_resp.status_code == 200
            with pytest.raises(httpx.HTTPStatusError) as db_rev_exc:
                bluray_client.whoami()
            assert db_rev_exc.value.response.status_code == 403

            # 8. CA-signed CRL revocation blocks Tape node immediately (even on existing session)
            revoke_cert(pki_dir, cert_path=tape_cert.cert_path)
            with pytest.raises(httpx.HTTPStatusError) as crl_rev_exc:
                tape_client.whoami()
            assert crl_rev_exc.value.response.status_code == 403
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


def test_database_config_mtls_conninfo_and_key_perms(tmp_path: Path) -> None:
    pki_dir = tmp_path / "pki"
    ca = init_ca(pki_dir)
    node = issue_node_cert(pki_dir, node_id="archiver-pg-01", role="archiver")

    db_cfg = DatabaseConfig(
        dsn="postgresql://amberindex:pw@10.0.0.10:5432/amberindex",
        ssl_mode="verify-full",
        ssl_root_cert=ca.cert_path,
        ssl_cert=node.cert_path,
        ssl_key=node.key_path,
    )
    db = Database.from_config(db_cfg, open_pool=False)
    assert "sslmode=verify-full" in db.dsn
    assert str(ca.cert_path) in db.dsn
    assert str(node.cert_path) in db.dsn
    assert str(node.key_path) in db.dsn

    # Overly broad key permissions MUST fail closed
    os.chmod(node.key_path, 0o644)
    with pytest.raises(PermissionError, match="chmod 0600"):
        Database.from_config(db_cfg, open_pool=False)


def test_pki_and_node_cli_workflow(tmp_path: Path) -> None:
    pki_dir = tmp_path / "pki"
    r1 = runner.invoke(app, ["pki", "init-ca", "--pki-dir", str(pki_dir)])
    assert r1.exit_code == 0, r1.output
    r2 = runner.invoke(
        app,
        ["pki", "issue-server", "--pki-dir", str(pki_dir), "--san-ip", "127.0.0.1"],
    )
    assert r2.exit_code == 0, r2.output
    r3 = runner.invoke(
        app,
        ["pki", "issue-node", "archiver-remote-01", "--pki-dir", str(pki_dir)],
    )
    assert r3.exit_code == 0, r3.output
    r4 = runner.invoke(app, ["pki", "status", "--pki-dir", str(pki_dir)])
    assert r4.exit_code == 0 and "archiver-remote-01" in r4.output

    cfg = AmberindexConfig()
    cfg.paths.policy_file = POLICY_PATH
    store = InMemoryCatalogStore()
    store.upsert_archiver_node(
        node_id="archiver-remote-01",
        display_name="Offsite Node",
        capabilities=["remote_push"],
        geo_zone="offsite_cn",
    )
    rt = CliRuntime(
        config=cfg,
        policy=load_policy(POLICY_PATH),
        store=store,
        search_client=InMemorySearchIndexClient(),
        notifier=RecordingNotifier(),
    )
    with runtime_override(rt):
        assert runner.invoke(app, ["node", "list"]).exit_code == 0
        disp = runner.invoke(
            app,
            [
                "node",
                "dispatch",
                "remote_sync",
                "--cap",
                "remote_push",
                "--node",
                "archiver-remote-01",
            ],
        )
        assert disp.exit_code == 0, disp.output
        assert runner.invoke(app, ["node", "tasks"]).exit_code == 0
        assert runner.invoke(app, ["node", "drain", "archiver-remote-01"]).exit_code == 0
        assert store.get_archiver_node("archiver-remote-01")["status"] == "draining"  # type: ignore[index]
        assert runner.invoke(app, ["node", "revoke", "archiver-remote-01"]).exit_code == 0
        assert store.get_archiver_node("archiver-remote-01")["status"] == "revoked"  # type: ignore[index]
