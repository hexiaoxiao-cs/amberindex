"""Tests for AmberIndex FastAPI Web UI, Tier 0 artifact blocking, search, and operations."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image

from amberindex.catalog import InMemoryCatalogStore
from amberindex.config import AmberindexConfig
from amberindex.notify import RecordingNotifier
from amberindex.policy import load_policy
from amberindex.projector import InMemorySearchIndexClient, MeilisearchProjector
from amberindex.scanner import compute_sha256
from amberindex.tape.driver import DiskUsage
from amberindex.web.app import WebServices, create_app

REPO_ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = REPO_ROOT / "deploy" / "config" / "policy.example.yaml"


def _build_test_client(
    tmp_path: Path,
    *,
    web_locality: str = "local",
    allow_sensitive_on_local: bool = True,
):
    cfg = AmberindexConfig()
    cfg.paths.nas_hot_root = tmp_path / "nas_hot"
    cfg.paths.staging_root = tmp_path / "staging"
    cfg.paths.artifacts_root = tmp_path / "artifacts"
    cfg.paths.abort_flag_file = tmp_path / "run" / "abort"
    cfg.paths.circuit_breaker_flag_file = tmp_path / "run" / "staging_paused"
    cfg.paths.policy_file = POLICY_PATH
    cfg.web.locality = "remote" if web_locality == "remote" else "local"
    cfg.privacy.allow_sensitive_on_local = allow_sensitive_on_local
    cfg.paths.nas_hot_root.mkdir(parents=True)
    cfg.paths.staging_root.mkdir(parents=True)
    cfg.paths.artifacts_root.mkdir(parents=True)

    policy = load_policy(POLICY_PATH)
    store = InMemoryCatalogStore()
    meili = InMemorySearchIndexClient()
    notifier = RecordingNotifier()

    # Seed volumes: NAS-HOT + dual cold tapes ARC-001A/B
    store.register_volume(volume_id="NAS-HOT", driver="posix", tier="hot", status="online")
    store.register_volume(
        volume_id="ARC-001A",
        pair_id="ARC-001",
        driver="ltfs",
        tier="cold",
        status="open",
        capacity_bytes=18_000_000_000_000,
        encryption_kad="KAD-001",
    )
    store.register_volume(
        volume_id="ARC-001B",
        pair_id="ARC-001",
        driver="ltfs",
        tier="cold",
        status="open",
        capacity_bytes=18_000_000_000_000,
        encryption_kad="KAD-001",
    )

    # Seed Tier 2 photo + real WebP thumbnail artifact + AI enrichment
    photo = cfg.paths.nas_hot_root / "photos" / "2026" / "kyoto.jpg"
    photo.parent.mkdir(parents=True)
    Image.new("RGB", (320, 240), color=(40, 120, 210)).save(photo, format="JPEG")
    photo_sha = compute_sha256(photo)

    store.upsert_object(
        sha256=photo_sha, size_bytes=photo.stat().st_size, mime_type="image/jpeg", privacy_tier=2
    )
    now = datetime.now(UTC)
    store.upsert_location(
        sha256=photo_sha, volume_id="NAS-HOT", rel_path="photos/2026/kyoto.jpg", state="active"
    )
    store.upsert_location(
        sha256=photo_sha,
        volume_id="ARC-001A",
        container_path="batches/BATCH-1/bundle_001.tar",
        rel_path="photos/2026/kyoto.jpg",
        data_offset=512,
        data_size=photo.stat().st_size,
        verified_at=now,
        state="active",
    )
    store.upsert_location(
        sha256=photo_sha,
        volume_id="ARC-001B",
        container_path="batches/BATCH-1/bundle_001.tar",
        rel_path="photos/2026/kyoto.jpg",
        data_offset=512,
        data_size=photo.stat().st_size,
        verified_at=now,
        state="active",
    )

    thumb_rel = f"{photo_sha[:2]}/{photo_sha}/thumb_webp.webp"
    thumb_disk = cfg.paths.artifacts_root / thumb_rel
    thumb_disk.parent.mkdir(parents=True)
    Image.new("RGB", (64, 48), color=(40, 120, 210)).save(thumb_disk, format="WEBP")
    store.upsert_artifact(
        sha256=photo_sha,
        artifact_type="thumb_webp",
        rel_path=thumb_rel,
        size_bytes=thumb_disk.stat().st_size,
    )
    store.upsert_enrichment(
        sha256=photo_sha,
        plugin_name="qwen4_understand",
        plugin_version=1,
        model_id="qwen4-vl-local",
        payload={
            "doc_type": "photo",
            "summary": "Blue Kyoto twilight photo",
            "entities": ["Kyoto"],
            "tags": ["travel", "kyoto"],
        },
    )

    # Seed Tier 0 secret file (and force-plant a rogue artifact + enrichment to test API hard gate!)
    tax = cfg.paths.nas_hot_root / "tax" / "2026" / "w2.txt"
    tax.parent.mkdir(parents=True)
    tax.write_text("SECRET SSN 123-45-6789", encoding="utf-8")
    tax_sha = compute_sha256(tax)
    store.upsert_object(
        sha256=tax_sha, size_bytes=tax.stat().st_size, mime_type="text/plain", privacy_tier=0
    )
    store.upsert_location(
        sha256=tax_sha, volume_id="NAS-HOT", rel_path="tax/2026/w2.txt", state="active"
    )
    # Plant rogue artifact/enrichment directly in store dicts to verify Web API still blocks them!
    rogue_rel = f"{tax_sha[:2]}/{tax_sha}/thumb_webp.webp"
    rogue_disk = cfg.paths.artifacts_root / rogue_rel
    rogue_disk.parent.mkdir(parents=True)
    rogue_disk.write_bytes(b"SHOULD-NEVER-BE-SERVED")
    store.artifacts[(tax_sha, "thumb_webp")] = {
        "sha256": tax_sha,
        "artifact_type": "thumb_webp",
        "rel_path": rogue_rel,
        "size_bytes": 22,
        "meta": {},
        "created_at": now,
    }
    store.enrichments[(tax_sha, "tika", 1)] = {
        "sha256": tax_sha,
        "plugin_name": "tika",
        "plugin_version": 1,
        "model_id": None,
        "prompt_hash": None,
        "token_usage": None,
        "payload": {"text_content": "SECRET SSN 123-45-6789"},
        "extracted_at": now,
    }

    projector = MeilisearchProjector(
        store,
        meili,
        embedding_dimensions=4,
        locality=cfg.meilisearch.locality,
        allow_sensitive_on_local=allow_sensitive_on_local and web_locality != "remote",
    )
    projector.reindex_all(full=True)

    services = WebServices(
        config=cfg,
        policy=policy,
        store=store,
        search_client=meili,
        notifier=notifier,
        volume_roots={"NAS-HOT": cfg.paths.nas_hot_root, "STAGING": cfg.paths.staging_root},
        usage_provider=lambda _: DiskUsage(
            total_bytes=1_000_000, used_bytes=420_000, free_bytes=580_000
        ),
        health_probe_fn=lambda: {
            "postgres": {"ok": True},
            "meilisearch": {"ok": True},
            "tika": {"ok": True},
            "ntfy": {"ok": True},
        },
    )
    app = create_app(services=services)
    return TestClient(app), cfg, store, photo_sha, tax_sha


def test_web_ui_assets_health_status_and_volumes(tmp_path: Path) -> None:
    client, _, _, _, _ = _build_test_client(tmp_path)

    r_home = client.get("/")
    assert r_home.status_code == 200
    assert "AmberIndex" in r_home.text

    assert client.get("/static/styles.css").status_code == 200
    assert client.get("/static/app.js").status_code == 200

    health = client.get("/api/health").json()
    assert health["postgres"]["ok"] is True

    status = client.get("/api/status").json()
    assert status["staging"]["usage_percent"] == 42.0
    assert status["staging"]["level"] == "green"
    assert status["catalog"]["total_objects"] == 2
    assert status["catalog"]["privacy_tiers"] == {"tier0": 1, "tier1": 0, "tier2": 1}

    vols = client.get("/api/volumes").json()["volumes"]
    assert {v["volume_id"] for v in vols} == {"NAS-HOT", "ARC-001A", "ARC-001B"}


def test_web_search_object_inspector_and_tier0_zero_leakage(tmp_path: Path) -> None:
    """When web is exposed remotely (or local sensitive is off), Tier 0 is strictly blocked."""
    client, _, _, photo_sha, tax_sha = _build_test_client(
        tmp_path, web_locality="remote", allow_sensitive_on_local=True
    )

    # Search finds Tier 2 Kyoto photo with verified 2x cold copies + thumbnail URL
    r_search = client.get("/api/search", params={"q": "Kyoto", "tier": "cold"})
    assert r_search.status_code == 200
    hits = r_search.json()["hits"]
    assert len(hits) == 1
    assert hits[0]["sha256"] == photo_sha
    assert hits[0]["verified_cold_copies"] == 2
    assert hits[0]["thumbnail_url"] == f"/api/artifacts/{photo_sha}/thumb_webp"

    # Search NEVER leaks Tier 0 secret text on remote endpoint
    assert client.get("/api/search", params={"q": "123-45-6789"}).json()["hits"] == []

    # Tier 2 object inspector returns full locations, offset, restore cmds, artifacts, enrichments
    detail2 = client.get(f"/api/objects/{photo_sha}").json()
    assert detail2["object"]["privacy_tier"] == 2
    assert len(detail2["locations"]) == 3
    assert any(loc["data_offset"] == 512 for loc in detail2["locations"])
    assert len(detail2["artifacts"]) == 1
    assert len(detail2["enrichments"]) == 1
    assert any("amberctl restore" in c["command"] for c in detail2["restore_commands"])

    # Tier 2 thumbnail serves real WebP bytes
    r_art = client.get(f"/api/artifacts/{photo_sha}/thumb_webp")
    assert r_art.status_code == 200
    assert r_art.headers["content-type"] == "image/webp"

    # Tier 0 object inspector STRICTLY omits artifacts & enrichments on remote Web UI
    detail0 = client.get(f"/api/objects/{tax_sha}").json()
    assert detail0["object"]["privacy_tier"] == 0
    assert detail0["artifacts"] == []
    assert detail0["enrichments"] == []
    assert detail0["has_embedding"] is False

    # Tier 0 artifact endpoint returns HARD 403 Forbidden on remote Web UI!
    r_art0 = client.get(f"/api/artifacts/{tax_sha}/thumb_webp")
    assert r_art0.status_code == 403


def test_web_local_sensitive_access_and_privacy_endpoints(tmp_path: Path) -> None:
    """Localhost Web UI (`web.locality=local` + `allow_sensitive_on_local=True`) can view Tier 0."""
    client, _, _, _, tax_sha = _build_test_client(
        tmp_path, web_locality="local", allow_sensitive_on_local=True
    )

    # Local Web UI is permitted to inspect local Tier 0 artifacts & enrichments
    detail0 = client.get(f"/api/objects/{tax_sha}").json()
    assert detail0["object"]["privacy_tier"] == 0
    assert len(detail0["artifacts"]) == 1
    assert len(detail0["enrichments"]) == 1
    assert client.get(f"/api/artifacts/{tax_sha}/thumb_webp").status_code == 200

    # Privacy endpoints matrix exposes all 7 configured processors/endpoints + runtime flags
    ep_res = client.get("/api/privacy/endpoints")
    assert ep_res.status_code == 200
    ep_data = ep_res.json()
    assert ep_data["privacy"]["allow_sensitive_on_local"] is True
    assert ep_data["privacy"]["desensitize_remote_requests"] is True
    assert {e["name"] for e in ep_data["endpoints"]} == {
        "ExifTool",
        "Proxy Generator",
        "Apache Tika",
        "Qwen 4 AI / Embeddings",
        "Meilisearch",
        "ntfy Notifications",
        "Web UI",
    }

    # Interactive remote outbound desensitization preview redacts PII/secrets
    des = client.post(
        "/api/privacy/desensitize",
        json={
            "text": "Tax SSN 123-45-6789 email alice@example.com key sk-proj1234567890abcdef1234"
        },
    )
    assert des.status_code == 200
    body = des.json()
    assert "123-45-6789" not in body["desensitized_text"]
    assert "alice@example.com" not in body["desensitized_text"]
    assert "sk-proj1234567890abcdef1234" not in body["desensitized_text"]
    assert body["total_redactions"] >= 3
    assert body["redaction_counts"]["ssn"] == 1
    assert body["redaction_counts"]["email"] == 1

    # Policy check returns locality-aware endpoint decisions
    p0 = client.post(
        "/api/policy/check",
        json={"path": "tax/2026/w2.txt", "mime_type": "text/plain"},
    ).json()
    assert p0["tier"] == 0
    assert p0["endpoint_decisions"]["tika"] == "allow_local"
    assert p0["endpoint_decisions"]["qwen4"] == "allow_local"
    assert p0["endpoint_decisions"]["meilisearch"] == "allow_local"


def test_web_policy_checker_and_operations_endpoints(tmp_path: Path) -> None:
    client, cfg, _, _, _ = _build_test_client(tmp_path)

    # Policy check endpoint: Tier 0 overrides Tier 2
    p0 = client.post(
        "/api/policy/check",
        json={"path": "photos/private/passport.jpg", "mime_type": "image/jpeg"},
    ).json()
    assert p0["tier"] == 0
    assert p0["capabilities"]["stage2_ai"] is False
    assert p0["capabilities"]["tika"] is False

    p2 = client.post(
        "/api/policy/check",
        json={"path": "photos/2026/kyoto.jpg", "mime_type": "image/jpeg"},
    ).json()
    assert p2["tier"] == 2
    assert p2["capabilities"]["stage2_ai"] is True

    # Missing CSRF action header MUST be rejected with 403 Forbidden
    assert client.post("/api/actions/scan", json={"volume": "NAS-HOT"}).status_code == 403
    action_headers = {"X-AmberIndex-Action": "1"}

    # Scan action picks up new file on NAS-HOT
    new_note = cfg.paths.nas_hot_root / "notes" / "new.md"
    new_note.parent.mkdir(parents=True, exist_ok=True)
    new_note.write_text("Fresh scan note", encoding="utf-8")
    r_scan = client.post("/api/actions/scan", json={"volume": "NAS-HOT"}, headers=action_headers)
    assert r_scan.status_code == 200
    assert r_scan.json()["new_objects"] == 1

    # Reindex action rebuilds all 3 objects
    r_re = client.post("/api/actions/reindex", headers=action_headers)
    assert r_re.status_code == 200
    assert r_re.json()["reindexed"] == 3

    # Abort action touches abort flag
    r_ab = client.post("/api/actions/abort", headers=action_headers)
    assert r_ab.status_code == 200
    assert cfg.paths.abort_flag_file.exists()

    # Evict action returns cleanly
    r_ev = client.post("/api/actions/evict", headers=action_headers)
    assert r_ev.status_code == 200
    assert r_ev.json()["evicted_batches"] == []


def test_web_understanding_monitor_overview_filtering_retry_and_tier0_redaction(
    tmp_path: Path,
) -> None:
    """Understanding Monitor API tracks per-stage/plugin counts, recent AI, retry & Tier 0 mask."""
    client, _, store, photo_sha, tax_sha = _build_test_client(
        tmp_path, web_locality="remote", allow_sensitive_on_local=False
    )

    # Verify SPA renders the Understanding Monitor tab & section
    html = client.get("/").text
    assert 'data-tab="understanding"' in html
    assert 'id="tab-understanding"' in html

    # Populate mixed pending / running / done / skipped / failed jobs across stages
    j_done = store.enqueue_job(sha256=photo_sha, stage=1, plugin_name="exiftool")
    assert j_done is not None
    store.complete_job(j_done, status="done")

    j_fail = store.enqueue_job(sha256=photo_sha, stage=1, plugin_name="proxy", max_attempts=1)
    assert j_fail is not None
    store.claim_next_job(stage=1, plugin_names=["proxy"])
    store.fail_job(j_fail, "pdftoppm crashed on 0-byte pdf")

    j_t0_fail = store.enqueue_job(sha256=tax_sha, stage=1, plugin_name="tika", max_attempts=1)
    assert j_t0_fail is not None
    store.claim_next_job(stage=1, plugin_names=["tika"])
    store.fail_job(j_t0_fail, "Sensitive SSN 123-45-6789 parse error")

    j_run = store.enqueue_job(sha256=photo_sha, stage=2, plugin_name="qwen4_understand")
    assert j_run is not None
    store.claim_next_job(stage=2, plugin_names=["qwen4_understand"])

    j_pend = store.enqueue_job(sha256=photo_sha, stage=3, plugin_name="projector")
    assert j_pend is not None

    # 1. Overview snapshot
    ov_resp = client.get("/api/jobs/overview")
    assert ov_resp.status_code == 200
    ov = ov_resp.json()
    assert ov["stages"]["stage1"]["done"] == 1
    assert ov["stages"]["stage1"]["failed"] == 2
    assert ov["stages"]["stage2"]["running"] == 1
    assert ov["stages"]["stage3"]["pending"] == 1
    assert any(p["plugin_name"] == "qwen4_understand" and p["running"] == 1 for p in ov["plugins"])
    assert len(ov["running_jobs"]) == 1
    assert ov["running_jobs"][0]["plugin_name"] == "qwen4_understand"
    # Recent AI understandings include Tier 2 photo (with thumb URL) and exclude Tier 0 tax file!
    assert len(ov["recent_understandings"]) == 1
    assert ov["recent_understandings"][0]["sha256"] == photo_sha
    assert (
        ov["recent_understandings"][0]["thumbnail_url"] == f"/api/artifacts/{photo_sha}/thumb_webp"
    )

    # 2. Filtered job listing + Tier 0 redaction on remote Web UI
    failed_resp = client.get("/api/jobs", params={"status": "failed", "stage": 1})
    assert failed_resp.status_code == 200
    failed_jobs = failed_resp.json()["jobs"]
    assert len(failed_jobs) == 2
    t0_job = next(j for j in failed_jobs if j["sha256"] == tax_sha)
    assert t0_job["rel_path"] == "[Tier 0 protected]"
    assert t0_job["last_error"] == "[Redacted Tier 0 error]"
    assert "123-45-6789" not in str(t0_job)

    # 3. Retry requires CSRF action header, then resets matching failed jobs to pending
    assert client.post("/api/actions/jobs/retry", json={"plugin_name": "proxy"}).status_code == 403
    r_retry = client.post(
        "/api/actions/jobs/retry",
        json={"plugin_name": "proxy"},
        headers={"X-AmberIndex-Action": "1"},
    )
    assert r_retry.status_code == 200
    assert r_retry.json()["retried"] == 1

    # Verify proxy job is now pending while tika job remains failed
    ov2 = client.get("/api/jobs/overview").json()
    assert ov2["stages"]["stage1"]["failed"] == 1
    assert ov2["stages"]["stage1"]["pending"] == 1
