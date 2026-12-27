"""Mandatory Tier 0 zero-leakage and Strict Default-Deny privacy policy tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from amberindex.policy import (
    TIER0_SAFE_SEARCH_FIELDS,
    PolicyConfig,
    PrivacyPolicy,
    PrivacyTier,
    combine_privacy_tiers,
    load_policy,
    normalize_rel_path,
    requires_tier0_purge,
    sanitize_search_document,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_POLICY_PATH = REPO_ROOT / "deploy" / "config" / "policy.example.yaml"


@pytest.fixture(scope="module")
def example_policy() -> PrivacyPolicy:
    return load_policy(EXAMPLE_POLICY_PATH)


class TestDefaultDeny:
    """Verify Strict Default-Deny behavior for unmatched paths and invalid configs."""

    @pytest.mark.parametrize(
        "path",
        [
            "downloads/random.pdf",
            "misc/notes.txt",
            "backups/proxmox/dump.zst",
            "desktop/screenshot.png",
            "archive/photos/2025/cat.jpg",  # not under top-level photos/**
            "photos_backup/2025/cat.jpg",  # prefix lookalike, not photos/**
            "videos_old/clip.mp4",
            "README.md",
            "",
            ".",
            "/",
        ],
    )
    def test_unmatched_paths_default_to_tier1(
        self, example_policy: PrivacyPolicy, path: str
    ) -> None:
        decision = example_policy.classify(path)
        assert decision.tier == PrivacyTier.TIER1_METADATA_ONLY
        assert decision.rule_kind == "default_tier"
        assert decision.allows_stage2_ai is False
        assert decision.allows_stage1 is True

    def test_default_tier_cannot_be_tier2(self) -> None:
        with pytest.raises(ValidationError, match="Default-Deny"):
            PolicyConfig(default_tier=2)

    def test_default_tier_zero_locks_down_unmatched_paths(self) -> None:
        strict_policy = PrivacyPolicy.from_dict(
            {
                "default_tier": 0,
                "tier2_ai_allowlist": {"path_globs": ["photos/**"]},
            }
        )
        assert strict_policy.classify("unknown/doc.pdf").tier == PrivacyTier.TIER0_BLACKLIST
        assert strict_policy.classify("photos/trip.jpg").tier == PrivacyTier.TIER2_AI_ALLOWED

    @pytest.mark.parametrize(
        "escape_path",
        [
            "../photos/cat.jpg",
            "../../papers/research.pdf",
            "photos/../../photos/cat.jpg",
        ],
    )
    def test_root_escaping_traversal_never_gets_tier2(
        self, example_policy: PrivacyPolicy, escape_path: str
    ) -> None:
        decision = example_policy.classify(escape_path)
        assert decision.tier != PrivacyTier.TIER2_AI_ALLOWED
        assert decision.allows_stage2_ai is False


class TestTier0OverridesTier2:
    """Prove Tier 0 path & filename blacklists ALWAYS override Tier 2 allowlists."""

    TIER2_ROOTS = (
        "photos",
        "videos",
        "immich_archive",
        "papers",
        "books",
        "notes",
        "projects",
    )

    TIER0_DIRS = (
        "tax",
        "taxes",
        "finance",
        "bank",
        "banking",
        "id_docs",
        "passport",
        "medical",
        "health",
        "legal",
        "private",
        ".ssh",
        ".gnupg",
        "secrets",
    )

    TIER0_FILENAMES = (
        "tls.key",
        "SERVER.KEY",
        "cert.pem",
        "bundle.p12",
        "identity.pfx",
        "vault.kdbx",
        ".env",
        ".ENV",
        ".env.local",
        ".env.production",
        "my_secret_notes.md",
        "TOP_SECRET.jpg",
        "wifi_password.txt",
        "account_recovery_codes.png",
        "wallet_seedphrase.pdf",
        "employee_ssn_scan.pdf",
    )

    @pytest.mark.parametrize("tier0_dir", TIER0_DIRS)
    def test_all_tier0_dirs_at_root_and_nested(
        self, example_policy: PrivacyPolicy, tier0_dir: str
    ) -> None:
        # Directly at root
        root_decision = example_policy.classify(f"{tier0_dir}/2026/document.pdf")
        assert root_decision.tier == PrivacyTier.TIER0_BLACKLIST
        assert root_decision.rule_kind == "tier0_path"

        # Nested inside EVERY Tier 2 allowlist root (including mixed case & deep nesting)
        for allow_root in self.TIER2_ROOTS:
            for candidate in (
                f"{allow_root}/{tier0_dir}/file.jpg",
                f"{allow_root}/2026/nested/{tier0_dir}/deep/file.pdf",
                f"{allow_root}/{tier0_dir.upper()}/SCAN.PNG",
                f"{allow_root}\\{tier0_dir}\\windows_path.txt",
            ):
                decision = example_policy.classify(candidate, mime_type="image/jpeg")
                assert decision.tier == PrivacyTier.TIER0_BLACKLIST, (
                    f"Tier 0 leak for {candidate!r}: got {decision}"
                )
                assert decision.allows_stage1 is False
                assert decision.allows_stage2_ai is False
                assert decision.allows_meilisearch_content is False

    @pytest.mark.parametrize("tier0_filename", TIER0_FILENAMES)
    def test_all_tier0_filenames_override_every_tier2_root(
        self, example_policy: PrivacyPolicy, tier0_filename: str
    ) -> None:
        for allow_root in self.TIER2_ROOTS:
            for candidate in (
                f"{allow_root}/{tier0_filename}",
                f"{allow_root}/sub/dir/{tier0_filename}",
            ):
                decision = example_policy.classify(candidate, mime_type="text/plain")
                assert decision.tier == PrivacyTier.TIER0_BLACKLIST, (
                    f"Tier 0 filename leak for {candidate!r}: got {decision}"
                )
                assert decision.rule_kind == "tier0_filename"
                assert decision.allows_stage2_ai is False

    @pytest.mark.parametrize(
        "traversal_path",
        [
            "photos/2026/../private/id_card.jpg",
            "projects/app/src/../../secrets/api.txt",
            "papers/ai/../../tax/2025/return.pdf",
            "notes/work/../.ssh/id_ed25519",
            "photos/../../banking/statement.pdf",
        ],
    )
    def test_dotdot_traversal_into_tier0_is_caught(
        self, example_policy: PrivacyPolicy, traversal_path: str
    ) -> None:
        decision = example_policy.classify(traversal_path)
        assert decision.tier == PrivacyTier.TIER0_BLACKLIST

    def test_directory_check_mode_catches_tier0_dirs(
        self, example_policy: PrivacyPolicy
    ) -> None:
        decision = example_policy.classify("photos/private", is_dir=True)
        assert decision.tier == PrivacyTier.TIER0_BLACKLIST


class TestTier2AllowlistAndMimeRules:
    """Verify explicit Tier 2 allowlist matching, non-overmatching, and MIME/size guards."""

    @pytest.mark.parametrize(
        "allowed_path",
        [
            "photos/2026/kyoto/IMG_0001.JPG",
            "videos/2026/family_trip.mov",
            "immich_archive/2025/12/asset.heic",
            "papers/attention_is_all_you_need.pdf",
            "books/sicp.epub",
            "notes/homelab/lto9_architecture.md",
            "projects/amberindex/src/amberindex/policy.py",
            # Adjacent lookalike directory/file names that MUST NOT falsely trigger Tier 0
            "photos/taxi/manhattan.jpg",
            "photos/healthy_recipes/ramen.jpg",
            "projects/banking_demo/README.md",
            "notes/dotenv_best_practices.md",
        ],
    )
    def test_valid_tier2_paths_allowed(
        self, example_policy: PrivacyPolicy, allowed_path: str
    ) -> None:
        decision = example_policy.classify(allowed_path, mime_type="image/jpeg")
        assert decision.tier == PrivacyTier.TIER2_AI_ALLOWED
        assert decision.allows_stage1 is True
        assert decision.allows_stage2_ai is True
        assert decision.allows_meilisearch_content is True

    @pytest.mark.parametrize(
        "excluded_mime",
        [
            "application/octet-stream",
            "application/octet-stream; charset=binary",
            "application/x-executable",
            "APPLICATION/OCTET-STREAM",
        ],
    )
    def test_tier2_excluded_mimes_downgrade_to_default_tier(
        self, example_policy: PrivacyPolicy, excluded_mime: str
    ) -> None:
        decision = example_policy.classify("projects/app/build/binary.bin", mime_type=excluded_mime)
        assert decision.tier == PrivacyTier.TIER1_METADATA_ONLY
        assert decision.rule_kind == "tier2_mime_excluded"
        assert decision.allows_stage2_ai is False
        assert decision.allows_stage1 is True

    def test_tier2_exclude_path_globs_downgrade_to_tier1(self) -> None:
        pol = PrivacyPolicy.from_dict(
            {
                "default_tier": 1,
                "tier2_ai_allowlist": {
                    "path_globs": ["google_drive/**"],
                    "exclude_path_globs": ["**/ilab3-backup*/**", "**/.conda/**"],
                },
            }
        )
        ok = pol.classify("google_drive/papers/note.pdf", mime_type="application/pdf")
        assert ok.tier == PrivacyTier.TIER2_AI_ALLOWED

        dataset = pol.classify(
            "google_drive/ilab3-backup-9-16-2019/data/patch_001.png", mime_type="image/png"
        )
        assert dataset.tier == PrivacyTier.TIER1_METADATA_ONLY
        assert dataset.rule_kind == "tier2_path_excluded"
        assert dataset.allows_stage2_ai is False
        assert dataset.allows_stage1 is True

    def test_root_stripping_and_leading_slash_normalization(
        self, example_policy: PrivacyPolicy
    ) -> None:
        assert (
            example_policy.classify("/mnt/nas_hot/photos/2026/a.jpg", root="/mnt/nas_hot").tier
            == PrivacyTier.TIER2_AI_ALLOWED
        )
        assert (
            example_policy.classify("/mnt/nas_hot/photos/private/a.jpg", root="/mnt/nas_hot").tier
            == PrivacyTier.TIER0_BLACKLIST
        )
        assert (
            example_policy.classify("/photos/2026/a.jpg").tier == PrivacyTier.TIER2_AI_ALLOWED
        )

    def test_tika_and_capability_guards(self, example_policy: PrivacyPolicy) -> None:
        limit = 200 * 1024 * 1024

        # Tier 0: ALL extractors and content outputs strictly forbidden
        assert example_policy.allows_exiftool(PrivacyTier.TIER0_BLACKLIST) is False
        assert example_policy.allows_proxy(PrivacyTier.TIER0_BLACKLIST) is False
        assert example_policy.allows_tika(PrivacyTier.TIER0_BLACKLIST, size_bytes=128) is False
        assert example_policy.allows_stage2_ai(PrivacyTier.TIER0_BLACKLIST) is False
        assert example_policy.allows_meilisearch_content(PrivacyTier.TIER0_BLACKLIST) is False

        # Tier 1: Stage 1 deterministic allowed (within Tika size cap), Stage 2 AI forbidden
        assert example_policy.allows_exiftool(PrivacyTier.TIER1_METADATA_ONLY) is True
        assert example_policy.allows_proxy(PrivacyTier.TIER1_METADATA_ONLY) is True
        assert example_policy.allows_tika(PrivacyTier.TIER1_METADATA_ONLY, size_bytes=limit) is True
        assert (
            example_policy.allows_tika(PrivacyTier.TIER1_METADATA_ONLY, size_bytes=limit + 1)
            is False
        )
        assert example_policy.allows_stage2_ai(PrivacyTier.TIER1_METADATA_ONLY) is False
        assert example_policy.allows_meilisearch_content(PrivacyTier.TIER1_METADATA_ONLY) is True

        # Tier 2: Stage 1 + Stage 2 AI allowed
        assert example_policy.allows_stage2_ai(PrivacyTier.TIER2_AI_ALLOWED) is True
        assert example_policy.allows_tika(PrivacyTier.TIER2_AI_ALLOWED, size_bytes=limit) is True
        assert (
            example_policy.allows_tika(PrivacyTier.TIER2_AI_ALLOWED, size_bytes=limit + 1) is False
        )


class TestMultiPathAndZeroLeakageSanitizer:
    """Verify multi-path min(tier) semantics, downgrade detection, and Meilisearch scrubbing."""

    def test_multi_path_most_restrictive_tier_wins(self, example_policy: PrivacyPolicy) -> None:
        # Same file copied in both Tier 2 (`photos/`) and Tier 0 (`photos/passport/`) -> Tier 0 wins
        decision = example_policy.classify_multi_path(
            ["photos/2026/scan.jpg", "photos/passport/scan.jpg", "notes/ref.jpg"]
        )
        assert decision.tier == PrivacyTier.TIER0_BLACKLIST

        # Same file in Tier 2 (`photos/`) and Tier 1 (`downloads/`) -> Tier 1 wins
        decision_t1 = example_policy.classify_multi_path(
            ["photos/2026/a.jpg", "downloads/a.jpg"]
        )
        assert decision_t1.tier == PrivacyTier.TIER1_METADATA_ONLY

    def test_combine_privacy_tiers_and_purge_trigger(self) -> None:
        assert combine_privacy_tiers(2, 2) == PrivacyTier.TIER2_AI_ALLOWED
        assert combine_privacy_tiers(2, 1) == PrivacyTier.TIER1_METADATA_ONLY
        assert combine_privacy_tiers(2, 1, 0) == PrivacyTier.TIER0_BLACKLIST

        assert requires_tier0_purge(2, 0) is True
        assert requires_tier0_purge(1, 0) is True
        assert requires_tier0_purge(2, 1) is False
        assert requires_tier0_purge(0, 0) is False

    def test_tier0_meilisearch_sanitizer_strips_all_content_fields(self) -> None:
        raw_doc = {
            "id": "a" * 64,
            "filenames": ["return.pdf"],
            "paths": ["tax/2025/return.pdf"],
            "volume_ids": ["NAS-HOT"],
            "tiers": ["hot"],
            "tar_containers": [],
            "size_bytes": 123456,
            "privacy_tier": 2,  # stale tier before downgrade
            # Sensitive / content fields that MUST be completely purged for Tier 0:
            "doc_type": "receipt",
            "summary": "2025 tax return with sensitive SSN",
            "entities": ["Alice", "IRS"],
            "tags": ["tax", "2025"],
            "text_content": "SSN 123-45-6789 AGI $200,000",
            "extracted_key_text": "123-45-6789",
            "exif": {"Author": "Alice"},
            "_vectors": {"default": [0.1, 0.2, 0.3]},
            "future_plugin_field": "must not leak",
        }

        sanitized = sanitize_search_document(raw_doc, PrivacyTier.TIER0_BLACKLIST)
        assert set(sanitized.keys()).issubset(TIER0_SAFE_SEARCH_FIELDS)
        assert sanitized["id"] == "a" * 64
        assert sanitized["privacy_tier"] == 0
        assert "summary" not in sanitized
        assert "text_content" not in sanitized
        assert "entities" not in sanitized
        assert "tags" not in sanitized
        assert "doc_type" not in sanitized
        assert "_vectors" not in sanitized
        assert "exif" not in sanitized
        assert "future_plugin_field" not in sanitized

        # Tier 2 retains full content fields
        tier2_doc = sanitize_search_document(raw_doc, PrivacyTier.TIER2_AI_ALLOWED)
        assert tier2_doc["summary"] == raw_doc["summary"]
        assert tier2_doc["_vectors"] == raw_doc["_vectors"]

    def test_nul_byte_rejected(self) -> None:
        with pytest.raises(ValueError, match="NUL"):
            normalize_rel_path("photos/bad\x00path.jpg")
