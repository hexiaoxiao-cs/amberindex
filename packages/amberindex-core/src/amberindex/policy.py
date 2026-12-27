"""Strict 3-tier Default-Deny privacy policy engine for AmberIndex.

Evaluation order (non-negotiable):
    Tier 0 (Hard Blacklist) > Tier 2 (Explicit AI Allowlist) > Tier 1 (Default Metadata Only)

Invariant 5:
    Tier 0 blacklisted files MUST NEVER be sent to Qwen 4, Tika, ExifTool,
    Proxy/Thumbnail generators, or Meilisearch content fields. Only structural
    metadata `(sha256, path, size, volume_id)` is retained in PostgreSQL.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, field_validator

EndpointLocality = Literal["local", "remote"]


@dataclass(frozen=True, slots=True)
class EndpointPolicyDecision:
    """Locality-aware decision for sending an object to a local or remote processor."""

    allowed: bool
    must_desensitize: bool
    allow_binary_or_images: bool
    locality: EndpointLocality
    reason: str


class PrivacyTier(IntEnum):
    """Privacy classification tiers; numerically lower means strictly more restrictive."""

    TIER0_BLACKLIST = 0
    TIER1_METADATA_ONLY = 1
    TIER2_AI_ALLOWED = 2


# Allowlist of strictly structural (non-content) fields permitted for Tier 0 docs in Meilisearch.
TIER0_SAFE_SEARCH_FIELDS: frozenset[str] = frozenset(
    {
        "id",
        "filenames",
        "paths",
        "volume_ids",
        "tiers",
        "tar_containers",
        "size_bytes",
        "privacy_tier",
        "has_av1_online",
        "source_raw_volumes",
    }
)


class Tier0BlacklistConfig(BaseModel):
    path_globs: list[str] = Field(default_factory=list)
    filename_globs: list[str] = Field(default_factory=list)


class Tier2AllowlistConfig(BaseModel):
    path_globs: list[str] = Field(default_factory=list)
    # Paths under Tier 2 roots that should stay Tier 1 (metadata-only, no Stage 2 AI),
    # e.g. ML training datasets, .conda envs, node_modules, or old server dumps.
    exclude_path_globs: list[str] = Field(default_factory=list)
    exclude_mime_prefixes: list[str] = Field(default_factory=list)
    max_file_size_mb_for_tika: int = Field(default=200, ge=0)


class ProtectionProfileConfig(BaseModel):
    """3-2-1-1-0 durability & multi-media placement profile matched by path globs."""

    name: str
    description: str = ""
    # Empty path_globs acts as the catch-all fallback profile.
    path_globs: list[str] = Field(default_factory=list)
    min_verified_copies: int = Field(default=2, ge=1)
    min_cold_copies: int = Field(default=1, ge=0)
    min_distinct_media_classes: int = Field(default=1, ge=1)
    # e.g. ["optical_worm"] (Blu-ray BD-R/M-DISC), ["tape_ltfs"], ["nas_offsite"]
    required_media_classes: list[str] = Field(default_factory=list)
    # e.g. ["offsite_cn"], ["offsite_vault"]
    required_geo_zones: list[str] = Field(default_factory=list)


class PolicyConfig(BaseModel):
    """Pydantic schema for `policy.yaml` enforcing Default-Deny + Protection Profiles."""

    default_tier: int = Field(default=PrivacyTier.TIER1_METADATA_ONLY)
    tier0_blacklist: Tier0BlacklistConfig = Field(default_factory=Tier0BlacklistConfig)
    tier2_ai_allowlist: Tier2AllowlistConfig = Field(default_factory=Tier2AllowlistConfig)
    protection_profiles: list[ProtectionProfileConfig] = Field(default_factory=list)

    @field_validator("default_tier")
    @classmethod
    def _enforce_default_deny(cls, value: int) -> int:
        if value not in (PrivacyTier.TIER0_BLACKLIST, PrivacyTier.TIER1_METADATA_ONLY):
            raise ValueError(
                "default_tier MUST be 0 or 1 under Strict Default-Deny policy "
                "(Tier 2 AI access can only be granted via explicit tier2_ai_allowlist)."
            )
        return value


@dataclass(frozen=True, slots=True)
class PrivacyDecision:
    """Result of classifying a path against `PrivacyPolicy`."""

    tier: PrivacyTier
    normalized_path: str
    matched_rule: str
    # One of: tier0_path, tier0_filename, tier2_allowlist, tier2_mime_excluded, default_tier
    rule_kind: str
    reason: str

    @property
    def allows_exiftool(self) -> bool:
        return self.tier >= PrivacyTier.TIER1_METADATA_ONLY

    @property
    def allows_proxy(self) -> bool:
        return self.tier >= PrivacyTier.TIER1_METADATA_ONLY

    @property
    def allows_stage1(self) -> bool:
        return self.tier >= PrivacyTier.TIER1_METADATA_ONLY

    @property
    def allows_stage2_ai(self) -> bool:
        return self.tier == PrivacyTier.TIER2_AI_ALLOWED

    @property
    def allows_meilisearch_content(self) -> bool:
        return self.tier >= PrivacyTier.TIER1_METADATA_ONLY


@dataclass(frozen=True, slots=True)
class _CompiledRule:
    pattern: str
    regex: re.Pattern[str]


def normalize_rel_path(path: str | Path, *, root: str | Path | None = None) -> str:
    """Normalize a file path to a clean POSIX relative path without leading slashes.

    - Converts Windows backslashes to forward slashes.
    - Strips `root` prefix if supplied and matching.
    - Resolves `.` and `..` segments via `posixpath.normpath` so traversal attempts
      like `photos/sub/../private/id.jpg` canonicalize to `photos/private/id.jpg`.
    - Rejects NUL bytes.
    """
    raw = str(path)
    if "\x00" in raw:
        raise ValueError("Path must not contain NUL bytes.")

    posix_raw = raw.replace("\\", "/")

    if root is not None:
        root_str = str(root).replace("\\", "/").rstrip("/")
        if root_str and (posix_raw == root_str or posix_raw.startswith(root_str + "/")):
            posix_raw = posix_raw[len(root_str) :]

    # Strip leading slashes so volume-relative paths match consistently.
    stripped = posix_raw.lstrip("/")
    if not stripped:
        return ""

    normalized = posixpath.normpath(stripped)
    if normalized == ".":
        return ""
    return normalized


def _segment_glob_to_regex(segment: str) -> str:
    """Translate a single path-segment glob (no `/`) into a regex fragment."""
    out: list[str] = []
    i = 0
    n = len(segment)
    while i < n:
        ch = segment[i]
        if ch == "*":
            out.append("[^/]*")
            i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        elif ch == "[":
            j = i + 1
            if j < n and segment[j] in ("!", "^"):
                j += 1
            if j < n and segment[j] == "]":
                j += 1
            while j < n and segment[j] != "]":
                j += 1
            if j >= n:
                out.append(r"\[")
                i += 1
            else:
                body = segment[i + 1 : j]
                if body.startswith("!"):
                    body = "^" + body[1:]
                body = body.replace("\\", r"\\")
                out.append(f"[{body}]")
                i = j + 1
        else:
            out.append(re.escape(ch))
            i += 1
    return "".join(out)


def compile_globstar_regex(pattern: str, *, case_insensitive: bool) -> re.Pattern[str]:
    """Compile a path glob supporting `**` (zero or more directory segments)."""
    norm_pat = pattern.replace("\\", "/").strip("/")
    if not norm_pat:
        return re.compile(r"^$")

    raw_segments = [seg for seg in norm_pat.split("/") if seg != ""]
    # Collapse consecutive `**` segments into a single `**`.
    segments: list[str] = []
    for seg in raw_segments:
        if seg == "**" and segments and segments[-1] == "**":
            continue
        segments.append(seg)

    parts: list[str] = ["^"]
    n = len(segments)
    for idx, seg in enumerate(segments):
        if seg == "**":
            if idx == n - 1:
                parts.append(".*" if idx == 0 else "/.*")
            elif idx == 0:
                parts.append("(?:[^/]+/)*")
            else:
                parts.append("/(?:[^/]+/)*")
        else:
            if idx > 0 and segments[idx - 1] != "**":
                parts.append("/")
            parts.append(_segment_glob_to_regex(seg))
    parts.append("$")

    flags = re.IGNORECASE if case_insensitive else 0
    return re.compile("".join(parts), flags)


def compile_filename_regex(pattern: str, *, case_insensitive: bool) -> re.Pattern[str]:
    """Compile a filename-only glob pattern matched strictly against path basename."""
    norm_pat = pattern.replace("\\", "/")
    if "/" in norm_pat:
        raise ValueError(f"filename_globs pattern must not contain '/': {pattern!r}")
    flags = re.IGNORECASE if case_insensitive else 0
    return re.compile(f"^{_segment_glob_to_regex(norm_pat)}$", flags)


def combine_privacy_tiers(*tiers: int | PrivacyTier) -> PrivacyTier:
    """Resolve the effective privacy tier when one sha256 exists at multiple paths.

    The lowest (most restrictive) privacy tier always wins.
    """
    if not tiers:
        raise ValueError("At least one privacy tier must be provided.")
    return PrivacyTier(min(int(t) for t in tiers))


def requires_tier0_purge(old_tier: int | PrivacyTier, new_tier: int | PrivacyTier) -> bool:
    """Return True if an object transitioned down to Tier 0 and must purge artifacts/enrichments."""
    return (
        PrivacyTier(old_tier) > PrivacyTier.TIER0_BLACKLIST
        and PrivacyTier(new_tier) == PrivacyTier.TIER0_BLACKLIST
    )


def sanitize_search_document(doc: dict[str, Any], tier: int | PrivacyTier) -> dict[str, Any]:
    """Enforce Invariant 5 on Meilisearch documents.

    For Tier 0 objects, strips ALL content, AI understanding, OCR, EXIF, tags, entities,
    summaries, and vector embeddings, retaining ONLY strictly structural location/size fields.
    """
    privacy_tier = PrivacyTier(tier)
    if privacy_tier == PrivacyTier.TIER0_BLACKLIST:
        sanitized = {k: v for k, v in doc.items() if k in TIER0_SAFE_SEARCH_FIELDS}
        sanitized["privacy_tier"] = int(PrivacyTier.TIER0_BLACKLIST)
        return sanitized
    return dict(doc)


class PrivacyPolicy:
    """Strict 3-tier Default-Deny privacy classifier.

    - Tier 0 blacklist rules are ALWAYS evaluated first and ALWAYS case-insensitive.
    - Tier 2 allowlist rules are evaluated ONLY if no Tier 0 rule matched.
    - Unmatched paths fall back to `default_tier` (Tier 1 metadata-only by default).
    """

    def __init__(self, config: PolicyConfig) -> None:
        self.config = config
        self._tier0_path_rules = tuple(
            _CompiledRule(
                pattern=pat,
                regex=compile_globstar_regex(pat, case_insensitive=True),
            )
            for pat in config.tier0_blacklist.path_globs
        )
        self._tier0_filename_rules = tuple(
            _CompiledRule(
                pattern=pat,
                regex=compile_filename_regex(pat, case_insensitive=True),
            )
            for pat in config.tier0_blacklist.filename_globs
        )
        self._tier2_path_rules = tuple(
            _CompiledRule(
                pattern=pat,
                regex=compile_globstar_regex(pat, case_insensitive=False),
            )
            for pat in config.tier2_ai_allowlist.path_globs
        )
        self._tier2_exclude_path_rules = tuple(
            _CompiledRule(
                pattern=pat,
                regex=compile_globstar_regex(pat, case_insensitive=True),
            )
            for pat in config.tier2_ai_allowlist.exclude_path_globs
        )
        self._tier2_excluded_mimes = tuple(
            prefix.strip().lower()
            for prefix in config.tier2_ai_allowlist.exclude_mime_prefixes
            if prefix.strip()
        )
        self._protection_rules: tuple[
            tuple[ProtectionProfileConfig, tuple[_CompiledRule, ...]], ...
        ] = tuple(
            (
                prof,
                tuple(
                    _CompiledRule(
                        pattern=pat,
                        regex=compile_globstar_regex(pat, case_insensitive=True),
                    )
                    for pat in prof.path_globs
                ),
            )
            for prof in config.protection_profiles
        )

    def match_protection_profile(
        self, paths: str | Path | list[str] | tuple[str, ...]
    ) -> ProtectionProfileConfig | None:
        """Return the highest-priority `ProtectionProfileConfig` matching any path of an object."""
        if not self._protection_rules:
            return None
        path_list = [paths] if isinstance(paths, (str, Path)) else list(paths)
        norm_paths = [normalize_rel_path(p) for p in path_list if str(p)]
        fallback: ProtectionProfileConfig | None = None
        for prof, compiled_rules in self._protection_rules:
            if not compiled_rules:
                if fallback is None:
                    fallback = prof
                continue
            for norm in norm_paths:
                if any(rule.regex.match(norm) for rule in compiled_rules):
                    return prof
        return fallback

    @classmethod
    def from_yaml_file(cls, path: str | Path) -> PrivacyPolicy:
        file_path = Path(path)
        raw = yaml.safe_load(file_path.read_text(encoding="utf-8"))
        if raw is None:
            raw = {}
        if not isinstance(raw, dict):
            raise ValueError(f"Policy file {file_path} must contain a YAML mapping.")
        return cls(PolicyConfig.model_validate(raw))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PrivacyPolicy:
        return cls(PolicyConfig.model_validate(data))

    def classify(
        self,
        path: str | Path,
        *,
        mime_type: str | None = None,
        root: str | Path | None = None,
        is_dir: bool = False,
    ) -> PrivacyDecision:
        """Classify a single path under strict `Tier 0 > Tier 2 > Tier 1 default` precedence."""
        norm = normalize_rel_path(path, root=root)
        candidates = [norm]
        if is_dir and norm and not norm.endswith("/"):
            candidates.append(norm + "/")

        basename = norm.rsplit("/", 1)[-1] if norm else ""

        # 1. Tier 0 path blacklist (highest priority, case-insensitive)
        for rule in self._tier0_path_rules:
            for candidate in candidates:
                if rule.regex.match(candidate):
                    return PrivacyDecision(
                        tier=PrivacyTier.TIER0_BLACKLIST,
                        normalized_path=norm,
                        matched_rule=rule.pattern,
                        rule_kind="tier0_path",
                        reason=f"Matched Tier 0 blacklist path glob '{rule.pattern}'",
                    )

        # 2. Tier 0 filename blacklist (highest priority, case-insensitive)
        if basename:
            for rule in self._tier0_filename_rules:
                if rule.regex.match(basename):
                    return PrivacyDecision(
                        tier=PrivacyTier.TIER0_BLACKLIST,
                        normalized_path=norm,
                        matched_rule=rule.pattern,
                        rule_kind="tier0_filename",
                        reason=f"Matched Tier 0 blacklist filename glob '{rule.pattern}'",
                    )

        # Paths escaping volume root (`..`) can never qualify for Tier 2 AI allowlist.
        escapes_root = norm == ".." or norm.startswith("../")
        if norm and not escapes_root:
            # 3. Tier 2 explicit AI allowlist (with optional exclude_path_globs -> Tier 1)
            for rule in self._tier2_path_rules:
                for candidate in candidates:
                    if rule.regex.match(candidate):
                        for ex_rule in self._tier2_exclude_path_rules:
                            if ex_rule.regex.match(candidate):
                                return PrivacyDecision(
                                    tier=PrivacyTier(self.config.default_tier),
                                    normalized_path=norm,
                                    matched_rule=f"exclude_path:{ex_rule.pattern}",
                                    rule_kind="tier2_path_excluded",
                                    reason=(
                                        f"Path matched Tier 2 glob '{rule.pattern}', "
                                        f"but excluded from AI by '{ex_rule.pattern}'"
                                    ),
                                )
                        if mime_type:
                            norm_mime = mime_type.split(";", 1)[0].strip().lower()
                            for excluded in self._tier2_excluded_mimes:
                                if norm_mime.startswith(excluded):
                                    return PrivacyDecision(
                                        tier=PrivacyTier(self.config.default_tier),
                                        normalized_path=norm,
                                        matched_rule=f"exclude_mime:{excluded}",
                                        rule_kind="tier2_mime_excluded",
                                        reason=(
                                            f"Path matched Tier 2 glob '{rule.pattern}', "
                                            f"but MIME '{norm_mime}' is excluded by '{excluded}'"
                                        ),
                                    )
                        return PrivacyDecision(
                            tier=PrivacyTier.TIER2_AI_ALLOWED,
                            normalized_path=norm,
                            matched_rule=rule.pattern,
                            rule_kind="tier2_allowlist",
                            reason=f"Matched Tier 2 AI allowlist glob '{rule.pattern}'",
                        )

        # 4. Strict Default-Deny fallback
        default_tier = PrivacyTier(self.config.default_tier)
        return PrivacyDecision(
            tier=default_tier,
            normalized_path=norm,
            matched_rule="default_tier",
            rule_kind="default_tier",
            reason=f"Unmatched path falls back to default_tier={int(default_tier)} (Default-Deny)",
        )

    def classify_multi_path(
        self,
        paths: list[str | Path] | tuple[str | Path, ...],
        *,
        mime_type: str | None = None,
        root: str | Path | None = None,
    ) -> PrivacyDecision:
        """Classify a content-addressed object appearing at multiple paths.

        Returns the decision with the lowest (most restrictive) privacy tier.
        """
        if not paths:
            raise ValueError("paths must contain at least one path.")
        decisions = [self.classify(p, mime_type=mime_type, root=root) for p in paths]
        return min(decisions, key=lambda d: int(d.tier))

    def allows_exiftool(self, tier: int | PrivacyTier) -> bool:
        return PrivacyTier(tier) >= PrivacyTier.TIER1_METADATA_ONLY

    def allows_proxy(self, tier: int | PrivacyTier) -> bool:
        return PrivacyTier(tier) >= PrivacyTier.TIER1_METADATA_ONLY

    def allows_tika(
        self,
        tier: int | PrivacyTier,
        *,
        size_bytes: int | None = None,
    ) -> bool:
        if PrivacyTier(tier) == PrivacyTier.TIER0_BLACKLIST:
            return False
        if size_bytes is not None:
            max_bytes = self.config.tier2_ai_allowlist.max_file_size_mb_for_tika * 1024 * 1024
            if max_bytes > 0 and size_bytes > max_bytes:
                return False
        return True

    def allows_stage2_ai(self, tier: int | PrivacyTier) -> bool:
        return PrivacyTier(tier) == PrivacyTier.TIER2_AI_ALLOWED

    def is_mime_excluded_from_ai(self, mime_type: str | None) -> bool:
        """Return True if `mime_type` matches `tier2_ai_allowlist.exclude_mime_prefixes`."""
        if not mime_type or not self._tier2_excluded_mimes:
            return False
        norm_mime = mime_type.split(";", 1)[0].strip().lower()
        return any(norm_mime.startswith(prefix) for prefix in self._tier2_excluded_mimes)

    def allows_meilisearch_content(self, tier: int | PrivacyTier) -> bool:
        return PrivacyTier(tier) >= PrivacyTier.TIER1_METADATA_ONLY

    def evaluate_endpoint(
        self,
        tier: int | PrivacyTier,
        *,
        locality: EndpointLocality,
        requires_tier2: bool = False,
        allow_sensitive_on_local: bool = True,
        desensitize_remote_requests: bool = True,
        remote_tier0_policy: Literal["block", "desensitize_text_only"] = "block",
    ) -> EndpointPolicyDecision:
        """Evaluate whether a file at `tier` may be sent to a `local` or `remote` endpoint.

        - `locality == 'local'`:
            Full raw data/proxies may be processed locally (including Tier 0 sensitive files when
            `allow_sensitive_on_local=True`) with zero outbound desensitization needed.
        - `locality == 'remote'`:
            Outbound desensitization is MANDATORY (`must_desensitize=True` when enabled).
            Tier 0 files are blocked by default (`remote_tier0_policy='block'`), or limited to
            strictly redacted text-only metadata (`allow_binary_or_images=False`).
        """
        ptier = PrivacyTier(tier)

        if locality == "local":
            if ptier == PrivacyTier.TIER0_BLACKLIST:
                if allow_sensitive_on_local:
                    return EndpointPolicyDecision(
                        allowed=True,
                        must_desensitize=False,
                        allow_binary_or_images=True,
                        locality="local",
                        reason="Local endpoint permitted to process Tier 0 sensitive data locally",
                    )
                return EndpointPolicyDecision(
                    allowed=False,
                    must_desensitize=False,
                    allow_binary_or_images=False,
                    locality="local",
                    reason="Tier 0 blocked locally (privacy.allow_sensitive_on_local=False)",
                )

            if ptier == PrivacyTier.TIER1_METADATA_ONLY and requires_tier2:
                return EndpointPolicyDecision(
                    allowed=False,
                    must_desensitize=False,
                    allow_binary_or_images=False,
                    locality="local",
                    reason="Tier 1 Default-Deny requires explicit Tier 2 allowlist for AI",
                )

            return EndpointPolicyDecision(
                allowed=True,
                must_desensitize=False,
                allow_binary_or_images=True,
                locality="local",
                reason="Local endpoint allowed with full data",
            )

        # Remote endpoint (`locality == 'remote'`)
        must_redact = bool(desensitize_remote_requests)
        if ptier == PrivacyTier.TIER0_BLACKLIST:
            if remote_tier0_policy == "desensitize_text_only" and must_redact:
                return EndpointPolicyDecision(
                    allowed=True,
                    must_desensitize=True,
                    allow_binary_or_images=False,
                    locality="remote",
                    reason="Remote endpoint permitted redacted Tier 0 text/metadata only",
                )
            return EndpointPolicyDecision(
                allowed=False,
                must_desensitize=True,
                allow_binary_or_images=False,
                locality="remote",
                reason="Tier 0 sensitive files are blocked from remote endpoints",
            )

        if ptier == PrivacyTier.TIER1_METADATA_ONLY and requires_tier2:
            return EndpointPolicyDecision(
                allowed=False,
                must_desensitize=must_redact,
                allow_binary_or_images=False,
                locality="remote",
                reason="Tier 1 Default-Deny requires explicit Tier 2 allowlist for remote AI",
            )

        return EndpointPolicyDecision(
            allowed=True,
            must_desensitize=must_redact,
            allow_binary_or_images=True,
            locality="remote",
            reason="Remote endpoint allowed with mandatory outbound desensitization",
        )


def load_policy(policy_path: str | Path) -> PrivacyPolicy:
    """Load a `PrivacyPolicy` from a YAML file path."""
    return PrivacyPolicy.from_yaml_file(policy_path)
