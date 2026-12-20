"""Multi-media volume taxonomy (`media_class`, `geo_zone`) & 3-2-1-1-0 Protection Profiles engine.

Evaluates every active catalog object in a single batched query against configured
`protection_profiles` in `policy.yaml`, surfacing exact durability gaps per medium
(`optical_worm` Blu-ray, `tape_ltfs` LTO-9, `hdd_offline`, `nas_offsite` China NAS, `bareos`).
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from itertools import groupby
from typing import Any

from amberindex.catalog import CatalogStore
from amberindex.policy import PrivacyPolicy, ProtectionProfileConfig

IMMUTABLE_COLD_DRIVERS: frozenset[str] = frozenset({"ltfs", "disk", "optical", "remote_nas", "s3"})


@dataclass(frozen=True, slots=True)
class VolumeTopology:
    """Normalized physical medium & geographic placement metadata for any catalog volume."""

    volume_id: str
    driver: str
    tier: str
    media_class: str
    geo_zone: str
    is_worm: bool
    is_immutable_cold: bool
    label: str


def infer_volume_topology(vol: dict[str, Any]) -> VolumeTopology:
    """Derive `(media_class, geo_zone, is_worm)` from `volumes.meta` or driver/tier defaults."""
    vid = str(vol["volume_id"])
    driver = str(vol.get("driver") or "posix").lower()
    tier = str(vol.get("tier") or "hot").lower()
    meta = dict(vol.get("meta") or {})

    default_media_map = {
        "optical": "optical_worm",
        "ltfs": "tape_ltfs",
        "disk": "hdd_offline",
        "remote_nas": "nas_offsite",
        "s3": "cloud_object",
        "bareos": "bareos",
        "bacula": "bareos",
        "posix": (
            "nas_hot" if tier == "hot" else ("staging" if tier == "staging" else "hdd_offline")
        ),
    }
    media_class = str(meta.get("media_class") or default_media_map.get(driver, "other"))
    default_geo = "offsite" if driver in {"remote_nas", "s3"} else "home"
    geo_zone = str(meta.get("geo_zone") or default_geo)
    is_worm = bool(meta.get("is_worm", media_class == "optical_worm" or driver == "optical"))
    is_immutable_cold = tier == "cold" and driver in IMMUTABLE_COLD_DRIVERS
    label = str(meta.get("label") or vid)

    return VolumeTopology(
        volume_id=vid,
        driver=driver,
        tier=tier,
        media_class=media_class,
        geo_zone=geo_zone,
        is_worm=is_worm,
        is_immutable_cold=is_immutable_cold,
        label=label,
    )


@dataclass(frozen=True, slots=True)
class ObjectComplianceStatus:
    """Per-object 3-2-1-1-0 durability evaluation against its matched `ProtectionProfileConfig`."""

    sha256: str
    size_bytes: int
    privacy_tier: int
    primary_path: str
    profile_name: str
    compliant: bool
    total_copies: int
    immutable_cold_copies: int
    present_media_classes: tuple[str, ...]
    present_geo_zones: tuple[str, ...]
    missing_media_classes: tuple[str, ...]
    missing_geo_zones: tuple[str, ...]
    missing_total_copies: int
    missing_cold_copies: int
    missing_distinct_media_classes: int


@dataclass(frozen=True, slots=True)
class ProfileComplianceSummary:
    """Aggregated compliance metrics for one Protection Profile."""

    name: str
    description: str
    total_objects: int
    total_bytes: int
    compliant_objects: int
    non_compliant_objects: int
    missing_by_media_class: dict[str, int] = field(default_factory=dict)
    missing_by_geo_zone: dict[str, int] = field(default_factory=dict)

    @property
    def compliance_percent(self) -> float:
        if self.total_objects <= 0:
            return 100.0
        return round((self.compliant_objects / self.total_objects) * 100.0, 2)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "total_objects": self.total_objects,
            "total_bytes": self.total_bytes,
            "compliant_objects": self.compliant_objects,
            "non_compliant_objects": self.non_compliant_objects,
            "compliance_percent": self.compliance_percent,
            "missing_by_media_class": dict(self.missing_by_media_class),
            "missing_by_geo_zone": dict(self.missing_by_geo_zone),
        }


@dataclass(frozen=True, slots=True)
class ComplianceReport:
    """Full catalog 3-2-1-1-0 protection compliance report across all profiles and media."""

    total_objects: int
    compliant_objects: int
    non_compliant_objects: int
    profiles: tuple[ProfileComplianceSummary, ...]
    objects: tuple[ObjectComplianceStatus, ...]
    by_media_class: dict[str, int] = field(default_factory=dict)
    by_geo_zone: dict[str, int] = field(default_factory=dict)

    @property
    def compliance_percent(self) -> float:
        if self.total_objects <= 0:
            return 100.0
        return round((self.compliant_objects / self.total_objects) * 100.0, 2)

    def objects_missing_media_class(
        self, media_class: str, *, profile_name: str | None = None
    ) -> list[ObjectComplianceStatus]:
        return [
            o
            for o in self.objects
            if media_class in o.missing_media_classes
            and (profile_name is None or o.profile_name == profile_name)
        ]

    def objects_missing_geo_zone(
        self, geo_zone: str, *, profile_name: str | None = None
    ) -> list[ObjectComplianceStatus]:
        return [
            o
            for o in self.objects
            if geo_zone in o.missing_geo_zones
            and (profile_name is None or o.profile_name == profile_name)
        ]

    def to_dict(
        self,
        *,
        include_objects: bool = False,
        expose_tier0_paths: bool = True,
    ) -> dict[str, Any]:
        out: dict[str, Any] = {
            "total_objects": self.total_objects,
            "compliant_objects": self.compliant_objects,
            "non_compliant_objects": self.non_compliant_objects,
            "compliance_percent": self.compliance_percent,
            "by_media_class": dict(self.by_media_class),
            "by_geo_zone": dict(self.by_geo_zone),
            "profiles": [p.to_dict() for p in self.profiles],
        }
        if include_objects:
            out["non_compliant_sample"] = [
                {
                    "sha256": o.sha256,
                    "path": (
                        o.primary_path
                        if (o.privacy_tier > 0 or expose_tier0_paths)
                        else "[REDACTED_TIER0]"
                    ),
                    "size_bytes": o.size_bytes,
                    "privacy_tier": o.privacy_tier,
                    "profile": o.profile_name,
                    "missing_media_classes": list(o.missing_media_classes),
                    "missing_geo_zones": list(o.missing_geo_zones),
                    "missing_total_copies": o.missing_total_copies,
                    "missing_cold_copies": o.missing_cold_copies,
                }
                for o in self.objects
                if not o.compliant
            ][:100]
        return out


_DEFAULT_FALLBACK_PROFILE = ProtectionProfileConfig(
    name="default",
    description="Built-in 2-copy minimum baseline (configure `protection_profiles` in policy.yaml)",
    path_globs=[],
    min_verified_copies=2,
    min_cold_copies=1,
    min_distinct_media_classes=1,
)


class ComplianceEvaluator:
    """Single-query 3-2-1-1-0 Protection Profile evaluator powering Dashboard, Optical & Remote."""

    def __init__(self, store: CatalogStore, policy: PrivacyPolicy) -> None:
        self.store = store
        self.policy = policy

    def evaluate(
        self, *, include_all_objects: bool = True, sample_limit: int = 100
    ) -> ComplianceReport:
        """Evaluate 3-2-1-1-0 compliance across all active catalog objects via O(1) streaming.

        Streams rows ordered by `sha256` from a server-side PostgreSQL cursor and groups on the
        fly using `itertools.groupby`, avoiding multi-GB `fetchall()` memory spikes at 1M+ files.
        Set `include_all_objects=False` for dashboard summaries to keep only `sample_limit`
        non-compliant examples in memory.
        """
        vol_topo_cache: dict[str, VolumeTopology] = {
            str(v["volume_id"]): infer_volume_topology(v) for v in self.store.list_volumes()
        }
        media_counts: dict[str, int] = defaultdict(int)
        geo_counts: dict[str, int] = defaultdict(int)

        profile_meta: dict[str, ProtectionProfileConfig] = {
            p.name: p for p in self.policy.config.protection_profiles
        }
        prof_totals: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0, 0])
        prof_missing_media: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        prof_missing_geo: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))

        statuses: list[ObjectComplianceStatus] = []
        total_objects = 0
        total_ok = 0

        for sha, group_iter in groupby(
            self.store.iter_active_object_locations_for_compliance(),
            key=lambda r: str(r["sha256"]),
        ):
            obj_rows = list(group_iter)
            if not obj_rows:
                continue
            total_objects += 1
            size_bytes = int(obj_rows[0]["size_bytes"])
            privacy_tier = int(obj_rows[0]["privacy_tier"])
            paths = sorted({str(r["rel_path"]) for r in obj_rows if r.get("rel_path")})
            primary_path = paths[0] if paths else sha[:16]

            prof = self.policy.match_protection_profile(paths) or _DEFAULT_FALLBACK_PROFILE
            profile_meta.setdefault(prof.name, prof)

            durable_vols: set[str] = set()
            immutable_cold_vols: set[str] = set()
            present_media: set[str] = set()
            present_geo: set[str] = set()

            for r in obj_rows:
                vid = str(r["volume_id"])
                topo = vol_topo_cache.get(vid)
                if topo is None:
                    topo = infer_volume_topology(
                        {
                            "volume_id": vid,
                            "driver": r.get("driver") or "posix",
                            "tier": r.get("tier") or "hot",
                            "meta": r.get("vol_meta") or {},
                        }
                    )
                    vol_topo_cache[vid] = topo

                # Staging is transient cache, never counted as a durable copy
                if topo.tier == "staging":
                    continue
                # Cold copies MUST be readback/hash verified (`verified_at IS NOT NULL`)
                if topo.tier == "cold" and r.get("verified_at") is None:
                    continue

                durable_vols.add(vid)
                present_media.add(topo.media_class)
                present_geo.add(topo.geo_zone)
                if topo.is_immutable_cold:
                    immutable_cold_vols.add(vid)

            for m in present_media:
                media_counts[m] += 1
            for g in present_geo:
                geo_counts[g] += 1

            missing_media = tuple(
                m for m in prof.required_media_classes if m not in present_media
            )
            missing_geo = tuple(g for g in prof.required_geo_zones if g not in present_geo)
            missing_total = max(0, prof.min_verified_copies - len(durable_vols))
            missing_cold = max(0, prof.min_cold_copies - len(immutable_cold_vols))
            missing_distinct = max(0, prof.min_distinct_media_classes - len(present_media))

            is_compliant = (
                not missing_media
                and not missing_geo
                and missing_total == 0
                and missing_cold == 0
                and missing_distinct == 0
            )
            if is_compliant:
                total_ok += 1

            if include_all_objects or (not is_compliant and len(statuses) < sample_limit):
                statuses.append(
                    ObjectComplianceStatus(
                        sha256=sha,
                        size_bytes=size_bytes,
                        privacy_tier=privacy_tier,
                        primary_path=primary_path,
                        profile_name=prof.name,
                        compliant=is_compliant,
                        total_copies=len(durable_vols),
                        immutable_cold_copies=len(immutable_cold_vols),
                        present_media_classes=tuple(sorted(present_media)),
                        present_geo_zones=tuple(sorted(present_geo)),
                        missing_media_classes=missing_media,
                        missing_geo_zones=missing_geo,
                        missing_total_copies=missing_total,
                        missing_cold_copies=missing_cold,
                        missing_distinct_media_classes=missing_distinct,
                    )
                )

            bucket = prof_totals[prof.name]
            bucket[0] += 1
            bucket[1] += size_bytes
            if is_compliant:
                bucket[2] += 1
            else:
                bucket[3] += 1
            for m in missing_media:
                prof_missing_media[prof.name][m] += 1
            for g in missing_geo:
                prof_missing_geo[prof.name][g] += 1

        if total_objects == 0:
            empty_profiles = tuple(
                ProfileComplianceSummary(
                    name=p.name,
                    description=p.description,
                    total_objects=0,
                    total_bytes=0,
                    compliant_objects=0,
                    non_compliant_objects=0,
                )
                for p in self.policy.config.protection_profiles
            )
            return ComplianceReport(
                total_objects=0,
                compliant_objects=0,
                non_compliant_objects=0,
                profiles=empty_profiles,
                objects=(),
            )

        ordered_names = [p.name for p in self.policy.config.protection_profiles]
        for name in prof_totals:
            if name not in ordered_names:
                ordered_names.append(name)

        prof_summaries = tuple(
            ProfileComplianceSummary(
                name=name,
                description=profile_meta[name].description,
                total_objects=prof_totals[name][0],
                total_bytes=prof_totals[name][1],
                compliant_objects=prof_totals[name][2],
                non_compliant_objects=prof_totals[name][3],
                missing_by_media_class=dict(prof_missing_media[name]),
                missing_by_geo_zone=dict(prof_missing_geo[name]),
            )
            for name in ordered_names
        )

        return ComplianceReport(
            total_objects=total_objects,
            compliant_objects=total_ok,
            non_compliant_objects=total_objects - total_ok,
            profiles=prof_summaries,
            objects=tuple(statuses),
            by_media_class=dict(sorted(media_counts.items())),
            by_geo_zone=dict(sorted(geo_counts.items())),
        )
