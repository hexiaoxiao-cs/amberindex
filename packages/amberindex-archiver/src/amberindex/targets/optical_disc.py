"""Blu-ray WORM optical disc `ArchiveTarget` (BD-R / BDXL / M-DISC, PAR2 ECC & UDF 2.50 ISO).

Designed for physical optical media characteristics:
- Random-access WORM storage (no giant `.tar` needed; files remain directly browsable).
- Reserves configurable PAR2 Reed-Solomon recovery blocks (default 10%) + self-healing
  `/_catalog/<volume_id>.manifest.jsonl.zst` + `SHA256SUMS` + `.amberindex_volume.json`.
- Builds a portable UDF 2.50 `.iso` (via `xorriso`) burnable on macOS, Linux, or Windows,
  then performs full page-cache-bypassed SHA-256 readback verification after burning to
  permanently seal the WORM volume (`status = 'sealed'`, `media_class = 'optical_worm'`).
"""

from __future__ import annotations

import contextlib
import json
import re
import shutil
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from amberindex.catalog import CatalogStore
from amberindex.compliance import ComplianceEvaluator
from amberindex.config import AmberindexConfig
from amberindex.fs_utils import copy_and_hash
from amberindex.policy import PrivacyPolicy, normalize_rel_path
from amberindex.scanner import compute_sha256
from amberindex.storage_guard import assert_not_readonly_storage
from amberindex.tape.manifest import export_tape_manifest
from amberindex.targets.base import drop_page_cache
from amberindex.targets.removable_disk import VOLUME_MARKER_FILENAME

CommandRunner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]

# Realistic usable byte budgets after UDF 2.50 filesystem overhead
OPTICAL_MEDIA_PROFILES: dict[str, int] = {
    "bdr-25g": 23_000_000_000,
    "mdisc-25g": 23_000_000_000,
    "bdr-50g": 46_500_000_000,
    "mdisc-50g": 46_500_000_000,
    "bdxl-100g": 93_000_000_000,
    "mdisc-100g": 93_000_000_000,
}
_SAFE_VOL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{1,31}$")
_CATALOG_RESERVE_BYTES = 64 * 1024 * 1024  # 64 MiB for manifests & UDF metadata


def _default_run_cmd(cmd: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(cmd), check=True, capture_output=True, text=True, timeout=3600)


def validate_optical_volume_id(volume_id: str) -> str:
    if not _SAFE_VOL_ID_RE.match(volume_id):
        raise ValueError(
            f"Unsafe optical volume_id {volume_id!r} (expected e.g. 'BD-001' or 'MDISC-001')."
        )
    return volume_id


@dataclass(frozen=True, slots=True)
class OpticalPlannedFile:
    sha256: str
    source_volume_id: str
    source_abs_path: Path
    disc_rel_path: str
    size_bytes: int
    profile_name: str


@dataclass(frozen=True, slots=True)
class OpticalDiscPlan:
    volume_id: str
    media_profile: str
    media_capacity_bytes: int
    par2_redundancy_percent: int
    usable_data_budget_bytes: int
    planned_bytes: int
    files: tuple[OpticalPlannedFile, ...] = field(default_factory=tuple)
    skipped_too_large: int = 0
    skipped_offline_source: int = 0

    @property
    def fill_percent(self) -> float:
        if self.usable_data_budget_bytes <= 0:
            return 0.0
        return round((self.planned_bytes / self.usable_data_budget_bytes) * 100.0, 2)


@dataclass(frozen=True, slots=True)
class OpticalBuildResult:
    volume_id: str
    staging_tree: Path
    iso_path: Path | None
    files_copied: int
    total_bytes: int
    par2_generated: bool
    manifest_sha256: str


@dataclass(frozen=True, slots=True)
class OpticalVerifyResult:
    volume_id: str
    geo_zone: str
    verified_files: int
    total_bytes: int
    sealed: bool


class OpticalDiscTarget:
    """Blu-ray / M-DISC WORM optical archive planner, ISO builder & post-burn verifier."""

    driver_name: str = "optical"
    media_class: str = "optical_worm"

    def __init__(
        self,
        *,
        store: CatalogStore,
        config: AmberindexConfig,
        policy: PrivacyPolicy,
        volume_roots: Mapping[str, Path] | None = None,
        cmd_runner: CommandRunner | None = None,
    ) -> None:
        self.store = store
        self.config = config
        self.policy = policy
        self._volume_roots: dict[str, Path] = {
            "NAS-HOT": config.paths.nas_hot_root,
            config.immich.volume_id: config.immich.upload_location,
            **{nv.volume_id: nv.path for nv in config.nas_volumes},
            **dict(volume_roots or {}),
        }
        self._run_cmd = cmd_runner or _default_run_cmd

    def _resolve_online_source(
        self,
        sha256: str,
        *,
        locs: list[dict[str, Any]] | None = None,
        vol_map: dict[str, dict[str, Any]] | None = None,
    ) -> tuple[str, Path, str] | None:
        """Locate an active, readable online hot copy of `sha256` without touching cold media."""
        active_locs = (
            locs
            if locs is not None
            else self.store.list_locations_for_sha256(sha256, active_only=True)
        )
        for loc in active_locs:
            vid = str(loc["volume_id"])
            if loc.get("container_path"):
                continue
            vol = vol_map.get(vid) if vol_map is not None else self.store.get_volume(vid)
            if vol is None or vol["tier"] != "hot":
                continue
            root = self._volume_roots.get(vid)
            if root is None:
                meta_root = (vol.get("meta") or {}).get("root")
                if meta_root:
                    root = Path(str(meta_root))
            if root is None:
                continue
            rel = normalize_rel_path(str(loc["rel_path"]))
            resolved_root = root.resolve()
            raw_candidate = resolved_root / rel
            if raw_candidate.is_symlink():
                continue
            candidate = raw_candidate.resolve()
            if candidate.is_relative_to(resolved_root) and candidate.is_file():
                return vid, candidate, rel
        return None

    def plan_disc(
        self,
        *,
        volume_id: str,
        media_profile: str = "bdr-25g",
        par2_redundancy_percent: int = 10,
        profile_filter: str | None = None,
        capacity_override_bytes: int | None = None,
    ) -> OpticalDiscPlan:
        """Bin-pack online files missing an `optical_worm` copy up to exact disc + PAR2 budget."""
        validate_optical_volume_id(volume_id)
        if capacity_override_bytes is not None:
            raw_cap = int(capacity_override_bytes)
        else:
            key = media_profile.lower()
            if key not in OPTICAL_MEDIA_PROFILES:
                raise ValueError(
                    f"Unknown optical media profile {media_profile!r}; "
                    f"choose from {sorted(OPTICAL_MEDIA_PROFILES)}."
                )
            raw_cap = OPTICAL_MEDIA_PROFILES[key]

        if not (0 <= par2_redundancy_percent <= 50):
            raise ValueError("par2_redundancy_percent must be between 0 and 50.")

        reserve = min(_CATALOG_RESERVE_BYTES, raw_cap // 10)
        usable_after_meta = max(0, raw_cap - reserve)
        usable_budget = int(usable_after_meta / (1.0 + (par2_redundancy_percent / 100.0)))

        report = ComplianceEvaluator(self.store, self.policy).evaluate()
        candidates = report.objects_missing_media_class(
            self.media_class, profile_name=profile_filter
        )
        # If no profile explicitly requires optical_worm yet, allow explicit planning of all objects
        if not candidates and not self.policy.config.protection_profiles:
            candidates = [
                o for o in report.objects if self.media_class not in o.present_media_classes
            ]

        # Largest-first within budget (First-Fit Decreasing) packs discs tightly; fetch active
        # locations in bounded chunks so large catalogs never send 100k+ items in one ANY(%s) array.
        ordered = sorted(candidates, key=lambda o: (-o.size_bytes, o.primary_path))
        vol_map = {str(v["volume_id"]): v for v in self.store.list_volumes()}
        planned: list[OpticalPlannedFile] = []
        used = 0
        skipped_too_large = 0
        skipped_offline = 0

        fitting_objs = []
        for obj in ordered:
            if obj.size_bytes > usable_budget:
                skipped_too_large += 1
            else:
                fitting_objs.append(obj)

        chunk_size = 500
        for idx in range(0, len(fitting_objs), chunk_size):
            if used >= usable_budget:
                break
            chunk = fitting_objs[idx : idx + chunk_size]
            locs_by_sha = self.store.list_locations_for_sha256s(
                [o.sha256 for o in chunk], active_only=True
            )
            for obj in chunk:
                if used + obj.size_bytes > usable_budget:
                    continue
                found = self._resolve_online_source(
                    obj.sha256,
                    locs=locs_by_sha.get(obj.sha256, []),
                    vol_map=vol_map,
                )
                if found is None:
                    skipped_offline += 1
                    continue
                src_vid, src_abs, rel_path = found
                disc_rel = normalize_rel_path(Path("files") / src_vid.lower() / rel_path)
                planned.append(
                    OpticalPlannedFile(
                        sha256=obj.sha256,
                        source_volume_id=src_vid,
                        source_abs_path=src_abs,
                        disc_rel_path=disc_rel,
                        size_bytes=obj.size_bytes,
                        profile_name=obj.profile_name,
                    )
                )
                used += obj.size_bytes

        return OpticalDiscPlan(
            volume_id=volume_id,
            media_profile=media_profile,
            media_capacity_bytes=raw_cap,
            par2_redundancy_percent=par2_redundancy_percent,
            usable_data_budget_bytes=usable_budget,
            planned_bytes=used,
            files=tuple(planned),
            skipped_too_large=skipped_too_large,
            skipped_offline_source=skipped_offline,
        )

    def build_iso(
        self,
        plan: OpticalDiscPlan,
        *,
        work_dir: str | Path,
        output_iso: str | Path | None = None,
        generate_par2: bool = True,
        geo_zone: str = "home",
    ) -> OpticalBuildResult:
        """Stage planned files read-only into `work_dir`, add PAR2 + manifest, and master ISO."""
        validate_optical_volume_id(plan.volume_id)
        if not plan.files:
            raise RuntimeError(f"Cannot build optical disc {plan.volume_id!r}: plan has 0 files.")

        existing = self.store.get_volume(plan.volume_id)
        if existing is not None and existing.get("status") == "sealed":
            raise RuntimeError(
                f"Optical volume {plan.volume_id!r} is already SEALED (WORM); refusing rebuild."
            )

        stage_root = assert_not_readonly_storage(
            Path(work_dir) / plan.volume_id,
            config=self.config,
            operation="stage optical disc tree",
        )
        iso_target: Path | None = None
        if output_iso is not None:
            iso_target = assert_not_readonly_storage(
                output_iso, config=self.config, operation="write optical UDF ISO"
            )
            iso_target.parent.mkdir(parents=True, exist_ok=True)

        if stage_root.exists():
            shutil.rmtree(stage_root)
        stage_root.mkdir(parents=True, exist_ok=True)

        # Register disc volume as 'open' until post-burn physical verification seals it
        self.store.register_volume(
            volume_id=plan.volume_id,
            driver=self.driver_name,
            tier="cold",
            status="open",
            capacity_bytes=plan.media_capacity_bytes,
            meta={
                "media_class": self.media_class,
                "geo_zone": geo_zone,
                "is_worm": True,
                "media_profile": plan.media_profile,
                "par2_redundancy_percent": plan.par2_redundancy_percent,
                "label": f"Blu-ray WORM ({plan.media_profile})",
            },
        )

        copied_entries: list[dict[str, Any]] = []
        copied_hashes: dict[str, str] = {}
        total_bytes = 0
        for item in plan.files:
            dst = (stage_root / item.disc_rel_path).resolve()
            if not dst.is_relative_to(stage_root):
                raise RuntimeError(f"Unsafe disc path escaping staging root: {item.disc_rel_path}")
            dst.parent.mkdir(parents=True, exist_ok=True)
            actual_sha, copied_bytes = copy_and_hash(item.source_abs_path, dst)
            with contextlib.suppress(OSError):
                shutil.copystat(item.source_abs_path, dst)
            if actual_sha != item.sha256:
                raise RuntimeError(
                    f"Source file changed during optical staging ({item.source_abs_path}): "
                    f"expected={item.sha256}, got={actual_sha}"
                )
            total_bytes += copied_bytes
            copied_hashes[item.disc_rel_path] = actual_sha
            # Record unverified location (`verified_at=None`) until burned disc readback passes!
            self.store.upsert_location(
                sha256=item.sha256,
                volume_id=plan.volume_id,
                container_path="",
                rel_path=item.disc_rel_path,
                data_offset=None,
                data_size=item.size_bytes,
                codec="none",
                verified_at=None,
                state="active",
            )
            copied_entries.append(
                {
                    "sha256": item.sha256,
                    "rel_path": item.disc_rel_path,
                    "size_bytes": item.size_bytes,
                }
            )

        # Optional PAR2 Reed-Solomon recovery blocks for scratch/bit-rot resilience.
        # Pass `-R -B <stage_root> <stage_root>/files` instead of enumerating every file on argv
        # so discs with 20k+ small files never hit Linux `ARG_MAX` limits.
        par2_generated = False
        if generate_par2 and plan.par2_redundancy_percent > 0:
            par2_bin = shutil.which("par2create") or shutil.which("par2")
            if par2_bin is not None or self._run_cmd is not _default_run_cmd:
                par2_dir = stage_root / "_par2"
                par2_dir.mkdir(parents=True, exist_ok=True)
                par2_file = par2_dir / f"{plan.volume_id}.par2"
                files_tree = stage_root / "files"
                cmd_prefix = (
                    [par2_bin or "par2", "c"]
                    if (par2_bin or "par2").endswith("par2")
                    else [par2_bin or "par2create"]
                )
                self._run_cmd(
                    [
                        *cmd_prefix,
                        "-R",
                        "-B",
                        str(stage_root),
                        f"-r{plan.par2_redundancy_percent}",
                        str(par2_file),
                        str(files_tree),
                    ]
                )
                par2_generated = True

        # Write optical volume marker + self-healing `/_catalog/` manifest & SHA256SUMS
        marker = stage_root / VOLUME_MARKER_FILENAME
        marker.write_text(
            json.dumps(
                {
                    "volume_id": plan.volume_id,
                    "driver": self.driver_name,
                    "media_class": self.media_class,
                    "media_profile": plan.media_profile,
                    "geo_zone": geo_zone,
                    "par2_redundancy_percent": plan.par2_redundancy_percent,
                    "created_at": datetime.now(UTC).isoformat(),
                    "files": copied_entries,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        manifest_res = export_tape_manifest(
            self.store,
            volume_id=plan.volume_id,
            ltfs_mountpoint=stage_root,
            verified_batch_hashes=copied_hashes,
        )

        # Optionally master standard UDF 2.50 ISO via `xorriso`
        built_iso: Path | None = None
        if iso_target is not None:
            xorriso_bin = shutil.which("xorriso")
            if xorriso_bin is None and self._run_cmd is _default_run_cmd:
                raise RuntimeError(
                    "`xorriso` not found on PATH; install `xorriso` to master UDF 2.50 ISOs."
                )
            self._run_cmd(
                [
                    xorriso_bin or "xorriso",
                    "-as",
                    "mkisofs",
                    "-udf",
                    "-V",
                    plan.volume_id,
                    "-r",
                    "-J",
                    "-o",
                    str(iso_target),
                    str(stage_root),
                ]
            )
            built_iso = iso_target

        self.store.update_volume_used_bytes(plan.volume_id, total_bytes)
        return OpticalBuildResult(
            volume_id=plan.volume_id,
            staging_tree=stage_root,
            iso_path=built_iso,
            files_copied=len(copied_entries),
            total_bytes=total_bytes,
            par2_generated=par2_generated,
            manifest_sha256=manifest_res.manifest_sha256,
        )

    def verify_burned_disc(
        self,
        *,
        volume_id: str,
        mountpoint: str | Path,
        geo_zone: str | None = None,
    ) -> OpticalVerifyResult:
        """Read back EVERY file from the mounted burned Blu-ray disc, verify SHA-256, and SEAL."""
        validate_optical_volume_id(volume_id)
        root = Path(mountpoint).resolve()
        if not root.is_dir():
            raise FileNotFoundError(f"Mounted optical disc directory not found: {root}")

        marker = root / VOLUME_MARKER_FILENAME
        if not marker.is_file():
            raise RuntimeError(
                f"Missing {VOLUME_MARKER_FILENAME} on optical mount {root}; refusing verification."
            )
        meta = json.loads(marker.read_text(encoding="utf-8"))
        if meta.get("volume_id") != volume_id:
            raise RuntimeError(
                f"Optical disc label mismatch: expected {volume_id!r}, "
                f"found {meta.get('volume_id')!r}."
            )

        planned_entries = list(meta.get("files") or [])
        if not planned_entries:
            raise RuntimeError(f"Optical disc marker on {root} lists 0 files.")

        verified_ts = datetime.now(UTC)
        total_bytes = 0
        for entry in planned_entries:
            rel_path = normalize_rel_path(str(entry["rel_path"]))
            expected_sha = str(entry["sha256"])
            raw_disk_file = root / rel_path
            if raw_disk_file.is_symlink():
                raise RuntimeError(
                    f"Refusing symlink on optical disc {volume_id!r}: {rel_path}"
                )
            disk_file = raw_disk_file.resolve()
            if not disk_file.is_relative_to(root) or not disk_file.is_file():
                raise RuntimeError(
                    f"Missing file on burned optical disc {volume_id!r}: {rel_path}"
                )
            drop_page_cache(disk_file)
            actual_sha = compute_sha256(disk_file)
            if actual_sha != expected_sha:
                raise RuntimeError(
                    f"Optical disc SHA-256 readback mismatch for {rel_path} on {volume_id!r}: "
                    f"expected={expected_sha}, got={actual_sha}"
                )
            total_bytes += disk_file.stat().st_size

        resolved_geo = geo_zone or str(meta.get("geo_zone") or "home")
        self.store.register_volume(
            volume_id=volume_id,
            driver=self.driver_name,
            tier="cold",
            status="sealed",
            meta={
                "media_class": self.media_class,
                "geo_zone": resolved_geo,
                "is_worm": True,
                "media_profile": str(meta.get("media_profile") or "bdr-25g"),
                "verified_at": verified_ts.isoformat(),
                "label": f"Blu-ray WORM ({meta.get('media_profile') or 'BD-R'})",
            },
        )
        projector_shas: set[str] = set()
        for entry in planned_entries:
            sha = str(entry["sha256"])
            self.store.upsert_location(
                sha256=sha,
                volume_id=volume_id,
                container_path="",
                rel_path=normalize_rel_path(str(entry["rel_path"])),
                data_offset=None,
                data_size=int(entry["size_bytes"]),
                codec="none",
                verified_at=verified_ts,
                state="active",
            )
            projector_shas.add(sha)

        if projector_shas:
            self.store.enqueue_jobs_batch(
                [(sha, 3, "projector") for sha in sorted(projector_shas)]
            )

        self.store.update_volume_used_bytes(volume_id, total_bytes)
        return OpticalVerifyResult(
            volume_id=volume_id,
            geo_zone=resolved_geo,
            verified_files=len(planned_entries),
            total_bytes=total_bytes,
            sealed=True,
        )
