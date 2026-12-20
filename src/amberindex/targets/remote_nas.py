"""Offsite / China Remote NAS `ArchiveTarget` (read-only hashsum verify + optional rclone push).

Supports two clean operational modes:
1. `verify_only` (Safest default): Keep using your existing cross-border sync tool (Tailscale +
   Synology Hyper Backup / Drive / rsync / rclone); AmberIndex runs read-only `rclone hashsum
   sha256` or imports a remote `SHA256SUMS` manifest to verify copies and register `geo_zone`
   (e.g., `offsite_cn`) in `locations`.
2. `rclone_push`: Policy-driven sync pushing ONLY files missing this `geo_zone` via `rclone copy
   --files-from --checksum [--bwlimit ...]`, strictly read-only on local NAS, with mandatory
   Tier 0 privacy gating (never pushes Tier 0 unless explicitly allowed AND encrypted).
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from amberindex.catalog import CatalogStore
from amberindex.compliance import ComplianceEvaluator
from amberindex.config import AmberindexConfig, RemoteNasConfig
from amberindex.policy import PrivacyPolicy, PrivacyTier, normalize_rel_path
from amberindex.storage_guard import assert_not_readonly_storage

CommandRunner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]
_HASHSUM_LINE_RE = re.compile(r"^(?P<sha>[0-9a-fA-F]{64})\s+\*?(?P<path>.+?)\s*$")


def _default_run_cmd(cmd: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(cmd), check=True, capture_output=True, text=True, timeout=7200)


def parse_sha256sums_lines(text: str) -> list[tuple[str, str]]:
    """Parse standard `sha256sum` / `rclone hashsum sha256` output into `(sha256, rel_path)`."""
    parsed: list[tuple[str, str]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m = _HASHSUM_LINE_RE.match(line)
        if not m:
            continue
        sha = m.group("sha").lower()
        rel = normalize_rel_path(m.group("path"))
        if rel:
            parsed.append((sha, rel))
    return parsed


@dataclass(frozen=True, slots=True)
class RemoteVerifyResult:
    volume_id: str
    geo_zone: str
    remote_entries_parsed: int
    matched_objects: int
    unmatched_remote_files: int
    evicted_vanished_locations: int
    projector_jobs_enqueued: int


@dataclass(frozen=True, slots=True)
class RemotePushResult:
    volume_id: str
    geo_zone: str
    files_selected: int
    bytes_selected: int
    blocked_tier0_files: int
    skipped_offline_files: int
    verify_result: RemoteVerifyResult | None = None


class RemoteNasTarget:
    """Offsite/geo-redundant NAS target (e.g., China home NAS over Tailscale/rclone)."""

    driver_name: str = "remote_nas"
    media_class: str = "nas_offsite"

    def __init__(
        self,
        *,
        remote_cfg: RemoteNasConfig,
        store: CatalogStore,
        config: AmberindexConfig,
        policy: PrivacyPolicy,
        volume_roots: Mapping[str, Path] | None = None,
        cmd_runner: CommandRunner | None = None,
    ) -> None:
        self.remote_cfg = remote_cfg
        self.volume_id = remote_cfg.volume_id
        self.geo_zone = remote_cfg.geo_zone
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

    def _rclone_base_cmd(self) -> list[str]:
        rclone_bin = shutil.which("rclone")
        if rclone_bin is None and self._run_cmd is _default_run_cmd:
            raise RuntimeError("`rclone` executable not found on PATH.")
        cmd = [rclone_bin or "rclone"]
        cfg_file = self.remote_cfg.rclone_config_file
        if cfg_file is not None:
            if not cfg_file.is_file():
                raise FileNotFoundError(f"rclone config file not found: {cfg_file}")
            mode = cfg_file.stat().st_mode & 0o777
            if mode & 0o077:
                raise PermissionError(
                    f"rclone config {cfg_file} has overly broad permissions ({oct(mode)}); "
                    "run `chmod 0600` to protect remote NAS credentials."
                )
            cmd.extend(["--config", str(cfg_file)])
        return cmd

    def _register_volume(self) -> None:
        rc = self.remote_cfg
        self.store.register_volume(
            volume_id=rc.volume_id,
            driver=self.driver_name,
            tier="cold",
            status="online",
            meta={
                "media_class": self.media_class,
                "geo_zone": rc.geo_zone,
                "label": rc.label or f"Offsite NAS ({rc.geo_zone})",
                "rclone_remote": rc.rclone_remote,
                "encrypted_transport": rc.encrypted_transport,
                "mode": rc.mode,
            },
        )

    def verify_manifest_text(self, manifest_text: str) -> RemoteVerifyResult:
        """Reconcile a remote `sha256sum` / `rclone hashsum sha256` listing into AmberIndex SoT."""
        self._register_volume()
        entries = parse_sha256sums_lines(manifest_text)
        now = datetime.now(UTC)

        seen_rel_paths: set[str] = set()
        matched = 0
        unmatched = 0
        dirty_shas: set[str] = set()

        for sha, rel_path in entries:
            obj = self.store.get_object(sha)
            if obj is None:
                unmatched += 1
                continue
            seen_rel_paths.add(rel_path)
            self.store.upsert_location(
                sha256=sha,
                volume_id=self.volume_id,
                container_path="",
                rel_path=rel_path,
                data_offset=None,
                data_size=int(obj["size_bytes"]),
                codec="rclone_crypt" if self.remote_cfg.encrypted_transport else "none",
                verified_at=now,
                state="active",
            )
            matched += 1
            dirty_shas.add(sha)

        # Mark previously tracked remote locations that vanished on the remote NAS as evicted
        evicted = 0
        if entries:
            for loc in self.store.list_locations_for_volume(self.volume_id, active_only=True):
                rel = str(loc["rel_path"])
                if rel not in seen_rel_paths:
                    self.store.mark_location_state(
                        volume_id=self.volume_id,
                        rel_path=rel,
                        container_path=str(loc["container_path"] or ""),
                        state="evicted",
                    )
                    evicted += 1
                    dirty_shas.add(str(loc["sha256"]))

        for sha in sorted(dirty_shas):
            self.store.enqueue_job(sha256=sha, stage=3, plugin_name="projector")

        return RemoteVerifyResult(
            volume_id=self.volume_id,
            geo_zone=self.geo_zone,
            remote_entries_parsed=len(entries),
            matched_objects=matched,
            unmatched_remote_files=unmatched,
            evicted_vanished_locations=evicted,
            projector_jobs_enqueued=len(dirty_shas),
        )

    def verify_via_rclone_hashsum(self) -> RemoteVerifyResult:
        """Run read-only `rclone hashsum sha256 <remote>` and update verified offsite locations."""
        if not self.remote_cfg.rclone_remote:
            raise ValueError(
                f"Remote target {self.volume_id!r} has no `rclone_remote` configured."
            )
        cmd = [*self._rclone_base_cmd(), "hashsum", "sha256", self.remote_cfg.rclone_remote]
        proc = self._run_cmd(cmd)
        return self.verify_manifest_text(proc.stdout)

    def push_missing_files(
        self,
        *,
        source_volume_id: str = "NAS-HOT",
        profile_filter: str | None = None,
        dry_run: bool = False,
        verify_after: bool = True,
    ) -> RemotePushResult:
        """Policy-driven read-only push of files missing `geo_zone` via `rclone copy`."""
        rc = self.remote_cfg
        if rc.mode != "rclone_push":
            raise PermissionError(
                f"Remote target {self.volume_id!r} is configured in `mode='verify_only'`; "
                "refusing outbound push. Set `mode: rclone_push` to enable orchestrated sync."
            )
        if not rc.rclone_remote:
            raise ValueError(f"Remote target {self.volume_id!r} requires `rclone_remote`.")

        src_root = self._volume_roots.get(source_volume_id)
        if src_root is None or not src_root.is_dir():
            raise FileNotFoundError(
                f"Online source volume {source_volume_id!r} root unavailable: {src_root}"
            )

        report = ComplianceEvaluator(self.store, self.policy).evaluate()
        missing = report.objects_missing_geo_zone(self.geo_zone, profile_name=profile_filter)

        selected_rel_paths: list[str] = []
        selected_bytes = 0
        blocked_tier0 = 0
        skipped_offline = 0

        for obj in missing:
            # Strict privacy gate: NEVER push Tier 0 files offsite unless allowed AND encrypted!
            if obj.privacy_tier == int(PrivacyTier.TIER0_BLACKLIST) and not (
                rc.allow_tier0 and rc.encrypted_transport
            ):
                blocked_tier0 += 1
                continue

            locs = [
                loc
                for loc in self.store.list_locations_for_sha256(obj.sha256, active_only=True)
                if str(loc["volume_id"]) == source_volume_id and not loc.get("container_path")
            ]
            if not locs:
                skipped_offline += 1
                continue

            rel = normalize_rel_path(str(locs[0]["rel_path"]))
            abs_file = (src_root.resolve() / rel).resolve()
            if not abs_file.is_relative_to(src_root.resolve()) or not abs_file.is_file():
                skipped_offline += 1
                continue
            selected_rel_paths.append(rel)
            selected_bytes += obj.size_bytes

        if not selected_rel_paths:
            return RemotePushResult(
                volume_id=self.volume_id,
                geo_zone=self.geo_zone,
                files_selected=0,
                bytes_selected=0,
                blocked_tier0_files=blocked_tier0,
                skipped_offline_files=skipped_offline,
            )

        with tempfile.TemporaryDirectory(prefix="amberindex_rclone_") as tmp_dir:
            assert_not_readonly_storage(
                tmp_dir, config=self.config, operation="write rclone file list"
            )
            files_from = Path(tmp_dir) / "files.txt"
            files_from.write_text("\n".join(selected_rel_paths) + "\n", encoding="utf-8")

            cmd = [
                *self._rclone_base_cmd(),
                "copy",
                str(src_root.resolve()),
                rc.rclone_remote,
                "--files-from",
                str(files_from),
                "--checksum",
            ]
            if rc.bwlimit:
                cmd.extend(["--bwlimit", rc.bwlimit])
            if dry_run:
                cmd.append("--dry-run")
            self._run_cmd(cmd)

        verify_res = (
            self.verify_via_rclone_hashsum() if (verify_after and not dry_run) else None
        )
        return RemotePushResult(
            volume_id=self.volume_id,
            geo_zone=self.geo_zone,
            files_selected=len(selected_rel_paths),
            bytes_selected=selected_bytes,
            blocked_tier0_files=blocked_tier0,
            skipped_offline_files=skipped_offline,
            verify_result=verify_res,
        )
