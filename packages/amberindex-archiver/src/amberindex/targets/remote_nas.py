"""Offsite / China Remote NAS `ArchiveTarget` (active `rclone_push` + post-push verification).

Note on architectural split:
- Strictly read-only remote verification (`list` / `verify`) lives in `amberindex-connectors`
  (`amberindex.remote_nas_observer.RemoteNasObserver`), sharing pure reconciliation logic from
  `amberindex.remote_verify`.
- Active outbound pushing (`mode: rclone_push`, `push_missing_files`, `amberctl remote sync`)
  lives exclusively here in `amberindex-archiver`, enforcing Tier 0 encryption gates and strictly
  read-only reads from local NAS volumes.
"""

from __future__ import annotations

import subprocess
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from amberindex.catalog import CatalogStore
from amberindex.compliance import ComplianceEvaluator
from amberindex.config import AmberindexConfig, RemoteNasConfig
from amberindex.policy import PrivacyPolicy, PrivacyTier, normalize_rel_path
from amberindex.remote_verify import (
    RemoteVerifyResult as RemoteVerifyResult,
)
from amberindex.remote_verify import (
    build_rclone_base_cmd,
    default_rclone_runner,
    reconcile_remote_sha256_manifest,
)
from amberindex.remote_verify import (
    parse_sha256sums_lines as parse_sha256sums_lines,
)
from amberindex.storage_guard import assert_not_readonly_storage

CommandRunner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]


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
    """Offsite/geo-redundant NAS archiver target (e.g., China home NAS over Tailscale/rclone)."""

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
        self._run_cmd = cmd_runner or default_rclone_runner

    def _rclone_base_cmd(self) -> list[str]:
        return build_rclone_base_cmd(
            self.remote_cfg,
            require_binary=(self._run_cmd is default_rclone_runner),
        )

    def verify_manifest_text(self, manifest_text: str) -> RemoteVerifyResult:
        """Reconcile a remote `sha256sum` / `rclone hashsum sha256` listing into AmberIndex SoT."""
        return reconcile_remote_sha256_manifest(
            store=self.store,
            remote_cfg=self.remote_cfg,
            manifest_text=manifest_text,
            driver_name=self.driver_name,
            media_class=self.media_class,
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

        eligible = []
        for obj in missing:
            # Strict privacy gate: NEVER push Tier 0 files offsite unless allowed AND encrypted!
            if obj.privacy_tier == int(PrivacyTier.TIER0_BLACKLIST) and not (
                rc.allow_tier0 and rc.encrypted_transport
            ):
                blocked_tier0 += 1
                continue
            eligible.append(obj)

        locs_by_sha = (
            self.store.list_locations_for_sha256s([o.sha256 for o in eligible], active_only=True)
            if eligible
            else {}
        )
        resolved_src = src_root.resolve()

        for obj in eligible:
            locs = [
                loc
                for loc in locs_by_sha.get(obj.sha256, [])
                if str(loc["volume_id"]) == source_volume_id and not loc.get("container_path")
            ]
            if not locs:
                skipped_offline += 1
                continue

            rel = normalize_rel_path(str(locs[0]["rel_path"]))
            raw_file = resolved_src / rel
            if raw_file.is_symlink():
                skipped_offline += 1
                continue
            abs_file = raw_file.resolve()
            if not abs_file.is_relative_to(resolved_src) or not abs_file.is_file():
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
                str(resolved_src),
                rc.rclone_remote,
                "--files-from-raw",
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
