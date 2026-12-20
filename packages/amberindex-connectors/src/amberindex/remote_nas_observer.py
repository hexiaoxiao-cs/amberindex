"""Strictly read-only Offsite / China Remote NAS observer (`SHA256SUMS` & `rclone hashsum`).

Designed to run safely on read-only Search/Web LXC nodes (`amberindex-connectors`) where no
storage-writing or active mover code (`amberindex-archiver`) is installed.

- `verify_manifest_text`: reconciles a remote `SHA256SUMS` file into PostgreSQL `locations`
  (marking `geo_zone`, e.g. `offsite_cn`, and evicting vanished remote locations).
- `verify_via_rclone_hashsum`: executes read-only `rclone hashsum sha256 <remote>` with strict
  `0600` rclone config permission checks and reconciles the result.
- Contains ZERO outbound push / copy / write methods (active `rclone_push` lives exclusively in
  `amberindex-archiver`'s `RemoteNasTarget`).
"""

from __future__ import annotations

import subprocess
from collections.abc import Callable, Sequence

from amberindex.catalog import CatalogStore
from amberindex.config import RemoteNasConfig
from amberindex.remote_verify import (
    RemoteVerifyResult,
    build_rclone_base_cmd,
    default_rclone_runner,
    parse_sha256sums_lines,
    reconcile_remote_sha256_manifest,
)

CommandRunner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]


class RemoteNasObserver:
    """Strictly read-only verifier tracking files synced to an offsite/China remote NAS."""

    driver_name: str = "remote_nas"
    media_class: str = "nas_offsite"

    def __init__(
        self,
        *,
        remote_cfg: RemoteNasConfig,
        store: CatalogStore,
        cmd_runner: CommandRunner | None = None,
    ) -> None:
        self.remote_cfg = remote_cfg
        self.volume_id = remote_cfg.volume_id
        self.geo_zone = remote_cfg.geo_zone
        self.store = store
        self._run_cmd = cmd_runner or default_rclone_runner

    def verify_manifest_text(self, manifest_text: str) -> RemoteVerifyResult:
        """Reconcile a remote `sha256sum` / `rclone hashsum sha256` listing into PostgreSQL SoT."""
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
        base_cmd = build_rclone_base_cmd(
            self.remote_cfg,
            require_binary=(self._run_cmd is default_rclone_runner),
        )
        proc = self._run_cmd([*base_cmd, "hashsum", "sha256", self.remote_cfg.rclone_remote])
        return self.verify_manifest_text(proc.stdout)


__all__ = [
    "RemoteNasObserver",
    "RemoteVerifyResult",
    "parse_sha256sums_lines",
]
