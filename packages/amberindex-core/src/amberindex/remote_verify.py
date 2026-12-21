"""Pure-Python read-only remote NAS SHA-256 manifest parser & catalog reconciler.

Zero subprocesses, zero filesystem writes, and zero external dependencies beyond `amberindex-core`.
Shared cleanly by:
- `amberindex-connectors` (`RemoteNasObserver`: strictly read-only `list` & `verify`)
- `amberindex-archiver` (`RemoteNasTarget`: active `rclone_push` + post-push verification)
"""

from __future__ import annotations

import re
import shutil
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from amberindex.catalog import CatalogStore
from amberindex.config import RemoteNasConfig
from amberindex.policy import normalize_rel_path

_HASHSUM_LINE_RE = re.compile(r"^(?P<sha>[0-9a-fA-F]{64})\s+\*?(?P<path>.+?)\s*$")


@dataclass(frozen=True, slots=True)
class RemoteVerifyResult:
    """Outcome of reconciling a remote NAS SHA-256 listing into AmberIndex PostgreSQL SoT."""

    volume_id: str
    geo_zone: str
    remote_entries_parsed: int
    matched_objects: int
    unmatched_remote_files: int
    evicted_vanished_locations: int
    projector_jobs_enqueued: int


class RemoteObserver(Protocol):
    """Strictly read-only contract for verifying offsite/remote NAS copies into the catalog."""

    volume_id: str
    geo_zone: str
    driver_name: str
    media_class: str

    def verify_manifest_text(self, manifest_text: str) -> RemoteVerifyResult: ...

    def verify_via_rclone_hashsum(self) -> RemoteVerifyResult: ...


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


def build_rclone_base_cmd(
    remote_cfg: RemoteNasConfig,
    *,
    require_binary: bool = True,
) -> list[str]:
    """Validate `rclone` binary & `0600` config permissions and return base command argv."""
    rclone_bin = shutil.which("rclone")
    if rclone_bin is None and require_binary:
        raise RuntimeError("`rclone` executable not found on PATH.")
    cmd = [rclone_bin or "rclone"]
    cfg_file = remote_cfg.rclone_config_file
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


def default_rclone_runner(cmd: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(cmd), check=True, capture_output=True, text=True, timeout=7200)


def register_remote_nas_volume(
    store: CatalogStore,
    remote_cfg: RemoteNasConfig,
    *,
    driver_name: str = "remote_nas",
    media_class: str = "nas_offsite",
) -> None:
    """Register or update a remote/offsite NAS volume record in PostgreSQL SoT."""
    store.register_volume(
        volume_id=remote_cfg.volume_id,
        driver=driver_name,
        tier="cold",
        status="online",
        meta={
            "media_class": media_class,
            "geo_zone": remote_cfg.geo_zone,
            "label": remote_cfg.label or f"Offsite NAS ({remote_cfg.geo_zone})",
            "rclone_remote": remote_cfg.rclone_remote,
            "encrypted_transport": remote_cfg.encrypted_transport,
            "mode": remote_cfg.mode,
        },
    )


def reconcile_remote_sha256_manifest(
    *,
    store: CatalogStore,
    remote_cfg: RemoteNasConfig,
    manifest_text: str,
    driver_name: str = "remote_nas",
    media_class: str = "nas_offsite",
) -> RemoteVerifyResult:
    """Reconcile a remote `sha256sum` / `rclone hashsum sha256` listing into AmberIndex SoT."""
    register_remote_nas_volume(
        store, remote_cfg, driver_name=driver_name, media_class=media_class
    )
    entries = parse_sha256sums_lines(manifest_text)
    now = datetime.now(UTC)

    objs_by_sha = store.get_objects_bulk([sha for sha, _ in entries]) if entries else {}

    seen_rel_paths: set[str] = set()
    matched = 0
    unmatched = 0
    dirty_shas: set[str] = set()

    for sha, rel_path in entries:
        obj = objs_by_sha.get(sha)
        if obj is None:
            unmatched += 1
            continue
        seen_rel_paths.add(rel_path)
        store.upsert_location(
            sha256=sha,
            volume_id=remote_cfg.volume_id,
            container_path="",
            rel_path=rel_path,
            data_offset=None,
            data_size=int(obj["size_bytes"]),
            codec="rclone_crypt" if remote_cfg.encrypted_transport else "none",
            verified_at=now,
            state="active",
        )
        matched += 1
        dirty_shas.add(sha)

    # Mark previously tracked remote locations that vanished on the remote NAS as evicted
    # Guard with `matched > 0` so an unrelated/empty manifest never wipes valid remote records.
    evicted = 0
    if matched > 0:
        for loc in store.list_locations_for_volume(remote_cfg.volume_id, active_only=True):
            rel = str(loc["rel_path"])
            if rel not in seen_rel_paths:
                store.mark_location_state(
                    volume_id=remote_cfg.volume_id,
                    rel_path=rel,
                    container_path=str(loc["container_path"] or ""),
                    state="evicted",
                )
                evicted += 1
                dirty_shas.add(str(loc["sha256"]))

    if dirty_shas:
        store.enqueue_jobs_batch(
            [(sha, 3, "projector") for sha in sorted(dirty_shas)]
        )

    return RemoteVerifyResult(
        volume_id=remote_cfg.volume_id,
        geo_zone=remote_cfg.geo_zone,
        remote_entries_parsed=len(entries),
        matched_objects=matched,
        unmatched_remote_files=unmatched,
        evicted_vanished_locations=evicted,
        projector_jobs_enqueued=len(dirty_shas),
    )


__all__ = [
    "RemoteObserver",
    "RemoteVerifyResult",
    "build_rclone_base_cmd",
    "default_rclone_runner",
    "parse_sha256sums_lines",
    "reconcile_remote_sha256_manifest",
    "register_remote_nas_volume",
]
