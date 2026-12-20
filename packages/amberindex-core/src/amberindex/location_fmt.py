"""Pure-string location container parsers & restore command formatters (zero external deps)."""

from __future__ import annotations

import re
from typing import Any

_BAREOS_CONTAINER_RE = re.compile(
    r"^bareos:job=(?P<job_id>\d+):client=(?P<client>[^:]*):files=(?P<files>[^:]*)"
    r":part=(?P<part>\d+/\d+)(?::type=(?P<job_type>[^:]*))?(?::pool=(?P<pool>.*))?$"
)


def format_bareos_container_path(
    *,
    job_id: int,
    client_name: str,
    start_file: int,
    end_file: int,
    part_index: int,
    total_parts: int,
    job_type: str = "B",
    pool_name: str = "",
) -> str:
    """Encode Bareos job & physical tape position into deterministic `locations.container_path`."""
    safe_client = client_name.replace(":", "_")
    safe_pool = pool_name.replace(":", "_")
    return (
        f"bareos:job={job_id}:client={safe_client}:files={start_file}-{end_file}"
        f":part={part_index}/{total_parts}:type={job_type}:pool={safe_pool}"
    )


def parse_bareos_container_path(container_path: str) -> dict[str, Any] | None:
    """Parse structured Bareos metadata from `locations.container_path` for UI/CLI display."""
    match = _BAREOS_CONTAINER_RE.match(container_path or "")
    if not match:
        return None
    return {
        "job_id": int(match.group("job_id")),
        "client": match.group("client"),
        "tape_files": match.group("files"),
        "part": match.group("part"),
        "job_type": match.group("job_type") or "B",
        "pool": match.group("pool") or "",
    }


def format_bareos_restore_command(*, job_id: int, full_path: str) -> str:
    """Generate a safe, copyable `bconsole` restore command hint (read-only suggestion)."""
    sanitized = full_path.replace("\r", "").replace("\n", "")
    escaped = sanitized.replace("\\", "\\\\").replace('"', '\\"').replace("'", "'\\''")
    return f"bconsole <<< 'restore jobid={int(job_id)} file=\"{escaped}\" yes'"


__all__ = [
    "format_bareos_container_path",
    "format_bareos_restore_command",
    "parse_bareos_container_path",
]
