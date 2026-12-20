"""Pre-flight verifier for Bareos / Bacula SD & Director coexistence safeguards.

Supports both Bareos modular config directories (`/etc/bareos/bareos-sd.d/`,
`/etc/bareos/bareos-dir.d/`) and single-file configs (`bacula-sd.conf`, `bacula-dir.conf`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class Track1CheckResult:
    ok: bool
    errors: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


# Backward-compatible alias
BaculaCheckResult = Track1CheckResult


def _read_config_tree(path: str | Path) -> str:
    """Read a single `.conf` file or recursively concatenate all `*.conf` files in a directory."""
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(f"Config path does not exist: {target}")
    if target.is_file():
        return target.read_text(encoding="utf-8", errors="ignore")

    conf_files = sorted(p for p in target.rglob("*.conf") if p.is_file())
    if not conf_files:
        raise FileNotFoundError(f"No *.conf files found under directory: {target}")
    return "\n\n".join(p.read_text(encoding="utf-8", errors="ignore") for p in conf_files)


def _extract_tape_device_blocks(text: str) -> str:
    """Extract `Device { ... }` blocks for Tape devices if present, else return full text."""
    blocks = re.findall(r"Device\s*\{[^{}]*\}", text, flags=re.IGNORECASE | re.DOTALL)
    tape_blocks = [
        b
        for b in blocks
        if re.search(
            r"Device\s*Type\s*=\s*Tape\b|Archive\s*Device\s*=\s*/dev/(?:n?st|tape)",
            b,
            re.IGNORECASE,
        )
    ]
    return "\n\n".join(tape_blocks) if tape_blocks else text


def verify_bareos_sd_config(config_path: str | Path) -> Track1CheckResult:
    """Verify Bareos/Bacula SD config enforces safe single-drive sharing with LTFS."""
    text = _extract_tape_device_blocks(_read_config_tree(config_path))
    errors: list[str] = []

    # Bareos/Bacula directive keywords are case- and whitespace-insensitive
    required_directives = (
        ("Always Open", r"Always\s*Open\s*=\s*no\b"),
        ("AutomaticMount", r"Automatic\s*Mount\s*=\s*no\b"),
        ("LabelMedia", r"Label\s*Media\s*=\s*no\b"),
    )
    for directive, pattern in required_directives:
        if not re.search(pattern, text, re.IGNORECASE):
            errors.append(f"SD config missing required safeguard: `{directive} = no`")

    return Track1CheckResult(ok=not errors, errors=tuple(errors))


def verify_bareos_dir_config(
    config_path: str | Path, *, staging_path: str = "/mnt/tape_staging"
) -> Track1CheckResult:
    """Verify Bareos/Bacula Director config excludes staging, wires alerts & Copy job."""
    text = _read_config_tree(config_path)
    errors: list[str] = []
    warnings: list[str] = []

    if staging_path not in text:
        errors.append(
            f"Director FileSet must explicitly exclude staging path `{staging_path}`"
        )
    if not re.search(r"operatorcommand\s*=", text, re.IGNORECASE):
        warnings.append("Director Messages does not configure `operatorcommand` for urgent alerts")
    if not re.search(r"mailcommand\s*=", text, re.IGNORECASE):
        warnings.append("Director Messages does not configure `mailcommand` for status alerts")
    if not re.search(r"Selection\s+Type\s*=\s*PoolUncopiedJobs\b", text, re.IGNORECASE):
        warnings.append(
            "No Copy Job with `Selection Type = PoolUncopiedJobs` found in Director config"
        )

    return Track1CheckResult(ok=not errors, errors=tuple(errors), warnings=tuple(warnings))


# Backward-compatible aliases
verify_bacula_sd_config = verify_bareos_sd_config
verify_bacula_dir_config = verify_bareos_dir_config
