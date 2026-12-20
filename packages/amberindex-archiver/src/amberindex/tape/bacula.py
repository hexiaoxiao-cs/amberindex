"""Backward-compatible re-exports of the Bareos/Bacula coexistence pre-flight verifier."""

from amberindex.tape.bareos import (
    BaculaCheckResult,
    Track1CheckResult,
    verify_bacula_dir_config,
    verify_bacula_sd_config,
    verify_bareos_dir_config,
    verify_bareos_sd_config,
)

__all__ = [
    "BaculaCheckResult",
    "Track1CheckResult",
    "verify_bacula_dir_config",
    "verify_bacula_sd_config",
    "verify_bareos_dir_config",
    "verify_bareos_sd_config",
]
