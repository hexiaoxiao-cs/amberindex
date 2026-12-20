"""Hardware abstraction layer for HPE LTO-9 SCSI tape drive & Bareos/Bacula coexistence.

All SCSI/tape commands (`sg_turs`, `stenc`, `ltfs`, `mkltfs`, `mt`, `bconsole`, `btape`) sit behind
`TapeDriver`, with both `RealLtoDriver` (production Proxmox VM) and `MockTapeDriver` (full
stateful hardware-free test simulator).
"""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol

TapeFormat = Literal["ltfs", "bareos", "bacula", "blank", "unknown"]

_ARC_LABEL_RE = re.compile(r"\b(ARC-\d{3,}[AB])\b")
_DEFAULT_TRACK1_LABEL_REGEX = r"\b((?:BAR|BAC|BAREOS)-\d{3,})\b"
_JOBID_RE = re.compile(r"JobId\s*=\s*(\d+)", re.IGNORECASE)
_KAD_RE = re.compile(
    r"(?:Key Associated Data|KAD)\s*[:=]\s*([^\r\n]+)",
    re.IGNORECASE,
)
_SAFE_BCONSOLE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,128}$")


def _validate_bconsole_token(value: str, *, field_name: str) -> str:
    if not value or "\r" in value or "\n" in value or not _SAFE_BCONSOLE_TOKEN_RE.match(value):
        raise TapeDriverError(f"Unsafe bconsole parameter {field_name}: {value!r}")
    return value


class TapeDriverError(RuntimeError):
    """Raised when a low-level SCSI/stenc/LTFS/Bareos/Bacula driver operation fails."""


@dataclass(frozen=True, slots=True)
class TapeProbeResult:
    format: TapeFormat
    label: str | None = None
    raw_info: str = ""


@dataclass(frozen=True, slots=True)
class EncryptionStatus:
    enabled: bool
    algorithm: int
    kad: str
    ckod: bool


@dataclass(frozen=True, slots=True)
class DiskUsage:
    total_bytes: int
    used_bytes: int
    free_bytes: int

    @property
    def usage_ratio(self) -> float:
        if self.total_bytes <= 0:
            return 0.0
        return self.used_bytes / self.total_bytes

    @property
    def usage_percent(self) -> float:
        return self.usage_ratio * 100.0


def get_filesystem_usage(path: str | Path) -> DiskUsage:
    """Query POSIX filesystem disk usage via `os.statvfs`."""
    st = os.statvfs(str(path))
    total = int(st.f_frsize * st.f_blocks)
    free = int(st.f_frsize * st.f_bavail)
    used = max(0, total - int(st.f_frsize * st.f_bfree))
    return DiskUsage(total_bytes=total, used_bytes=used, free_bytes=free)


class TapeDriver(Protocol):
    """Protocol abstracting all physical SCSI/LTO-9, stenc, LTFS, and Bareos/Bacula commands."""

    def test_unit_ready(self, sg_device: str) -> bool: ...

    def enable_encryption(
        self, nst_device: str, key_file: Path, algorithm: int = 1
    ) -> EncryptionStatus: ...

    def get_encryption_status(self, nst_device: str) -> EncryptionStatus: ...

    def track1_unmount(self, storage_name: str) -> None: ...

    def track1_run_copy_job(
        self, storage_name: str, copy_job: str = "CopyUncopiedToTape"
    ) -> str: ...

    def probe_tape(self, sg_device: str, nst_device: str) -> TapeProbeResult: ...

    def format_ltfs(self, sg_device: str, volume_label: str) -> None: ...

    def mount_ltfs(self, sg_device: str, mountpoint: Path) -> None: ...

    def unmount_ltfs(self, mountpoint: Path) -> None: ...

    def get_mount_usage(self, mountpoint: Path) -> DiskUsage: ...

    def eject_tape(self, nst_device: str) -> None: ...


def _parse_bconsole_job_status(list_output: str) -> str | None:
    """Extract single-letter Bareos/Bacula jobstatus (T/W/E/f/A) from `list jobid=...` output."""
    for line in list_output.splitlines():
        if "|" not in line:
            continue
        cells = [c.strip() for c in line.split("|") if c.strip()]
        # Typical Bareos/Bacula table row ends with JobStatus single letter like 'T', 'W', 'E', 'f'
        if cells and cells[0].isdigit():
            for cell in reversed(cells):
                if len(cell) == 1 and cell in {"T", "W", "E", "f", "A", "R", "C"}:
                    return cell
    return None


class RealLtoDriver:
    """Production driver invoking `sg_turs`, `stenc`, `ltfs`, `mkltfs`, `mt`, `bconsole`/`btape`."""

    def __init__(
        self,
        *,
        command_timeout: int = 300,
        copy_job_timeout: int = 86400,
        sd_config_path: str | Path = Path("/etc/bareos/bareos-sd.d"),
        track1_label_regex: str = _DEFAULT_TRACK1_LABEL_REGEX,
        track1_engine: Literal["bareos", "bacula"] = "bareos",
        bconsole_config_path: str | Path | None = None,
    ) -> None:
        self._timeout = command_timeout
        self._copy_job_timeout = copy_job_timeout
        self._sd_config_path = Path(sd_config_path)
        self._track1_label_re = re.compile(track1_label_regex)
        self._track1_engine: Literal["bareos", "bacula"] = track1_engine
        self._bconsole_config_path = (
            Path(bconsole_config_path) if bconsole_config_path is not None else None
        )

    def _bconsole_cmd(self) -> list[str]:
        """Build `bconsole` argv, validating `0600` perms on restricted console config."""
        if self._bconsole_config_path is None:
            return ["bconsole"]
        cfg = self._bconsole_config_path
        if not cfg.is_file():
            raise TapeDriverError(f"Restricted bconsole config file not found: {cfg}")
        mode = cfg.stat().st_mode & 0o777
        if mode & 0o077:
            raise TapeDriverError(
                f"bconsole config {cfg} has overly broad permissions ({oct(mode)}); "
                "run `chmod 0600` to protect restricted Bareos Console credentials."
            )
        return ["bconsole", "-c", str(cfg)]

    def _run(
        self,
        cmd: Sequence[str],
        *,
        input_text: str | None = None,
        check: bool = True,
        timeout: int | None = None,
    ) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                list(cmd),
                input=input_text,
                capture_output=True,
                text=True,
                check=check,
                timeout=timeout or self._timeout,
            )
        except subprocess.CalledProcessError as exc:
            raise TapeDriverError(
                f"Command {cmd!r} failed (rc={exc.returncode}): "
                f"{(exc.stderr or exc.stdout).strip()}"
            ) from exc

    def test_unit_ready(self, sg_device: str) -> bool:
        proc = self._run(["sg_turs", sg_device], check=False, timeout=30)
        return proc.returncode == 0

    def enable_encryption(
        self, nst_device: str, key_file: Path, algorithm: int = 1
    ) -> EncryptionStatus:
        if not key_file.is_file():
            raise TapeDriverError(f"stenc key file not found: {key_file}")
        mode = key_file.stat().st_mode & 0o777
        if mode & 0o007:
            raise TapeDriverError(
                f"stenc key file {key_file} is world-readable (mode {oct(mode)}); "
                "run `chmod 0400` before enabling LTO hardware encryption."
            )
        self._run(
            [
                "stenc",
                "-f",
                nst_device,
                "-e",
                "on",
                "-a",
                str(algorithm),
                "-k",
                str(key_file),
                "--ckod",
            ],
            timeout=60,
        )
        return self.get_encryption_status(nst_device)

    def get_encryption_status(self, nst_device: str) -> EncryptionStatus:
        proc = self._run(["stenc", "-f", nst_device, "--detail"], timeout=60)
        out = proc.stdout
        enabled = "encryption: on" in out.lower() or "writing: on" in out.lower()
        ckod = "ckod" in out.lower() or "clear key on demount" in out.lower()
        kad_match = _KAD_RE.search(out)
        kad = kad_match.group(1).strip() if kad_match else ""
        return EncryptionStatus(enabled=enabled, algorithm=1, kad=kad, ckod=ckod)

    def track1_unmount(self, storage_name: str) -> None:
        safe_storage = _validate_bconsole_token(storage_name, field_name="storage_name")
        self._run(
            self._bconsole_cmd(),
            input_text=f"unmount storage={safe_storage}\nquit\n",
            check=False,
            timeout=60,
        )

    def track1_run_copy_job(
        self, storage_name: str, copy_job: str = "CopyUncopiedToTape"
    ) -> str:
        """Mount storage in Bareos/Bacula, trigger Copy Job, and wait synchronously for finish."""
        safe_storage = _validate_bconsole_token(storage_name, field_name="storage_name")
        safe_job = _validate_bconsole_token(copy_job, field_name="copy_job")
        bcmd = self._bconsole_cmd()
        run_proc = self._run(
            bcmd,
            input_text=f"mount storage={safe_storage}\nrun job={safe_job} yes\nquit\n",
            timeout=120,
        )
        combined = run_proc.stdout
        match = _JOBID_RE.search(run_proc.stdout)
        if not match:
            lowered = combined.lower()
            if "no jobs" in lowered or "0 jobs" in lowered or "nothing to" in lowered:
                return combined
            raise TapeDriverError(
                f"Could not parse JobId from {self._track1_engine} bconsole output for "
                f"{safe_job!r}; refusing to unmount/eject prematurely."
            )
        job_id = match.group(1)
        wait_proc = self._run(
            bcmd,
            input_text=f"wait jobid={job_id}\nlist jobid={job_id}\nquit\n",
            timeout=self._copy_job_timeout,
        )
        combined += "\n" + wait_proc.stdout
        status = _parse_bconsole_job_status(wait_proc.stdout)
        if status in {"E", "f", "A"}:
            raise TapeDriverError(
                f"{self._track1_engine} copy job {safe_job} (JobId={job_id}) "
                f"ended with failure status={status!r}"
            )
        return combined

    # Backward-compatible aliases
    bacula_unmount = track1_unmount
    bacula_run_copy_job = track1_run_copy_job

    def probe_tape(self, sg_device: str, nst_device: str) -> TapeProbeResult:
        # 1. Inspect tape Medium Auxiliary Memory (MAM) via `sg_read_attr`.
        #    MAM is unencrypted cartridge metadata, so LTFS ARC-xxx labels can be read safely
        #    BEFORE deciding whether to enable `stenc` encryption.
        mam = self._run(["sg_read_attr", sg_device], check=False, timeout=30)
        mam_text = (mam.stdout or "") + "\n" + (mam.stderr or "")
        arc_match = _ARC_LABEL_RE.search(mam_text)
        if arc_match:
            return TapeProbeResult(format="ltfs", label=arc_match.group(1), raw_info=mam_text)

        # 2. Check Bareos/Bacula label via `btape -c <sd_config_path> <nst_device>` (`readlabel`)
        t1 = self._run(
            ["btape", "-c", str(self._sd_config_path), nst_device],
            input_text="readlabel\nquit\n",
            check=False,
            timeout=60,
        )
        t1_text = (t1.stdout or "") + "\n" + (t1.stderr or "")
        t1_match = self._track1_label_re.search(t1_text)
        if t1_match:
            return TapeProbeResult(
                format=self._track1_engine,
                label=t1_match.group(1),
                raw_info=t1_text,
            )

        # 3. Distinguish blank/unformatted vs unrecognized tape
        lowered = (mam_text + "\n" + t1_text).lower()
        if "blank" in lowered or "end of data" in lowered or "no volume label" in lowered:
            return TapeProbeResult(format="blank", label=None, raw_info=lowered[:500])

        return TapeProbeResult(format="unknown", label=None, raw_info=lowered[:500])

    def format_ltfs(self, sg_device: str, volume_label: str) -> None:
        self._run(["mkltfs", "-d", sg_device, "-n", volume_label], timeout=1800)

    def mount_ltfs(self, sg_device: str, mountpoint: Path) -> None:
        mountpoint.mkdir(parents=True, exist_ok=True)
        self._run(["ltfs", "-o", f"devname={sg_device}", str(mountpoint)], timeout=300)

    def unmount_ltfs(self, mountpoint: Path) -> None:
        self._run(["umount", str(mountpoint)], timeout=300)

    def get_mount_usage(self, mountpoint: Path) -> DiskUsage:
        return get_filesystem_usage(mountpoint)

    def eject_tape(self, nst_device: str) -> None:
        self._run(["mt", "-f", nst_device, "offline"], timeout=300)


@dataclass(slots=True)
class MockCartridge:
    """Simulated physical LTO-9 tape cartridge backed by a directory on local disk."""

    format: TapeFormat
    label: str | None
    backing_dir: Path
    capacity_bytes: int = 18_000_000_000_000  # 18 TB native LTO-9
    preexisting_used_bytes: int = 0
    encryption_kad: str = ""
    encrypted: bool = False


class MockTapeDriver:
    """Stateful mock implementing `TapeDriver` for full hardware-free automation testing."""

    def __init__(
        self,
        *,
        tur_failures_before_ready: int = 0,
        expected_kad: str = "MOCK-AES256-KAD-001",
    ) -> None:
        self.loaded_cartridge: MockCartridge | None = None
        self.mounted_at: Path | None = None
        self.encryption_status: EncryptionStatus = EncryptionStatus(
            enabled=False, algorithm=0, kad="", ckod=False
        )
        self.tur_failures_remaining = tur_failures_before_ready
        self.expected_kad = expected_kad
        self.call_log: list[str] = []
        self.track1_copy_runs: list[str] = []
        self.ejected_cartridges: list[MockCartridge] = []
        self.fail_on_mount: Exception | None = None

    @property
    def bacula_copy_runs(self) -> list[str]:
        return self.track1_copy_runs

    def insert_cartridge(self, cartridge: MockCartridge) -> None:
        cartridge.backing_dir.mkdir(parents=True, exist_ok=True)
        self.loaded_cartridge = cartridge
        self.mounted_at = None
        self.encryption_status = EncryptionStatus(enabled=False, algorithm=0, kad="", ckod=False)

    def test_unit_ready(self, sg_device: str) -> bool:
        self.call_log.append(f"sg_turs:{sg_device}")
        if self.loaded_cartridge is None:
            return False
        if self.tur_failures_remaining > 0:
            self.tur_failures_remaining -= 1
            return False
        return True

    def enable_encryption(
        self, nst_device: str, key_file: Path, algorithm: int = 1
    ) -> EncryptionStatus:
        self.call_log.append(f"stenc_on:{nst_device}:algo={algorithm}:ckod=True")
        if self.loaded_cartridge is None:
            raise TapeDriverError("No tape cartridge loaded.")
        self.encryption_status = EncryptionStatus(
            enabled=True,
            algorithm=algorithm,
            kad=self.expected_kad,
            ckod=True,
        )
        self.loaded_cartridge.encrypted = True
        self.loaded_cartridge.encryption_kad = self.expected_kad
        return self.encryption_status

    def get_encryption_status(self, nst_device: str) -> EncryptionStatus:
        self.call_log.append(f"stenc_detail:{nst_device}")
        return self.encryption_status

    def track1_unmount(self, storage_name: str) -> None:
        self.call_log.append(f"track1_unmount:{storage_name}")

    def track1_run_copy_job(
        self, storage_name: str, copy_job: str = "CopyUncopiedToTape"
    ) -> str:
        self.call_log.append(f"track1_copy:{storage_name}:{copy_job}")
        label = self.loaded_cartridge.label if self.loaded_cartridge else "NONE"
        self.track1_copy_runs.append(f"{storage_name}:{copy_job}:{label}")
        return f"OK: Copied uncopied jobs via {copy_job} to {label}"

    bacula_unmount = track1_unmount
    bacula_run_copy_job = track1_run_copy_job

    def probe_tape(self, sg_device: str, nst_device: str) -> TapeProbeResult:
        self.call_log.append(f"probe:{sg_device}")
        if self.loaded_cartridge is None:
            return TapeProbeResult(format="unknown", label=None, raw_info="no media")
        return TapeProbeResult(
            format=self.loaded_cartridge.format,
            label=self.loaded_cartridge.label,
            raw_info=f"mock:{self.loaded_cartridge.format}:{self.loaded_cartridge.label}",
        )

    def format_ltfs(self, sg_device: str, volume_label: str) -> None:
        self.call_log.append(f"mkltfs:{sg_device}:{volume_label}")
        if self.loaded_cartridge is None:
            raise TapeDriverError("No tape cartridge loaded to format.")
        self.loaded_cartridge.format = "ltfs"
        self.loaded_cartridge.label = volume_label
        self.loaded_cartridge.backing_dir.mkdir(parents=True, exist_ok=True)

    def mount_ltfs(self, sg_device: str, mountpoint: Path) -> None:
        self.call_log.append(f"ltfs_mount:{sg_device}:{mountpoint}")
        if self.fail_on_mount is not None:
            raise self.fail_on_mount
        if self.loaded_cartridge is None or self.loaded_cartridge.format != "ltfs":
            raise TapeDriverError("Cannot mount LTFS: cartridge is not LTFS formatted.")

        mountpoint.parent.mkdir(parents=True, exist_ok=True)
        if mountpoint.is_symlink():
            mountpoint.unlink()
        elif mountpoint.exists():
            mountpoint.rmdir()
        mountpoint.symlink_to(self.loaded_cartridge.backing_dir, target_is_directory=True)
        self.mounted_at = mountpoint

    def unmount_ltfs(self, mountpoint: Path) -> None:
        self.call_log.append(f"ltfs_unmount:{mountpoint}")
        if mountpoint.is_symlink():
            mountpoint.unlink()
        mountpoint.mkdir(parents=True, exist_ok=True)
        self.mounted_at = None

    def get_mount_usage(self, mountpoint: Path) -> DiskUsage:
        if self.loaded_cartridge is None:
            raise TapeDriverError("No cartridge loaded.")
        actual_written = 0
        backing = self.loaded_cartridge.backing_dir
        if backing.is_dir():
            for dirpath, _, filenames in os.walk(backing):
                for fname in filenames:
                    p = Path(dirpath) / fname
                    if p.is_file():
                        actual_written += p.stat().st_size
        used = self.loaded_cartridge.preexisting_used_bytes + actual_written
        total = self.loaded_cartridge.capacity_bytes
        return DiskUsage(total_bytes=total, used_bytes=used, free_bytes=max(0, total - used))

    def eject_tape(self, nst_device: str) -> None:
        self.call_log.append(f"mt_offline:{nst_device}")
        if self.mounted_at is not None:
            self.unmount_ltfs(self.mounted_at)
        # Hardware `--ckod` clears AES-256 key automatically on tape demount!
        if self.encryption_status.ckod:
            self.encryption_status = EncryptionStatus(
                enabled=False, algorithm=0, kad="", ckod=False
            )
        if self.loaded_cartridge is not None:
            self.ejected_cartridges.append(self.loaded_cartridge)
            self.loaded_cartridge = None
