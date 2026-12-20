"""Full-auto `udev`-triggered LTO-9 tape state machine (`tape-agent`) & manual `tape init`.

Enforces:
- Invariant 3: Dual-Copy Eviction Lock (triggers eviction check only after Copy B verification).
- Invariant 4: NEVER auto-formats blank/unrecognized tapes (ejects + high-priority ntfy).
- Invariant 6: Operates exclusively through `TapeDriver`.
- Invariant 7: Exports `/_catalog/<vol>.manifest.jsonl.zst` + `SHA256SUMS` before unmount.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import re
import shutil
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from amberindex.catalog import CatalogStore
from amberindex.config import AmberindexConfig
from amberindex.notify import Notifier
from amberindex.packer import validate_safe_batch_id
from amberindex.policy import normalize_rel_path
from amberindex.scanner import compute_sha256
from amberindex.tape.driver import TapeDriver
from amberindex.tape.manifest import export_tape_manifest
from amberindex.tape.watermark import EvictionEngine

_ARC_SLOT_RE = re.compile(r"^(ARC-\d{3,})([AB])$")


@dataclass(frozen=True, slots=True)
class TapeAgentResult:
    action: str
    volume_id: str | None = None
    batches_written: tuple[str, ...] = field(default_factory=tuple)
    bytes_written: int = 0
    evicted_batches: tuple[str, ...] = field(default_factory=tuple)
    aborted: bool = False
    error: str | None = None


def _drop_page_cache(path: Path) -> None:
    """Flush file buffers and advise OS kernel to evict page cache before tape readback."""
    try:
        with path.open("rb") as fh:
            os.fsync(fh.fileno())
            if hasattr(os, "posix_fadvise") and hasattr(os, "POSIX_FADV_DONTNEED"):
                os.posix_fadvise(fh.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
    except OSError:
        pass


def parse_ltfs_copy_slot(volume_id: str) -> tuple[str, str]:
    """Parse `(pair_id, copy_slot)` from an LTFS label (`ARC-001A` -> `('ARC-001', 'A')`)."""
    match = _ARC_SLOT_RE.match(volume_id.strip())
    if not match:
        raise ValueError(
            f"LTFS archive volume label must match 'ARC-<digits>[A|B]', got: {volume_id!r}"
        )
    return match.group(1), match.group(2)


class TapeAgent:
    """Executes the full-auto LTO-9 tape insertion state machine behind an exclusive `flock`."""

    def __init__(
        self,
        store: CatalogStore,
        driver: TapeDriver,
        config: AmberindexConfig,
        notifier: Notifier,
        *,
        sleep_fn: Callable[[float], None] = time.sleep,
        monotonic_fn: Callable[[], float] = time.monotonic,
        max_tur_retries: int = 10,
        tur_backoff_seconds: float = 2.0,
        abort_poll_interval_seconds: float = 1.0,
    ) -> None:
        self.store = store
        self.driver = driver
        self.config = config
        self.notifier = notifier
        self._sleep = sleep_fn
        self._monotonic = monotonic_fn
        self._max_tur_retries = max_tur_retries
        self._tur_backoff = tur_backoff_seconds
        self._abort_poll_interval = abort_poll_interval_seconds
        self.eviction_engine = EvictionEngine(store, config, notifier)

    @contextlib.contextmanager
    def _acquire_drive_lock(self):
        lock_path = self.config.paths.drive_lock_file
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fh = lock_path.open("a+")
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            fh.close()
            yield False
            return
        try:
            yield True
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            fh.close()

    def _wait_drive_ready(self) -> bool:
        sg_dev = self.config.tape.sg_device
        for attempt in range(self._max_tur_retries):
            if self.driver.test_unit_ready(sg_dev):
                return True
            if attempt + 1 < self._max_tur_retries:
                self._sleep(self._tur_backoff)
        return False

    def _wait_abort_window(
        self, *, label: str, description: str, encrypted_note: str = "encrypted"
    ) -> bool:
        """Notify operator and wait `abort_window_seconds` polling for `/run/amberindex/abort`."""
        window = self.config.tape.abort_window_seconds
        abort_file = self.config.paths.abort_flag_file

        self.notifier.send(
            f"Detected {label} ({encrypted_note}). {description} in {window}s. "
            "Run `amberctl abort` to cancel.",
            title=f"AmberIndex Auto-Flush Countdown ({label})",
            priority="default",
            tags=("hourglass_flowing_sand",),
        )

        if abort_file.exists():
            abort_file.unlink(missing_ok=True)
            return True

        if window <= 0:
            return False

        deadline = self._monotonic() + window
        while self._monotonic() < deadline:
            if abort_file.exists():
                abort_file.unlink(missing_ok=True)
                return True
            remaining = deadline - self._monotonic()
            self._sleep(min(self._abort_poll_interval, max(0.0, remaining)))

        if abort_file.exists():
            abort_file.unlink(missing_ok=True)
            return True
        return False

    def _write_and_verify_batch_to_ltfs(
        self,
        *,
        batch_id: str,
        volume_id: str,
        copy_slot: str,
        mountpoint: Path,
    ) -> int:
        """Sequentially copy staged batch files to LTFS, readback-verify SHA-256, & update DB."""
        validate_safe_batch_id(batch_id)
        staging_batches_root = (self.config.paths.staging_root / "batches").resolve()
        staging_batch_dir = (staging_batches_root / batch_id).resolve()
        if (
            not staging_batch_dir.is_relative_to(staging_batches_root)
            or staging_batch_dir == staging_batches_root
            or not staging_batch_dir.is_dir()
        ):
            raise FileNotFoundError(f"Staging batch directory missing: {staging_batch_dir}")

        staging_locs = self.store.list_locations_for_batch(
            batch_id, volume_id="STAGING", active_only=True
        )
        if not staging_locs:
            raise RuntimeError(
                f"Refusing to flush batch {batch_id!r}: no active STAGING locations in catalog."
            )

        tape_batch_dir = mountpoint / "batches" / batch_id
        tape_batch_dir.mkdir(parents=True, exist_ok=True)

        # Collect physical files in staging batch (both `.tar` bundles and loose files)
        files_to_copy: list[tuple[Path, Path, str]] = []
        for dirpath, dirnames, filenames in os.walk(staging_batch_dir):
            dirnames[:] = sorted(dirnames)
            for fname in sorted(filenames):
                src = Path(dirpath) / fname
                if not src.is_symlink() and src.is_file():
                    rel_under_batch = src.relative_to(staging_batch_dir)
                    tape_rel = normalize_rel_path(Path("batches") / batch_id / rel_under_batch)
                    files_to_copy.append((src, tape_batch_dir / rel_under_batch, tape_rel))

        # 1. Sequential stream write to LTFS tape
        written_bytes = 0
        expected_hashes: list[tuple[Path, str, str]] = []
        for src, dst, tape_rel in files_to_copy:
            dst.parent.mkdir(parents=True, exist_ok=True)
            expected_sha = compute_sha256(src)
            shutil.copyfile(src, dst)
            _drop_page_cache(dst)
            written_bytes += dst.stat().st_size
            expected_hashes.append((dst, expected_sha, tape_rel))

        # 2. Post-write readback SHA-256 verification directly from mounted tape
        verified_sha_by_rel: dict[str, str] = {}
        for dst, expected_sha, tape_rel in expected_hashes:
            actual_sha = compute_sha256(dst)
            if actual_sha != expected_sha:
                raise RuntimeError(
                    f"Tape readback SHA-256 mismatch for {dst}: "
                    f"expected={expected_sha}, got={actual_sha}"
                )
            verified_sha_by_rel[tape_rel] = actual_sha

        # 3. Verify EVERY catalog location in `staging_locs` matches a verified tape file
        #    BEFORE recording `verified_at` (prevents false verification on partial/missing files!)
        for loc in staging_locs:
            phys_rel = normalize_rel_path(
                str(loc["container_path"]) if loc["container_path"] else str(loc["rel_path"])
            )
            if phys_rel not in verified_sha_by_rel:
                raise RuntimeError(
                    f"Staging catalog integrity mismatch in {batch_id!r}: physical file "
                    f"{phys_rel!r} was not written/verified on tape {volume_id!r}."
                )
            if not loc["container_path"] and verified_sha_by_rel[phys_rel] != str(loc["sha256"]):
                raise RuntimeError(
                    f"Loose file SHA-256 mismatch for {phys_rel!r} in {batch_id!r}: "
                    f"catalog={loc['sha256']}, tape={verified_sha_by_rel[phys_rel]}"
                )

        # 4. Record verified cold locations in PostgreSQL SoT (preserving tar data_offset!)
        verified_ts = datetime.now(UTC)
        for loc in staging_locs:
            self.store.upsert_location(
                sha256=str(loc["sha256"]),
                volume_id=volume_id,
                container_path=str(loc["container_path"] or ""),
                rel_path=str(loc["rel_path"]),
                data_offset=loc["data_offset"],
                data_size=loc["data_size"],
                codec=str(loc["codec"] or "none"),
                mtime=loc["mtime"],
                batch_id=batch_id,
                verified_at=verified_ts,
                state="active",
            )
            self.store.enqueue_job(sha256=str(loc["sha256"]), stage=3, plugin_name="projector")

        self.store.record_batch_copy_verified(
            batch_id=batch_id,
            copy_slot=copy_slot,
            volume_id=volume_id,
            verified_at=verified_ts,
        )
        return written_bytes

    def handle_tape_insertion(self) -> TapeAgentResult:
        """Run the full-auto tape insertion state machine (Section 8.3)."""
        with self._acquire_drive_lock() as acquired:
            if not acquired:
                return TapeAgentResult(action="locked_busy")

            tape_cfg = self.config.tape
            mountpoint = self.config.paths.ltfs_mountpoint
            mounted = False

            try:
                # Step 2: Confirm drive ready via `sg_turs`
                if not self._wait_drive_ready():
                    self.notifier.send(
                        f"Tape drive {tape_cfg.sg_device} did not become ready after retries.",
                        title="AmberIndex Tape Drive Timeout",
                        priority="high",
                        tags=("warning",),
                    )
                    return TapeAgentResult(action="drive_not_ready")

                # Step 3: Release Track 1 (Bareos/Bacula) lock & probe tape BEFORE touching stenc
                # (MAM attributes are unencrypted; avoids breaking unencrypted Bareos tapes!)
                storage_name = tape_cfg.effective_track1_storage
                self.driver.track1_unmount(storage_name)
                probe = self.driver.probe_tape(tape_cfg.sg_device, tape_cfg.nst_device)

                # Case A: Blank or Unknown tape -> NEVER auto-format (Invariant 4!)
                if probe.format in ("blank", "unknown") or not probe.label:
                    self.driver.eject_tape(tape_cfg.nst_device)
                    self.notifier.send(
                        "Unrecognized/blank tape inserted. Refusing auto-format. "
                        "Run `amberctl tape init <ARC-xxxA> --pair <ARC-xxx>` manually.",
                        title="AmberIndex Rejected Unrecognized Tape",
                        priority="high",
                        tags=("warning",),
                    )
                    return TapeAgentResult(action="rejected_blank")

                # Case B: Track 1 Bareos / Bacula tape (`BAR-xxx` / `BAC-xxx`)
                if probe.format in ("bareos", "bacula"):
                    engine_label = probe.format.capitalize()
                    if tape_cfg.encrypt_track1_tapes:
                        enc = self.driver.enable_encryption(
                            tape_cfg.nst_device,
                            tape_cfg.stenc_key_file,
                            algorithm=tape_cfg.stenc_algorithm,
                        )
                        if not (enc.enabled and enc.ckod and enc.kad):
                            raise RuntimeError(
                                f"Hardware encryption verification failed: {enc}"
                            )
                        enc_note = "hardware-encrypted"
                    else:
                        enc_note = f"{engine_label} native"

                    aborted = self._wait_abort_window(
                        label=probe.label,
                        description=f"Running {engine_label} `{tape_cfg.track1_copy_job}` Copy job",
                        encrypted_note=enc_note,
                    )
                    if aborted:
                        self.driver.eject_tape(tape_cfg.nst_device)
                        self.notifier.send(
                            f"Aborted {engine_label} flush for {probe.label}; tape ejected.",
                            title="AmberIndex Auto-Flush Aborted",
                            priority="default",
                            tags=("stop_sign",),
                        )
                        return TapeAgentResult(
                            action="aborted", volume_id=probe.label, aborted=True
                        )

                    self.driver.track1_run_copy_job(
                        storage_name, copy_job=tape_cfg.track1_copy_job
                    )
                    self.driver.track1_unmount(storage_name)
                    self.driver.eject_tape(tape_cfg.nst_device)
                    self.notifier.send(
                        f"{engine_label} Track 1 copy job `{tape_cfg.track1_copy_job}` complete "
                        f"for {probe.label}; tape ejected.",
                        title=f"{engine_label} Tape Flush Done",
                        priority="default",
                        tags=("white_check_mark",),
                    )
                    return TapeAgentResult(
                        action=f"{probe.format}_flushed", volume_id=probe.label
                    )

                # Case C: Track 2 LTFS Cold Archive tape (`ARC-xxxA` / `ARC-xxxB`)
                # ALWAYS enforce LTO-9 AES-256 hardware encryption with `--ckod` before mount!
                enc = self.driver.enable_encryption(
                    tape_cfg.nst_device,
                    tape_cfg.stenc_key_file,
                    algorithm=tape_cfg.stenc_algorithm,
                )
                if not (enc.enabled and enc.ckod and enc.kad):
                    raise RuntimeError(
                        f"Hardware encryption verification failed: {enc}"
                    )

                volume_id = probe.label
                vol = self.store.get_volume(volume_id)
                if vol is None:
                    self.driver.eject_tape(tape_cfg.nst_device)
                    self.notifier.send(
                        f"LTFS tape {volume_id} is not registered in AmberIndex DB. "
                        "Register/initialize it explicitly via `amberctl tape init`.",
                        title="Unregistered LTFS Tape Rejected",
                        priority="high",
                        tags=("warning",),
                    )
                    return TapeAgentResult(action="rejected_unregistered", volume_id=volume_id)

                if vol["status"] == "sealed":
                    self.driver.eject_tape(tape_cfg.nst_device)
                    self.notifier.send(
                        f"Tape {volume_id} is SEALED (read-only). Refusing auto-append.",
                        title="Sealed Tape Refused Write",
                        priority="high",
                        tags=("lock",),
                    )
                    return TapeAgentResult(action="refused_sealed", volume_id=volume_id)

                pair_id, copy_slot = parse_ltfs_copy_slot(volume_id)
                copy_col = "copy_a_verified" if copy_slot == "A" else "copy_b_verified"

                pending_batches = [
                    b
                    for b in self.store.list_staging_batches(
                        pair_id=pair_id, unevicted_only=True
                    )
                    if b["stage1_done"] and b[copy_col] is None
                ]

                if not pending_batches:
                    self.driver.eject_tape(tape_cfg.nst_device)
                    self.notifier.send(
                        f"Detected {volume_id}: no pending Stage-1-complete batches for "
                        f"copy {copy_slot}. Tape ejected.",
                        title="AmberIndex Nothing To Append",
                        priority="default",
                        tags=("information_source",),
                    )
                    return TapeAgentResult(action="no_pending_batches", volume_id=volume_id)

                pending_bytes = sum(int(b["total_bytes"]) for b in pending_batches)
                batch_names = ", ".join(str(b["batch_id"]) for b in pending_batches)
                size_gb = pending_bytes / (1024**3)

                # 30-second abort window
                aborted = self._wait_abort_window(
                    label=volume_id,
                    description=f"Auto-appending {batch_names} ({size_gb:.2f} GB)",
                )
                if aborted:
                    self.driver.eject_tape(tape_cfg.nst_device)
                    self.notifier.send(
                        f"Cancelled auto-append to {volume_id}; tape safely ejected.",
                        title="AmberIndex Auto-Flush Aborted",
                        priority="default",
                        tags=("stop_sign",),
                    )
                    return TapeAgentResult(action="aborted", volume_id=volume_id, aborted=True)

                # Mount LTFS and verify 93% capacity cap
                self.driver.mount_ltfs(tape_cfg.sg_device, mountpoint)
                mounted = True

                usage = self.driver.get_mount_usage(mountpoint)
                projected_ratio = (
                    (usage.used_bytes + pending_bytes) / usage.total_bytes
                    if usage.total_bytes > 0
                    else 0.0
                )
                if projected_ratio > tape_cfg.max_tape_usage_ratio:
                    self.driver.unmount_ltfs(mountpoint)
                    mounted = False
                    self.driver.eject_tape(tape_cfg.nst_device)
                    self.notifier.send(
                        f"Refusing overflow on {volume_id}: post-write usage "
                        f"{projected_ratio * 100:.1f}% exceeds "
                        f"{tape_cfg.max_tape_usage_ratio * 100:.0f}% limit. "
                        f"Run `amberctl tape seal {pair_id}` and initialize the next tape pair.",
                        title="AmberIndex Tape Capacity Limit Reached",
                        priority="high",
                        tags=("warning",),
                    )
                    return TapeAgentResult(action="refused_capacity", volume_id=volume_id)

                # Stream-write & readback-verify each pending batch
                written_ids: list[str] = []
                total_written = 0
                for batch in pending_batches:
                    bid = str(batch["batch_id"])
                    total_written += self._write_and_verify_batch_to_ltfs(
                        batch_id=bid,
                        volume_id=volume_id,
                        copy_slot=copy_slot,
                        mountpoint=mountpoint,
                    )
                    written_ids.append(bid)

                post_usage = self.driver.get_mount_usage(mountpoint)
                self.store.update_volume_used_bytes(volume_id, post_usage.used_bytes)

                # Export self-healing catalog manifest + SHA256SUMS BEFORE unmounting (Invariant 7)
                export_tape_manifest(
                    self.store, volume_id=volume_id, ltfs_mountpoint=mountpoint
                )

                # Unmount LTFS & eject (`--ckod` clears AES key on demount)
                self.driver.unmount_ltfs(mountpoint)
                mounted = False
                self.driver.eject_tape(tape_cfg.nst_device)

                evicted_ids: tuple[str, ...] = ()
                if copy_slot == "A":
                    self.notifier.send(
                        f"Copy A ({volume_id}) verified & ejected ({len(written_ids)} batch(es)). "
                        f"Insert `{pair_id}B` for Copy B.",
                        title=f"Copy A Complete ({volume_id})",
                        priority="default",
                        tags=("white_check_mark",),
                    )
                else:
                    eviction = self.eviction_engine.evict_eligible_batches()
                    evicted_ids = eviction.evicted_batches
                    self.notifier.send(
                        f"Copy B ({volume_id}) verified & ejected ({len(written_ids)} batch(es)). "
                        f"Evicted staging batches: {', '.join(evicted_ids) or 'none'}.",
                        title=f"Copy B Complete ({volume_id})",
                        priority="default",
                        tags=("white_check_mark",),
                    )

                return TapeAgentResult(
                    action="ltfs_flushed",
                    volume_id=volume_id,
                    batches_written=tuple(written_ids),
                    bytes_written=total_written,
                    evicted_batches=evicted_ids,
                )

            except Exception as exc:
                if mounted:
                    with contextlib.suppress(Exception):
                        self.driver.unmount_ltfs(mountpoint)
                with contextlib.suppress(Exception):
                    self.driver.eject_tape(tape_cfg.nst_device)
                err_msg = f"{type(exc).__name__}: {exc}"
                self.notifier.send(
                    f"Tape automation error: {err_msg}",
                    title="AmberIndex Tape Agent Error",
                    priority="urgent",
                    tags=("x",),
                )
                return TapeAgentResult(action="error", error=err_msg)

    def manual_init_tape(
        self,
        *,
        volume_id: str,
        pair_id: str,
        capacity_bytes: int = 18_000_000_000_000,
        force_overwrite: bool = False,
    ) -> dict[str, object]:
        """Explicit manual tape formatting (`amberctl tape init`) — ONLY place `mkltfs` runs.

        Refuses to overwrite non-blank cartridges (existing LTFS or Bareos/Bacula tapes) or
        already-populated DB volume records unless `force_overwrite=True` is explicitly set.
        """
        parsed_pair, _ = parse_ltfs_copy_slot(volume_id)
        if parsed_pair != pair_id:
            raise ValueError(
                f"Volume {volume_id!r} belongs to pair {parsed_pair!r}, not {pair_id!r}"
            )

        existing_vol = self.store.get_volume(volume_id)
        if existing_vol is not None and not force_overwrite:
            active_on_vol = self.store.list_locations_for_volume(volume_id, active_only=True)
            if existing_vol["status"] == "sealed" or active_on_vol:
                raise RuntimeError(
                    f"Refusing to re-initialize volume {volume_id!r}: already registered "
                    f"(status={existing_vol['status']!r}, active_files={len(active_on_vol)}). "
                    "Pass force_overwrite=True only if intentionally wiping."
                )

        with self._acquire_drive_lock() as acquired:
            if not acquired:
                raise RuntimeError("Tape drive lock is currently held by another process.")

            tape_cfg = self.config.tape
            if not self._wait_drive_ready():
                raise RuntimeError(f"Tape drive {tape_cfg.sg_device} is not ready.")

            # ALWAYS unmount Track 1 and probe the physical cartridge BEFORE `mkltfs`!
            self.driver.track1_unmount(tape_cfg.effective_track1_storage)
            probe = self.driver.probe_tape(tape_cfg.sg_device, tape_cfg.nst_device)
            if probe.format != "blank" and not force_overwrite:
                raise RuntimeError(
                    f"Refusing to format non-blank tape (detected format={probe.format!r}, "
                    f"label={probe.label!r}). Remove this cartridge or pass --force-overwrite "
                    "ONLY if you intentionally want to destroy all data on it."
                )

            enc = self.driver.enable_encryption(
                tape_cfg.nst_device,
                tape_cfg.stenc_key_file,
                algorithm=tape_cfg.stenc_algorithm,
            )
            if not (enc.enabled and enc.ckod and enc.kad):
                raise RuntimeError(f"stenc hardware encryption check failed: {enc}")

            self.driver.format_ltfs(tape_cfg.sg_device, volume_id)

            vol = self.store.register_volume(
                volume_id=volume_id,
                pair_id=pair_id,
                driver="ltfs",
                tier="cold",
                status="open",
                capacity_bytes=capacity_bytes,
                encryption_kad=enc.kad,
            )
            return vol


class TapeWatcher:
    """Edge-triggered `sg_turs` polling daemon for Proxmox LXC containers.

    Inside LXC, container `systemd-udevd` typically does not receive host kernel SCSI
    `DISK_MEDIA_CHANGE` uevents. `TapeWatcher` polls `sg_turs` lightly (e.g. every 5s),
    fires `TapeAgent.handle_tape_insertion()` once on a `not-ready -> ready` rising edge,
    and waits for media removal/ejection before re-arming (never spam-looping on failure).
    """

    def __init__(
        self,
        agent: TapeAgent,
        *,
        poll_interval_seconds: float = 5.0,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        if poll_interval_seconds <= 0:
            raise ValueError("poll_interval_seconds must be > 0")
        self.agent = agent
        self.poll_interval_seconds = poll_interval_seconds
        self._sleep = sleep_fn
        self.media_present = False

    def poll_once(self) -> TapeAgentResult | None:
        """Check drive readiness once; run `TapeAgent` only on rising edge (`absent -> ready`)."""
        sg_device = self.agent.config.tape.sg_device
        ready = self.agent.driver.test_unit_ready(sg_device)

        if not ready:
            self.media_present = False
            return None

        if self.media_present:
            # Tape was already processed and has not been removed yet; do not re-trigger.
            return None

        self.media_present = True
        result = self.agent.handle_tape_insertion()
        # If the agent successfully ejected the tape, re-arm immediately for the next cartridge.
        if not self.agent.driver.test_unit_ready(sg_device):
            self.media_present = False
        return result

    def watch_forever(self, *, max_polls: int | None = None) -> None:
        """Run the lightweight edge-triggered watch loop until interrupted (or `max_polls`)."""
        polls = 0
        while max_polls is None or polls < max_polls:
            self.poll_once()
            polls += 1
            if max_polls is not None and polls >= max_polls:
                break
            self._sleep(self.poll_interval_seconds)
