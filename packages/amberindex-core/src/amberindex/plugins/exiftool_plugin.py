"""Stage 1 ExifTool extractor using persistent `-stay_open True -json` worker subprocess."""

from __future__ import annotations

import contextlib
import re
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

from amberindex.config import AmberindexConfig, EndpointLocality
from amberindex.plugins.base import ExtractionContext, ExtractionResult, mime_matches
from amberindex.policy import PrivacyTier

_YEAR_RE = re.compile(r"(19\d{2}|20\d{2})")

_DATE_KEYS = (
    "EXIF:DateTimeOriginal",
    "EXIF:CreateDate",
    "QuickTime:CreateDate",
    "XMP:CreateDate",
    "PDF:CreateDate",
    "DateTimeOriginal",
    "CreateDate",
)


def _extract_year(raw_meta: dict[str, Any]) -> int | None:
    for key in _DATE_KEYS:
        val = raw_meta.get(key)
        if isinstance(val, str):
            match = _YEAR_RE.search(val)
            if match:
                return int(match.group(1))
    return None


def _pick_first(raw_meta: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for k in keys:
        if k in raw_meta and raw_meta[k] not in (None, ""):
            return raw_meta[k]
    return None


class ExifToolPlugin:
    """Persistent `-stay_open` ExifTool metadata extractor (Stage 1, min_privacy_tier=1)."""

    name: str = "exiftool"
    version: int = 1
    stage: Literal[1, 2] = 1
    min_privacy_tier: int = int(PrivacyTier.TIER1_METADATA_ONLY)
    depends_on: tuple[str, ...] = ()
    mime_prefixes: tuple[str, ...] = ("image/", "video/", "audio/", "application/pdf")

    def endpoint_locality(self, config: AmberindexConfig) -> EndpointLocality:
        return "local"

    def to_search_fields(self, payload: dict[str, Any]) -> dict[str, Any]:
        if payload.get("taken_year") is not None:
            return {"taken_year": int(payload["taken_year"])}
        return {}

    def __init__(
        self,
        *,
        metadata_runner: Callable[[Path], dict[str, Any]] | None = None,
        executable: str = "exiftool",
        timeout_seconds: float = 30.0,
    ) -> None:
        self._metadata_runner = metadata_runner
        self._executable = executable
        self._timeout_seconds = max(1.0, float(timeout_seconds))
        self._et_helper: Any = None
        self._lock = threading.Lock()

    def _get_helper_unlocked(self) -> Any:
        if self._et_helper is None:
            import exiftool  # type: ignore[import-untyped]

            helper = exiftool.ExifToolHelper(
                executable=self._executable,
                common_args=["-G", "-n", "-charset", "filename=UTF8"],
            )
            helper.run()
            self._et_helper = helper
        return self._et_helper

    def close(self) -> None:
        with self._lock:
            if self._et_helper is not None:
                with contextlib.suppress(Exception):
                    self._et_helper.terminate()
                self._et_helper = None

    def _read_metadata(self, path: Path) -> dict[str, Any]:
        resolved = path.resolve()
        if self._metadata_runner is not None:
            return dict(self._metadata_runner(resolved))
        # Serialize access to the persistent `-stay_open` Perl pipe with a per-file timeout
        # watchdog so one stalled NFS file or corrupt video never deadlocks Stage 1 workers.
        with self._lock:
            helper = self._get_helper_unlocked()
            timed_out = threading.Event()

            def _kill_hung_helper() -> None:
                timed_out.set()
                with contextlib.suppress(Exception):
                    helper.terminate()

            timer = threading.Timer(self._timeout_seconds, _kill_hung_helper)
            timer.daemon = True
            timer.start()
            try:
                # Pass resolved absolute path so filenames starting with '-' cannot act as flags
                results = helper.get_metadata([str(resolved)])
            except Exception as exc:
                with contextlib.suppress(Exception):
                    helper.terminate()
                self._et_helper = None
                if timed_out.is_set():
                    raise TimeoutError(
                        f"ExifTool timed out after {self._timeout_seconds:.1f}s on {resolved}"
                    ) from exc
                raise
            finally:
                timer.cancel()
            if timed_out.is_set():
                self._et_helper = None
                raise TimeoutError(
                    f"ExifTool timed out after {self._timeout_seconds:.1f}s on {resolved}"
                )
            return dict(results[0]) if results else {}

    def run(self, ctx: ExtractionContext) -> ExtractionResult:
        decision = ctx.policy.evaluate_endpoint(
            ctx.privacy_tier,
            locality="local",
            allow_sensitive_on_local=ctx.config.privacy.allow_sensitive_on_local,
        )
        if not decision.allowed:
            return ExtractionResult(skipped=True, skip_reason=decision.reason)
        if not mime_matches(ctx.mime_type, self.mime_prefixes):
            return ExtractionResult(skipped=True, skip_reason=f"Unsupported mime {ctx.mime_type}")
        if ctx.source_path is None or not ctx.source_path.is_file():
            return ExtractionResult(skipped=True, skip_reason="No online source file available")

        raw = self._read_metadata(ctx.source_path)
        payload = {
            "taken_at": _pick_first(raw, _DATE_KEYS),
            "taken_year": _extract_year(raw),
            "camera_make": _pick_first(raw, ("EXIF:Make", "Make")),
            "camera_model": _pick_first(raw, ("EXIF:Model", "Model")),
            "lens_model": _pick_first(raw, ("EXIF:LensModel", "LensModel")),
            "gps_latitude": _pick_first(raw, ("Composite:GPSLatitude", "EXIF:GPSLatitude")),
            "gps_longitude": _pick_first(raw, ("Composite:GPSLongitude", "EXIF:GPSLongitude")),
            "width": _pick_first(
                raw, ("EXIF:ImageWidth", "File:ImageWidth", "QuickTime:ImageWidth", "ImageWidth")
            ),
            "height": _pick_first(
                raw,
                ("EXIF:ImageHeight", "File:ImageHeight", "QuickTime:ImageHeight", "ImageHeight"),
            ),
            "duration_seconds": _pick_first(raw, ("QuickTime:Duration", "Composite:Duration")),
            "raw_keys_count": len(raw),
        }
        return ExtractionResult(payload=payload)
