"""Stage 1 online lightweight proxy generator (Pillow/libvips WebP + FFmpeg storyboard/audio)."""

from __future__ import annotations

import io
import json
import logging
import shutil
import subprocess
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Literal

from PIL import Image, ImageOps, UnidentifiedImageError

from amberindex.config import AmberindexConfig, EndpointLocality
from amberindex.plugins.base import (
    ArtifactOutput,
    ExtractionContext,
    ExtractionResult,
    mime_matches,
)
from amberindex.policy import PrivacyTier
from amberindex.storage_guard import assert_not_readonly_storage

# Allow modern 200MP smartphone / medium-format / panorama photos (up to 400MP)
# while still guarding against multi-gigapixel decompression bombs.
Image.MAX_IMAGE_PIXELS = 400_000_000

try:
    import pillow_heif

    pillow_heif.register_heif_opener()
    _HEIF_ENABLED = True
except ImportError:  # pragma: no cover - optional in minimal test envs
    _HEIF_ENABLED = False

logger = logging.getLogger(__name__)
CommandRunner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]


def _default_run_cmd(cmd: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=180)


def _artifact_rel_path(sha256: str, filename: str) -> str:
    return f"{sha256[:2]}/{sha256}/{filename}"


class ProxyPlugin:
    """Generates online proxy artifacts stored under `{artifacts_root}/{sha[:2]}/{sha}/`.

    - Images -> `vlm_proxy_1024` (1024px WebP) + `thumb_webp` (320px WebP)
    - Videos -> `storyboard_3x3` (3x3 tile WebP) + `audio_mono` (mono 16kHz opus if audio exists)
    - PDFs   -> key page WebP rendering when `pdftoppm` is installed
    """

    name: str = "proxy"
    version: int = 1
    stage: Literal[1, 2] = 1
    min_privacy_tier: int = int(PrivacyTier.TIER1_METADATA_ONLY)
    depends_on: tuple[str, ...] = ()
    mime_prefixes: tuple[str, ...] = ("image/", "video/", "application/pdf")

    def endpoint_locality(self, config: AmberindexConfig) -> EndpointLocality:
        return "local"

    def __init__(
        self,
        *,
        cmd_runner: CommandRunner | None = None,
        ffmpeg_bin: str = "ffmpeg",
        ffprobe_bin: str = "ffprobe",
        pdftoppm_bin: str = "pdftoppm",
    ) -> None:
        self._run_cmd = cmd_runner or _default_run_cmd
        self._ffmpeg = ffmpeg_bin
        self._ffprobe = ffprobe_bin
        self._pdftoppm = pdftoppm_bin

    def _extract_embedded_preview_bytes(self, source_path: Path) -> bytes | None:
        """Fallback for camera RAWs (.arw/.cr2/.dng/.nef): extract embedded JPEG via exiftool."""
        exiftool_bin = shutil.which("exiftool")
        if not exiftool_bin:
            return None
        for tag in ("-PreviewImage", "-JpgFromRaw", "-ThumbnailImage"):
            try:
                proc = subprocess.run(
                    [exiftool_bin, "-b", tag, str(source_path)],
                    check=False,
                    capture_output=True,
                    timeout=30,
                )
                if proc.returncode == 0 and len(proc.stdout) >= 1024:
                    return proc.stdout
            except Exception:
                continue
        return None

    def _save_image_proxies(self, img: Image.Image, ctx: ExtractionContext) -> list[ArtifactOutput]:
        out_dir = ctx.artifacts_root / ctx.sha256[:2] / ctx.sha256
        out_dir.mkdir(parents=True, exist_ok=True)
        normalized = ImageOps.exif_transpose(img)
        if normalized.mode not in ("RGB", "RGBA"):
            normalized = normalized.convert("RGB")

        outputs: list[ArtifactOutput] = []
        # Cascade in-place from 1024px -> 320px (`exif_transpose` returns a new image object)
        work_img = normalized
        for artifact_type, max_dim, quality in (
            ("vlm_proxy_1024", 1024, 82),
            ("thumb_webp", 320, 75),
        ):
            work_img.thumbnail((max_dim, max_dim), Image.Resampling.LANCZOS)
            fname = f"{artifact_type}.webp"
            dest = out_dir / fname
            work_img.save(dest, format="WEBP", quality=quality, method=4)
            outputs.append(
                ArtifactOutput(
                    artifact_type=artifact_type,
                    rel_path=_artifact_rel_path(ctx.sha256, fname),
                    size_bytes=dest.stat().st_size,
                    meta={"width": work_img.width, "height": work_img.height, "format": "webp"},
                )
            )
        return outputs

    def _generate_image_proxies(self, ctx: ExtractionContext) -> list[ArtifactOutput]:
        assert ctx.source_path is not None
        try:
            with Image.open(ctx.source_path) as img:
                # For huge JPEGs (e.g. 200MP phone shots), libjpeg DCT draft scaling decodes
                # directly at ~2048px using ~10 MB RAM instead of ~600 MB (~20x faster).
                if (img.format or "").upper() == "JPEG" and max(img.size) > 2048:
                    img.draft("RGB", (2048, 2048))
                return self._save_image_proxies(img, ctx)
        except UnidentifiedImageError:
            preview = self._extract_embedded_preview_bytes(ctx.source_path)
            if preview is None:
                raise
            logger.info(
                "Decoded %s via embedded RAW preview fallback (%d bytes).",
                ctx.rel_path,
                len(preview),
            )
            with Image.open(io.BytesIO(preview)) as preview_img:
                return self._save_image_proxies(preview_img, ctx)

    def _probe_video_info(self, source_path: Path) -> tuple[float | None, bool]:
        """Single-call JSON `ffprobe` returning `(duration_seconds, has_audio_stream)`."""
        if not shutil.which(self._ffprobe) and self._run_cmd is _default_run_cmd:
            return None, False
        try:
            proc = self._run_cmd(
                [
                    self._ffprobe,
                    "-v",
                    "error",
                    "-print_format",
                    "json",
                    "-show_format",
                    "-show_streams",
                    str(source_path),
                ]
            )
            raw = (proc.stdout or "").strip()
            if not raw:
                return None, False
            info = json.loads(raw)
            dur_val = (info.get("format") or {}).get("duration")
            duration = float(dur_val) if dur_val is not None and float(dur_val) > 0 else None
            streams = info.get("streams") or []
            has_audio = any(
                isinstance(s, dict) and s.get("codec_type") == "audio" for s in streams
            )
            return duration, has_audio
        except Exception:
            return None, False

    def _build_fast_seek_storyboard_cmd(
        self, source_path: Path, storyboard_path: Path, duration: float
    ) -> list[str]:
        """Fast input-seek (`-ss` before `-i`) 3x3 storyboard avoiding full-file SMB reads."""
        cmd = [self._ffmpeg, "-y", "-v", "error"]
        fc_parts: list[str] = []
        inputs: list[str] = []
        for idx in range(9):
            ts = duration * (idx + 0.5) / 9.0
            cmd.extend(["-ss", f"{ts:.2f}", "-i", str(source_path)])
            fc_parts.append(
                f"[{idx}:v]scale=340:192:force_original_aspect_ratio=decrease,"
                f"pad=340:192:(ow-iw)/2:(oh-ih)/2[v{idx}]"
            )
            inputs.append(f"[v{idx}]")
        layout = "0_0|340_0|680_0|0_192|340_192|680_192|0_384|340_384|680_384"
        fc_parts.append("".join(inputs) + f"xstack=inputs=9:layout={layout}:fill=black[out]")
        cmd.extend(
            [
                "-filter_complex",
                ";".join(fc_parts),
                "-map",
                "[out]",
                "-frames:v",
                "1",
                "-c:v",
                "libwebp",
                "-quality",
                "80",
                str(storyboard_path),
            ]
        )
        return cmd

    def _generate_video_proxies(self, ctx: ExtractionContext) -> list[ArtifactOutput]:
        assert ctx.source_path is not None
        if not shutil.which(self._ffmpeg) and self._run_cmd is _default_run_cmd:
            return []

        out_dir = ctx.artifacts_root / ctx.sha256[:2] / ctx.sha256
        out_dir.mkdir(parents=True, exist_ok=True)
        outputs: list[ArtifactOutput] = []

        duration, has_audio = self._probe_video_info(ctx.source_path)
        sample_fps = max(0.05, min(9.0, 9.0 / duration)) if duration else 0.5

        storyboard_name = "storyboard_3x3.webp"
        storyboard_path = out_dir / storyboard_name
        # For large clips (>= 50 MiB, >= 15s), seek directly to 9 keyframes via MP4/MKV index
        # instead of streaming multi-GB video files sequentially over SMB (~13x faster).
        fast_seek_ok = False
        if (
            self._run_cmd is _default_run_cmd
            and duration is not None
            and duration >= 15.0
            and ctx.size_bytes >= 50 * 1024 * 1024
        ):
            try:
                self._run_cmd(
                    self._build_fast_seek_storyboard_cmd(
                        ctx.source_path, storyboard_path, duration
                    )
                )
                fast_seek_ok = storyboard_path.is_file()
            except Exception as exc:
                logger.warning(
                    "Fast-seek storyboard failed for %s (%s); falling back to linear decode.",
                    ctx.rel_path,
                    exc,
                )

        if not fast_seek_ok:
            # Decode keyframes only (`-skip_frame nokey`) on clips >= 15s to avoid full-frame
            # CPU decoding on 4K60 H.265 videos.
            ffmpeg_cmd = [self._ffmpeg, "-y"]
            if duration is not None and duration >= 15.0:
                ffmpeg_cmd.extend(["-skip_frame", "nokey"])
            ffmpeg_cmd.extend(
                [
                    "-i",
                    str(ctx.source_path),
                    "-vf",
                    f"fps={sample_fps:.4f},scale=340:-2,tile=3x3:padding=2:margin=2",
                    "-fps_mode",
                    "vfr",
                    "-frames:v",
                    "1",
                    "-c:v",
                    "libwebp",
                    "-quality",
                    "80",
                    str(storyboard_path),
                ]
            )
            self._run_cmd(ffmpeg_cmd)
        if storyboard_path.is_file():
            outputs.append(
                ArtifactOutput(
                    artifact_type="storyboard_3x3",
                    rel_path=_artifact_rel_path(ctx.sha256, storyboard_name),
                    size_bytes=storyboard_path.stat().st_size,
                    meta={"grid": "3x3", "format": "webp"},
                )
            )

        if has_audio:
            audio_name = "audio_mono.opus"
            audio_path = out_dir / audio_name
            # Place `-t` BEFORE `-i` so FFmpeg stops demuxing multi-GB interleaved 4K videos
            # early (60s for >= 500 MiB camera/dashcam clips, 180s for smaller clips).
            audio_cap_s = "60" if ctx.size_bytes >= 500 * 1024 * 1024 else "180"
            try:
                self._run_cmd(
                    [
                        self._ffmpeg,
                        "-y",
                        "-t",
                        audio_cap_s,
                        "-i",
                        str(ctx.source_path),
                        "-vn",
                        "-ac",
                        "1",
                        "-ar",
                        "16000",
                        "-c:a",
                        "libopus",
                        "-b:a",
                        "24k",
                        str(audio_path),
                    ]
                )
            except subprocess.TimeoutExpired:
                audio_path.unlink(missing_ok=True)
                if not outputs:
                    raise
                logger.warning(
                    "Optional audio proxy timed out for %s; keeping generated storyboard.",
                    ctx.rel_path,
                )
            if audio_path.is_file():
                outputs.append(
                    ArtifactOutput(
                        artifact_type="audio_mono",
                        rel_path=_artifact_rel_path(ctx.sha256, audio_name),
                        size_bytes=audio_path.stat().st_size,
                        meta={"channels": 1, "sample_rate": 16000, "codec": "opus"},
                    )
                )

        return outputs

    def _generate_pdf_proxies(self, ctx: ExtractionContext) -> list[ArtifactOutput]:
        assert ctx.source_path is not None
        if not shutil.which(self._pdftoppm) and self._run_cmd is _default_run_cmd:
            return []

        out_dir = ctx.artifacts_root / ctx.sha256[:2] / ctx.sha256
        out_dir.mkdir(parents=True, exist_ok=True)
        prefix = out_dir / "pdf_page"
        self._run_cmd(
            [
                self._pdftoppm,
                "-png",
                "-r",
                "120",
                "-f",
                "1",
                "-l",
                "1",
                str(ctx.source_path),
                str(prefix),
            ]
        )
        png_candidates = sorted(out_dir.glob("pdf_page*.png"))
        if not png_candidates:
            return []

        outputs: list[ArtifactOutput] = []
        first_png = png_candidates[0]
        try:
            with Image.open(first_png) as img:
                img.thumbnail((1024, 1024), Image.Resampling.LANCZOS)
                fname = "vlm_proxy_1024.webp"
                dest = out_dir / fname
                img.save(dest, format="WEBP", quality=82)
                outputs.append(
                    ArtifactOutput(
                        artifact_type="vlm_proxy_1024",
                        rel_path=_artifact_rel_path(ctx.sha256, fname),
                        size_bytes=dest.stat().st_size,
                        meta={"source": "pdf_page_1", "width": img.width, "height": img.height},
                    )
                )
        finally:
            for png in png_candidates:
                png.unlink(missing_ok=True)
        return outputs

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

        assert_not_readonly_storage(
            ctx.artifacts_root, config=ctx.config, operation="write proxy artifact"
        )

        norm_mime = ctx.mime_type.split(";", 1)[0].strip().lower()
        if norm_mime.startswith("image/"):
            artifacts = self._generate_image_proxies(ctx)
        elif norm_mime.startswith("video/"):
            artifacts = self._generate_video_proxies(ctx)
        elif norm_mime == "application/pdf":
            artifacts = self._generate_pdf_proxies(ctx)
        else:
            artifacts = []

        if not artifacts:
            return ExtractionResult(
                skipped=True,
                skip_reason="No proxy generated (missing external tool or unsupported media)",
            )

        return ExtractionResult(
            payload={"generated_artifacts": [a.artifact_type for a in artifacts]},
            artifacts=tuple(artifacts),
        )
