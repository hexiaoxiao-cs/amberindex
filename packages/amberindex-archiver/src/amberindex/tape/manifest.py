"""Self-healing tape catalog manifest exporter, verifier, and disaster-recovery importer.

Invariant 7:
    Before unmounting any LTFS tape, export that tape's complete catalog slice
    (`objects`, `locations`, `enrichments`, `object_relations`) as
    `/_catalog/<volume_id>.manifest.jsonl.zst` plus `/_catalog/SHA256SUMS`.

`import_tape_manifest` completes the self-healing round-trip by verifying `SHA256SUMS` and
reconstructing PostgreSQL catalog state directly from a mounted tape or standalone manifest.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

import zstandard as zstd

from amberindex.catalog import CatalogStore
from amberindex.policy import PrivacyTier, normalize_rel_path
from amberindex.scanner import compute_sha256

_ARC_PAIR_RE = re.compile(r"^(ARC-\d{3,})[AB]$")
_SAFE_VOL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MAX_MANIFEST_DECOMPRESSED_BYTES = 256 * 1024 * 1024  # 256 MiB decompression bomb cap


def _validate_safe_volume_id(volume_id: str) -> str:
    if (
        not volume_id
        or volume_id in {".", ".."}
        or ".." in volume_id
        or not _SAFE_VOL_ID_RE.match(volume_id)
    ):
        raise ManifestVerificationError(f"Unsafe volume_id in manifest: {volume_id!r}")
    return volume_id


def _validate_safe_rel_path(raw: str, *, allow_empty: bool = False, field: str = "rel_path") -> str:
    if raw == "":
        if allow_empty:
            return ""
        raise ManifestVerificationError(f"Empty {field} in manifest")
    if "\x00" in raw:
        raise ManifestVerificationError(f"NUL byte in manifest {field}: {raw!r}")
    posix = raw.replace("\\", "/")
    if posix.startswith("/"):
        raise ManifestVerificationError(f"Absolute path forbidden in manifest {field}: {raw!r}")
    parts = PurePosixPath(posix).parts
    if not parts or any(p in ("..", "") for p in parts):
        raise ManifestVerificationError(f"Path traversal forbidden in manifest {field}: {raw!r}")
    return "/".join(parts)


class ManifestVerificationError(RuntimeError):
    """Raised when a tape manifest or its `_catalog/SHA256SUMS` fails verification."""


@dataclass(frozen=True, slots=True)
class ManifestExportResult:
    volume_id: str
    manifest_path: Path
    sha256sums_path: Path
    manifest_sha256: str
    record_counts: dict[str, int]
    checksummed_files: int


@dataclass(frozen=True, slots=True)
class ManifestImportResult:
    volume_id: str
    objects_imported: int
    locations_imported: int
    enrichments_imported: int
    relations_imported: int
    relations_skipped: int
    checksums_verified: bool


def _json_default(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def _parse_optional_datetime(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value
    if isinstance(value, str) and value.strip():
        return datetime.fromisoformat(value)
    return None


def _load_existing_sha256sums(sums_path: Path) -> dict[str, str]:
    """Parse an existing `_catalog/SHA256SUMS` file into `{normalized_rel_path: sha256}`."""
    entries: dict[str, str] = {}
    if not sums_path.is_file():
        return entries
    for raw_line in sums_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            continue
        digest, rel = parts
        entries[normalize_rel_path(rel)] = digest
    return entries


def export_tape_manifest(
    store: CatalogStore,
    *,
    volume_id: str,
    ltfs_mountpoint: str | Path,
    verified_batch_hashes: Mapping[str, str] | None = None,
) -> ManifestExportResult:
    """Export `<mount>/_catalog/<volume_id>.manifest.jsonl.zst` and `_catalog/SHA256SUMS`.

    When `verified_batch_hashes` is supplied (normal flush path), merges newly verified batch
    digests into any existing `_catalog/SHA256SUMS` incrementally — avoiding an O(tape_size)
    multi-terabyte re-read of previously written batches on LTFS tape!
    """
    _validate_safe_volume_id(volume_id)
    mount = Path(ltfs_mountpoint).resolve()
    catalog_dir = mount / "_catalog"
    catalog_dir.mkdir(parents=True, exist_ok=True)

    slice_data = store.export_volume_catalog_slice(volume_id)
    manifest_filename = f"{volume_id}.manifest.jsonl.zst"
    manifest_path = catalog_dir / manifest_filename
    manifest_rel = f"_catalog/{manifest_filename}"

    counts = {
        "objects": len(slice_data["objects"]),
        "locations": len(slice_data["locations"]),
        "enrichments": len(slice_data["enrichments"]),
        "object_relations": len(slice_data["object_relations"]),
    }

    compressor = zstd.ZstdCompressor(level=3)
    with manifest_path.open("wb") as raw_fh, compressor.stream_writer(raw_fh) as zfh:
        header = {
            "record_type": "header",
            "schema_version": 1,
            "volume_id": volume_id,
            "exported_at": datetime.now(UTC).isoformat(),
            "counts": counts,
        }
        zfh.write((json.dumps(header, default=_json_default) + "\n").encode("utf-8"))

        for record_type, key in (
            ("object", "objects"),
            ("location", "locations"),
            ("enrichment", "enrichments"),
            ("object_relation", "object_relations"),
        ):
            for row in slice_data[key]:
                line = json.dumps(
                    {"record_type": record_type, "data": row},
                    default=_json_default,
                    sort_keys=True,
                )
                zfh.write((line + "\n").encode("utf-8"))

    # Build `_catalog/SHA256SUMS` covering the manifest and all batch files on tape.
    manifest_sha = compute_sha256(manifest_path)
    sha256sums_path = catalog_dir / "SHA256SUMS"
    checksum_entries: list[tuple[str, str]] = [(manifest_sha, manifest_rel)]

    if verified_batch_hashes is not None:
        # Incremental O(1) merge: preserve previously verified batch digests without
        # re-reading multi-TB historical batches from sequential LTO tape.
        merged = _load_existing_sha256sums(sha256sums_path)
        merged.pop(manifest_rel, None)
        for rel, digest in verified_batch_hashes.items():
            merged[normalize_rel_path(rel)] = str(digest)
        for rel in sorted(merged.keys()):
            checksum_entries.append((merged[rel], rel))
    else:
        batches_dir = mount / "batches"
        if batches_dir.is_dir():
            for dirpath, dirnames, filenames in os.walk(batches_dir):
                dirnames[:] = sorted(dirnames)
                for fname in sorted(filenames):
                    fpath = Path(dirpath) / fname
                    if not fpath.is_file():
                        continue
                    rel = normalize_rel_path(fpath.relative_to(mount))
                    checksum_entries.append((compute_sha256(fpath), rel))

    with sha256sums_path.open("w", encoding="utf-8") as fh:
        for digest, rel in checksum_entries:
            fh.write(f"{digest}  {rel}\n")

    return ManifestExportResult(
        volume_id=volume_id,
        manifest_path=manifest_path,
        sha256sums_path=sha256sums_path,
        manifest_sha256=manifest_sha,
        record_counts=counts,
        checksummed_files=len(checksum_entries),
    )


def read_tape_manifest(
    manifest_path: str | Path,
    *,
    max_decompressed_bytes: int = MAX_MANIFEST_DECOMPRESSED_BYTES,
) -> list[dict[str, Any]]:
    """Decompress and parse a `.manifest.jsonl.zst` file with a decompression-bomb size cap."""
    path = Path(manifest_path)
    decompressor = zstd.ZstdDecompressor()
    chunks: list[bytes] = []
    total = 0
    with path.open("rb") as raw_fh, decompressor.stream_reader(raw_fh) as reader:
        while True:
            chunk = reader.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_decompressed_bytes:
                raise ManifestVerificationError(
                    f"Manifest {path} exceeds maximum decompressed size "
                    f"({max_decompressed_bytes} bytes); aborting to prevent OOM."
                )
            chunks.append(chunk)
    raw_bytes = b"".join(chunks)
    lines = [line for line in raw_bytes.decode("utf-8").splitlines() if line.strip()]
    return [json.loads(line) for line in lines]


def verify_tape_manifest(ltfs_mountpoint: str | Path, volume_id: str) -> bool:
    """Verify `_catalog/SHA256SUMS` and parseability of `<volume_id>.manifest.jsonl.zst`."""
    try:
        _validate_safe_volume_id(volume_id)
    except ManifestVerificationError:
        return False
    mount = Path(ltfs_mountpoint).resolve()
    catalog_dir = mount / "_catalog"
    sums_path = catalog_dir / "SHA256SUMS"
    manifest_rel = f"_catalog/{volume_id}.manifest.jsonl.zst"

    if not sums_path.is_file():
        return False

    saw_manifest = False
    for raw_line in sums_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            return False
        expected_sha, rel_path = parts
        try:
            safe_rel = _validate_safe_rel_path(rel_path, field="SHA256SUMS path")
        except ManifestVerificationError:
            return False
        raw_target = mount / safe_rel
        if raw_target.is_symlink():
            return False
        target = raw_target.resolve()
        if not target.is_relative_to(mount) or not target.is_file():
            return False
        if compute_sha256(target) != expected_sha:
            return False
        if safe_rel == manifest_rel:
            saw_manifest = True

    if not saw_manifest:
        return False

    records = read_tape_manifest(mount / manifest_rel)
    return bool(records and records[0].get("record_type") == "header")


def _resolve_manifest_and_mount(
    *,
    manifest_path: str | Path | None,
    ltfs_mountpoint: str | Path | None,
    volume_id: str | None,
) -> tuple[Path, Path | None]:
    if manifest_path is not None:
        p = Path(manifest_path).resolve()
        if p.is_file():
            mount = p.parent.parent if p.parent.name == "_catalog" else None
            return p, mount
        if p.is_dir():
            ltfs_mountpoint = p

    if ltfs_mountpoint is None:
        raise FileNotFoundError("Provide either `manifest_path` or `ltfs_mountpoint`.")

    base = Path(ltfs_mountpoint).resolve()
    catalog_dir = base / "_catalog" if (base / "_catalog").is_dir() else base
    mount_root = base if (base / "_catalog").is_dir() else (
        base.parent if base.name == "_catalog" else None
    )

    if volume_id is not None:
        _validate_safe_volume_id(volume_id)
        candidate = catalog_dir / f"{volume_id}.manifest.jsonl.zst"
        if not candidate.is_file():
            raise FileNotFoundError(f"Manifest file not found: {candidate}")
        return candidate, mount_root

    candidates = sorted(catalog_dir.glob("*.manifest.jsonl.zst"))
    if not candidates:
        raise FileNotFoundError(f"No *.manifest.jsonl.zst found under {catalog_dir}")
    if len(candidates) > 1:
        raise ValueError(
            f"Multiple manifests found under {catalog_dir}; specify `volume_id` explicitly."
        )
    return candidates[0], mount_root


def import_tape_manifest(
    store: CatalogStore,
    *,
    manifest_path: str | Path | None = None,
    ltfs_mountpoint: str | Path | None = None,
    volume_id: str | None = None,
    pair_id: str | None = None,
    verify_checksums: bool = True,
) -> ManifestImportResult:
    """Reconstruct PostgreSQL catalog state from a self-healing tape manifest (DR recovery).

    Enforces:
    - Optional full `_catalog/SHA256SUMS` integrity check before importing.
    - Invariant 5: never imports enrichments for Tier 0 objects (even from crafted manifests).
    - Idempotent upserts preserving exact O(1) `.tar` `data_offset` and `verified_at` fields.
    """
    resolved_manifest, mount_root = _resolve_manifest_and_mount(
        manifest_path=manifest_path,
        ltfs_mountpoint=ltfs_mountpoint,
        volume_id=volume_id,
    )

    records = read_tape_manifest(resolved_manifest)
    if not records or records[0].get("record_type") != "header":
        raise ManifestVerificationError(
            f"Invalid manifest header in {resolved_manifest}"
        )

    header = records[0]
    resolved_vol_id = volume_id or str(header.get("volume_id") or "")
    if not resolved_vol_id:
        raise ManifestVerificationError(
            f"Manifest header missing `volume_id`: {resolved_manifest}"
        )
    _validate_safe_volume_id(resolved_vol_id)

    checksums_verified = False
    if verify_checksums:
        if mount_root is None or not (mount_root / "_catalog" / "SHA256SUMS").is_file():
            raise ManifestVerificationError(
                "Cannot verify tape checksums: `_catalog/SHA256SUMS` not found alongside "
                f"{resolved_manifest}. Pass verify_checksums=False to import standalone manifest."
            )
        if not verify_tape_manifest(mount_root, resolved_vol_id):
            raise ManifestVerificationError(
                f"SHA256SUMS verification failed for volume {resolved_vol_id!r} at {mount_root}"
            )
        checksums_verified = True

    # Ensure cold tape volume exists in `volumes`
    if store.get_volume(resolved_vol_id) is None:
        inferred_pair = pair_id
        if inferred_pair is None:
            match = _ARC_PAIR_RE.match(resolved_vol_id)
            if match:
                inferred_pair = match.group(1)
        store.register_volume(
            volume_id=resolved_vol_id,
            pair_id=inferred_pair,
            driver="ltfs",
            tier="cold",
            status="offline",
            meta={"recovered_from_manifest": resolved_manifest.name},
        )

    object_rows: list[dict[str, Any]] = []
    location_rows: list[dict[str, Any]] = []
    enrichment_rows: list[dict[str, Any]] = []
    relation_rows: list[dict[str, Any]] = []

    for rec in records[1:]:
        rtype = rec.get("record_type")
        data = rec.get("data")
        if not isinstance(data, dict):
            continue
        if rtype == "object":
            object_rows.append(data)
        elif rtype == "location":
            location_rows.append(data)
        elif rtype == "enrichment":
            enrichment_rows.append(data)
        elif rtype == "object_relation":
            relation_rows.append(data)

    imported_shas: set[str] = set()
    for row in object_rows:
        sha = str(row["sha256"])
        store.upsert_object(
            sha256=sha,
            size_bytes=int(row["size_bytes"]),
            mime_type=str(row["mime_type"]),
            privacy_tier=PrivacyTier(int(row["privacy_tier"])),
        )
        imported_shas.add(sha)

    locations_imported = 0
    for row in location_rows:
        vol_id = _validate_safe_volume_id(str(row.get("volume_id") or resolved_vol_id))
        safe_container = _validate_safe_rel_path(
            str(row.get("container_path") or ""), allow_empty=True, field="container_path"
        )
        safe_rel = _validate_safe_rel_path(str(row["rel_path"]), field="rel_path")
        if store.get_volume(vol_id) is None:
            store.register_volume(volume_id=vol_id, driver="ltfs", tier="cold", status="offline")
        store.upsert_location(
            sha256=str(row["sha256"]),
            volume_id=vol_id,
            container_path=safe_container,
            rel_path=safe_rel,
            data_offset=int(row["data_offset"]) if row.get("data_offset") is not None else None,
            data_size=int(row["data_size"]) if row.get("data_size") is not None else None,
            codec=str(row.get("codec") or "none"),
            mtime=_parse_optional_datetime(row.get("mtime")),
            batch_id=str(row["batch_id"]) if row.get("batch_id") is not None else None,
            verified_at=_parse_optional_datetime(row.get("verified_at")),
            state=str(row.get("state") or "active"),
        )
        locations_imported += 1

    enrichment_shas = sorted({str(r["sha256"]) for r in enrichment_rows})
    objs_for_enr = store.get_objects_bulk(enrichment_shas) if enrichment_shas else {}
    enrichments_imported = 0
    for row in enrichment_rows:
        sha = str(row["sha256"])
        obj = objs_for_enr.get(sha)
        if obj is None or PrivacyTier(int(obj["privacy_tier"])) == PrivacyTier.TIER0_BLACKLIST:
            continue
        store.upsert_enrichment(
            sha256=sha,
            plugin_name=str(row["plugin_name"]),
            plugin_version=int(row["plugin_version"]),
            payload=dict(row.get("payload") or {}),
            model_id=str(row["model_id"]) if row.get("model_id") is not None else None,
            prompt_hash=str(row["prompt_hash"]) if row.get("prompt_hash") is not None else None,
            token_usage=(
                dict(row["token_usage"]) if isinstance(row.get("token_usage"), dict) else None
            ),
        )
        enrichments_imported += 1

    rel_shas = sorted(
        {str(r["source_sha256"]) for r in relation_rows}
        | {str(r["derived_sha256"]) for r in relation_rows}
    )
    objs_for_rel = store.get_objects_bulk(rel_shas) if rel_shas else {}
    relations_imported = 0
    relations_skipped = 0
    for row in relation_rows:
        src_sha = str(row["source_sha256"])
        dst_sha = str(row["derived_sha256"])
        if src_sha not in objs_for_rel or dst_sha not in objs_for_rel:
            relations_skipped += 1
            continue
        store.upsert_relation(
            source_sha256=src_sha,
            derived_sha256=dst_sha,
            relation_type=str(row["relation_type"]),
            params=dict(row.get("params") or {}),
        )
        relations_imported += 1

    if imported_shas:
        store.enqueue_jobs_batch(
            [(sha, 3, "projector") for sha in sorted(imported_shas)]
        )

    return ManifestImportResult(
        volume_id=resolved_vol_id,
        objects_imported=len(imported_shas),
        locations_imported=locations_imported,
        enrichments_imported=enrichments_imported,
        relations_imported=relations_imported,
        relations_skipped=relations_skipped,
        checksums_verified=checksums_verified,
    )
