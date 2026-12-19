"""Self-healing tape catalog manifest exporter & verifier (Invariant 7).

Before unmounting any LTFS tape, exports that tape's complete catalog slice
(`objects`, `locations`, `enrichments`, `object_relations`) as
`/_catalog/<volume_id>.manifest.jsonl.zst` plus `/_catalog/SHA256SUMS`.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import zstandard as zstd

from archvault.catalog import CatalogStore
from archvault.policy import normalize_rel_path
from archvault.scanner import compute_sha256


@dataclass(frozen=True, slots=True)
class ManifestExportResult:
    volume_id: str
    manifest_path: Path
    sha256sums_path: Path
    manifest_sha256: str
    record_counts: dict[str, int]
    checksummed_files: int


def _json_default(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def export_tape_manifest(
    store: CatalogStore,
    *,
    volume_id: str,
    ltfs_mountpoint: str | Path,
) -> ManifestExportResult:
    """Export `<mount>/_catalog/<volume_id>.manifest.jsonl.zst` and `_catalog/SHA256SUMS`."""
    mount = Path(ltfs_mountpoint).resolve()
    catalog_dir = mount / "_catalog"
    catalog_dir.mkdir(parents=True, exist_ok=True)

    slice_data = store.export_volume_catalog_slice(volume_id)
    manifest_filename = f"{volume_id}.manifest.jsonl.zst"
    manifest_path = catalog_dir / manifest_filename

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
    checksum_entries: list[tuple[str, str]] = []
    manifest_sha = compute_sha256(manifest_path)
    checksum_entries.append((manifest_sha, f"_catalog/{manifest_filename}"))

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

    sha256sums_path = catalog_dir / "SHA256SUMS"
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


def read_tape_manifest(manifest_path: str | Path) -> list[dict[str, Any]]:
    """Decompress and parse a `.manifest.jsonl.zst` file into records."""
    path = Path(manifest_path)
    decompressor = zstd.ZstdDecompressor()
    with path.open("rb") as raw_fh, decompressor.stream_reader(raw_fh) as reader:
        raw_bytes = reader.read()
    lines = [line for line in raw_bytes.decode("utf-8").splitlines() if line.strip()]
    return [json.loads(line) for line in lines]


def verify_tape_manifest(ltfs_mountpoint: str | Path, volume_id: str) -> bool:
    """Verify `_catalog/SHA256SUMS` and parseability of `<volume_id>.manifest.jsonl.zst`."""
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
        target = mount / rel_path
        if not target.is_file():
            return False
        if compute_sha256(target) != expected_sha:
            return False
        if rel_path == manifest_rel:
            saw_manifest = True

    if not saw_manifest:
        return False

    records = read_tape_manifest(mount / manifest_rel)
    return bool(records and records[0].get("record_type") == "header")
