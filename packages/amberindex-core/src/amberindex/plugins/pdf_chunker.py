"""Read-only PDF page-splitting helper for chunked Stage 2 VLM extraction.

Uses `poppler-utils` (`pdfseparate` + `pdfunite`) to split oversized or many-page online PDFs
inside an ephemeral temporary directory without ever touching the read-only source storage.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

_PAGE_NUM_RE = re.compile(r"page-(\d+)\.pdf$")


@dataclass(frozen=True, slots=True)
class PdfChunk:
    """One contiguous page-range slice of an original PDF."""

    chunk_index: int  # 1-based
    total_chunks: int
    start_page: int  # 1-based inclusive
    end_page: int  # 1-based inclusive
    total_pages: int
    path: Path
    size_bytes: int


def can_chunk_pdf() -> bool:
    """Return True when `pdfseparate` and `pdfunite` are available on PATH."""
    return shutil.which("pdfseparate") is not None and shutil.which("pdfunite") is not None


def _page_sort_key(path: Path) -> int:
    m = _PAGE_NUM_RE.search(path.name)
    return int(m.group(1)) if m else 0


def split_pdf_into_chunks(
    src_pdf: Path,
    work_dir: Path,
    *,
    max_pages_per_chunk: int = 10,
    max_chunk_bytes: int = 8 * 1024 * 1024,
    timeout_seconds: float = 120.0,
) -> list[PdfChunk]:
    """Split `src_pdf` into page-bounded, byte-bounded sub-PDFs inside `work_dir`.

    Never mutates `src_pdf`. Each chunk satisfies `<= max_pages_per_chunk` and
    `sum(page_sizes) <= max_chunk_bytes` (unless a single page itself exceeds `max_chunk_bytes`,
    in which case that page forms a 1-page chunk).
    """
    if max_pages_per_chunk < 1:
        raise ValueError("max_pages_per_chunk must be >= 1")
    if max_chunk_bytes < 1:
        raise ValueError("max_chunk_bytes must be >= 1")

    pages_dir = work_dir / "pages"
    chunks_dir = work_dir / "chunks"
    pages_dir.mkdir(parents=True, exist_ok=True)
    chunks_dir.mkdir(parents=True, exist_ok=True)

    subprocess.run(
        ["pdfseparate", str(src_pdf), str(pages_dir / "page-%06d.pdf")],
        check=True,
        capture_output=True,
        timeout=timeout_seconds,
    )

    page_files = sorted(pages_dir.glob("page-*.pdf"), key=_page_sort_key)
    total_pages = len(page_files)
    if total_pages == 0:
        return []

    # Greedily pack consecutive single-page PDFs within both page and byte caps.
    groups: list[list[tuple[int, Path, int]]] = []
    current_group: list[tuple[int, Path, int]] = []
    current_bytes = 0

    for idx, page_path in enumerate(page_files, start=1):
        p_size = page_path.stat().st_size
        would_exceed_pages = len(current_group) >= max_pages_per_chunk
        would_exceed_bytes = bool(current_group) and (current_bytes + p_size > max_chunk_bytes)
        if would_exceed_pages or would_exceed_bytes:
            groups.append(current_group)
            current_group = []
            current_bytes = 0
        current_group.append((idx, page_path, p_size))
        current_bytes += p_size

    if current_group:
        groups.append(current_group)

    total_chunks = len(groups)
    chunks: list[PdfChunk] = []
    for chunk_idx, group in enumerate(groups, start=1):
        start_page = group[0][0]
        end_page = group[-1][0]
        if len(group) == 1:
            chunk_path = group[0][1]
            chunk_size = group[0][2]
        else:
            chunk_path = chunks_dir / f"chunk-{chunk_idx:04d}-p{start_page}-p{end_page}.pdf"
            subprocess.run(
                ["pdfunite", *[str(item[1]) for item in group], str(chunk_path)],
                check=True,
                capture_output=True,
                timeout=timeout_seconds,
            )
            chunk_size = chunk_path.stat().st_size
        chunks.append(
            PdfChunk(
                chunk_index=chunk_idx,
                total_chunks=total_chunks,
                start_page=start_page,
                end_page=end_page,
                total_pages=total_pages,
                path=chunk_path,
                size_bytes=chunk_size,
            )
        )
    return chunks


__all__ = ["PdfChunk", "can_chunk_pdf", "split_pdf_into_chunks"]
