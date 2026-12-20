# amberindex

> Privacy-first personal cold archive & local multimodal search engine: content-addressed PostgreSQL catalog across hot NAS and offline media, pluggable metadata/VLM indexing, and first-class LTO/LTFS & Bareos automation.

**amberindex** (CLI: `amberctl`) is designed for 10+ year personal data longevity. It tracks every file across hot storage (`NAS-HOT`), disk staging, and offline cold media by `sha256`, decouples file identity from physical locations and archive container offsets, and runs privacy-strict local indexing so offline archives stay searchable even when drives or tapes sit on a shelf.

---

## Key Capabilities

- **PostgreSQL 17 + `pgvector` Single Source of Truth**: Tracks volumes, content-addressed objects (`sha256`), 1:N physical locations, O(1) `.tar` byte offsets, online lightweight proxy artifacts, versioned plugin enrichments, semantic embeddings, and Phase 2 derived-asset lineage (`object_relations`). Meilisearch (`archive_files`) is strictly a rebuildable read model (`amberctl reindex --full`).
- **Locality-Aware Privacy & Automatic Remote Desensitization**:
  - Every endpoint (`tika`, `qwen4`, `meilisearch`, `ntfy`, `web`) declares explicit `locality: local | remote` in `amberindex.yaml` (public internet URLs are rejected if marked `local`).
  - **Local Processing (`locality: local`)**: When `privacy.allow_sensitive_on_local: true` (default), localhost / private-LAN processors can index and analyze sensitive (Tier 0) files locally without sending data off-box. Set to `false` for strict local lockdown.
  - **Remote Endpoints (`locality: remote`)**: Every outbound payload (Tika text, VLM prompts, embedding cards, search docs/queries, ntfy alerts, Web API) passes through a two-layer desensitizer combining **Microsoft Presidio** (`presidio-analyzer` + `presidio-anonymizer` in-process via `uv sync --extra presidio`, or local `presidio_http` microservice) for NER entities (`PERSON`, `LOCATION`, `US_PASSPORT`, `MEDICAL_LICENSE`, `CRYPTO`, `IP_ADDRESS`, EN/ZH) plus a deterministic scrubber for developer secrets (PEM keys, JWTs, AWS/API keys, `password=/token=`), SSN, Chinese 18-digit ID, IBAN, Luhn-verified cards, GPS/author EXIF, and sensitive path segments. Tier 0 files are blocked on remote endpoints by default (`remote_tier0_policy: block`, or `desensitize_text_only` which strictly strips media/binaries).
  - **3-Tier Path Classification (`policy.yaml`)**: Tier 0 (Hard Blacklist: tax/banking/passport/medical/legal/`.ssh`/keys), Tier 1 (Default Metadata Only), Tier 2 (Explicit AI Allowlist). Multi-path files inherit `min(tier)` and purge derived artifacts on downgrade.
- **Two-Stage Plug-and-Play Extraction (`FOR UPDATE SKIP LOCKED` DAG)**:
  - **Stage 1 (Deterministic / Fast)**: Incremental `stat_cache` + streaming SHA-256 scanner, persistent `-stay_open` ExifTool, Apache Tika (`skipOcr: true`), and Pillow/FFmpeg online proxy generation (`1024px` WebP, `320px` thumbnail, `3x3` video storyboard, mono audio).
  - **Stage 2 (Async Local AI)**: Structured Outputs JSON Schema understanding + semantic embeddings — never blocks cold archival flushing and runs with zero outbound internet routing.
- **O(1) Uncompressed `.tar` Packing & Elevator-Sorted Restores**:
  - Bundles small-file trees into uncompressed PAX `.tar` containers (leveraging native LTO-9 SLDC hardware compression), recording exact payload `data_offset` per member.
  - `amberctl restore` groups by volume, sorts strictly by `(container_path ASC, data_offset ASC)`, extracts via raw `seek(data_offset)` (`lseek` → SCSI `LOCATE` without reading tar headers), and verifies every SHA-256.
- **First-Class LTO-9 / LTFS & Bareos Dual-Track Automation**:
  - Safely shares a single LTO-9 drive (`/dev/sg2`, `/dev/nst0`) between **Track 1 (Bareos D2D2T)** and **Track 2 (LTFS `ARC-xxxA/B`)** via `flock`, `bconsole unmount`, synchronous Bareos Copy Job waiting, and pre-flight config verification (`amberctl tape check-bareos`).
  - LTO-9 AES-256 hardware encryption via `stenc --ckod` (auto-clears key on demount), `udev` full-auto flush with a 30-second `amberctl abort` window, blank-tape auto-format refusal, 93% tape overflow guard, self-healing `/_catalog/<vol>.manifest.jsonl.zst` + `SHA256SUMS`, dynamic 70%/85%/90% staging watermark circuit breaker, and mandatory **2-distinct-verified-copy eviction lock**.
- **Hardware-Free Testability**: All SCSI/stenc/LTFS/Bareos operations sit behind `TapeDriver` (`RealLtoDriver` + `MockTapeDriver`).

---

## Quick Start

### 1. Install Dependencies (`uv`, Python 3.12+)

```bash
uv sync
uv run pytest
```

### 2. Deploy: Proxmox Native LXC (Recommended, Zero Docker) or Docker Compose

- **Proxmox VE LXC (Ultra-Lightweight, Zero Docker)**: Native `systemd` units for PostgreSQL 17 (`pgvector`), Meilisearch, Apache Tika (`skipOcr`), `ntfy`, Python workers, and LXC-native `amberctl tape watch` daemon (~512 MB–2 GB RAM). See [deploy/lxc/README.md](deploy/lxc/README.md).
- **Docker Compose**:

```bash
cp .env.example .env
# Edit .env credentials, then start PostgreSQL 17 (pgvector), Meilisearch, Tika (skipOcr), and ntfy:
docker compose up -d
```

For Proxmox Backup VM + native `systemd` instructions, see [deploy/PROXMOX_NATIVE.md](deploy/PROXMOX_NATIVE.md).

### 3. Configure & Verify

```bash
cp deploy/config/amberindex.example.yaml amberindex.yaml
cp deploy/config/policy.example.yaml policy.yaml

uv run amberctl policy check photos/private/passport.jpg
uv run amberctl migrate
uv run amberctl status
```

---

## CLI Overview (`amberctl`)

```bash
amberctl status                                         # Staging watermark, batches, Bareos queue, tapes, jobs
amberctl scan --volume NAS-HOT                          # Incremental stat_cache + SHA-256 scan
amberctl stage /mnt/nas_hot/photos --pair ARC-001       # Stage & pack small files into uncompressed .tar
amberctl search "kyoto sunset" --hybrid --vol ARC-001A  # Hybrid search enriched with live PG locations
amberctl locate <sha256>                                # Full 1:N location ledger & AV1 lineage
amberctl restore <sha256...> --out ./restored           # Elevator-sorted O(1) seek restore + SHA-256 verify
amberctl tape init ARC-001A --pair ARC-001              # Manual stenc + mkltfs initialization
amberctl tape seal ARC-001                              # Seal dual-copy tape pair read-only
amberctl tape watch --interval 5.0                      # LXC edge-triggered sg_turs tape watcher daemon
amberctl tape import-manifest /mnt/ltfs                 # Self-healing DR: rebuild DB from tape manifest
amberctl tape check-bareos /etc/bareos/bareos-sd.d --dir-conf /etc/bareos/bareos-dir.d
amberctl abort                                          # Cancel active 30s auto-flush countdown
amberctl policy check <path>                            # Dry-run 3-tier Default-Deny privacy policy
amberctl source list                                    # List all plug-and-play BackupSource plugins & 2x coverage
amberctl source backup <nas-hot|immich> --pair ARC-001  # Stage any registered BackupSource into a Dual-Copy batch
amberctl target init-disk DISK-001B --pair ARC-001 --mount /mnt/cold_hdd  # Init offline cold HDD ArchiveTarget
amberctl target flush-disk DISK-001B --pair ARC-001 --mount /mnt/cold_hdd --slot B  # Mix LTO Copy A + HDD Copy B
amberctl immich status                                  # Inspect Immich originals, DB dump freshness & 2x LTO coverage
amberctl immich scan                                    # Read-only scan of Immich (skips regenerable thumbs/encoded-video)
amberctl immich sync-meta                               # Sync Immich albums, people & favorites into catalog & search
amberctl immich backup --pair ARC-001                   # Stage critical Immich library + DB dumps into Dual-Copy LTO batch
amberctl web --host 0.0.0.0 --port 8080                 # Launch lightweight FastAPI Web UI
amberctl reindex --full                                 # Rebuild Meilisearch completely from PostgreSQL SoT
amberctl link-av1 <source_sha256> <derived_sha256>      # Record Phase 2 AV1/Immich lineage
```

---

## Live PostgreSQL Integration Test

Once PostgreSQL 17 + `pgvector` is running, execute the live database integration suite:

```bash
AMBERINDEX_TEST_DB_DSN="postgresql://amberindex:amberindex-dev-password@127.0.0.1:5432/amberindex" \
  uv run pytest tests/test_postgres_integration.py -v
```

---

## Architecture Specification

See [PLAN.md](PLAN.md) for the complete architecture specification, database schema, invariants, and milestone roadmap.
