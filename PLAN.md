# Project Plan: Cold Archive, Dual-Track LTO-9 Automation & Multimodal Search Foundation (`amberindex`, originally specified as `archvault`)

> **Naming Note:** Following repository creation, the Python package, CLI, systemd units, environment prefix, and Docker networks were unified under **`amberindex`** / **`amberctl`** (`AMBERINDEX_*`). This document retains the original architecture specification and milestone acceptance criteria.

## 1. Project Overview & Goals

Build a modular, plug-and-play personal archival management, metadata extraction, semantic search, and automated LTO-9 tape orchestration system designed for 10+ year longevity.

The system must integrate cleanly with an existing Homelab stack (Proxmox VE, Synology NAS, Bacula D2D2T, HPE LTO-9 SCSI tape drive, Immich) and satisfy the following core capabilities:

1. **Dual-Track Tape Coexistence**: Safely share a single HPE LTO-9 drive (`/dev/sg2`, `/dev/nst0`) between **Track 1 (Bacula D2D2T `BAC-xxx`)** for mutable system/VM/DB backups and **Track 2 (LTFS `ARC-xxxA/B`)** for immutable dual-copy cold archives.
2. **Content-Addressed Foundation**: Track all files across hot storage (`NAS-HOT`), staging (`/mnt/tape_staging`), and cold tapes by `sha256` (`file_id`), decoupling file identity from physical locations and container offsets.
3. **O(1) Tape Extraction**: Pack small files into 10–50 GB **uncompressed `.tar`** bundles (relying on LTO-9 native SLDC hardware compression), storing exact `tarinfo.offset_data` in PostgreSQL to enable `lseek` -> SCSI `LOCATE` single-pass elevator-sorted restores.
4. **Two-Stage Plug-and-Play Extraction**:
   * **Stage 1 (Local/Deterministic)**: Scanner (`stat_cache` + `sha256`), ExifTool, Apache Tika, and FFmpeg/libvips online proxy generation. Unblocks tape flushing immediately.
   * **Stage 2 (Async Local AI)**: Consumes only lightweight online proxies via a **locally hosted Qwen 4** (OpenAI-compatible endpoint) under a strict **Default-Deny** privacy policy.
5. **Hardware Security & Full Automation**: LTO-9 AES-256 hardware encryption via `stenc` (`--ckod`), `udev`-triggered full-auto flush with a 30-second abort window, dynamic **up to 90% disk usage** staging watermark, mandatory **2-copy verification lock** before cache eviction, and `ntfy` status signals.
6. **Dual Deployment Support**: Cleanly split into a **Native Hardware Control Plane** (Proxmox VM `systemd`) and a **Data/Compute Plane** deployable via **Docker Compose** OR **Proxmox native LXC/`systemd`**.
7. **CLI-First Interface**: Phase 1 delivers a rich CLI (`archctl`) for search, location tracking, staging, tape init/abort, status monitoring, and elevator-sorted restores.

---

## 2. Architectural Invariants (Non-Negotiable Rules)

1. **PostgreSQL is the Single Source of Truth (SoT)**: Meilisearch is strictly a disposable, rebuildable read model. Never store primary state exclusively in Meilisearch.
2. **Zero Random Reads on Tape**: All hashing, ExifTool, Tika, proxy generation, and AI analysis MUST execute against online disk (`NAS-HOT` or `staging`), never against mounted LTFS tapes.
3. **Dual-Copy Eviction Lock**: A staged batch MUST NEVER be deleted from NAS staging until PostgreSQL verifies that **every** `sha256` in that batch has `state = 'active'` and `verified_at IS NOT NULL` on **at least 2 distinct cold volumes** (e.g., `ARC-001A` and `ARC-001B`).
4. **Never Auto-Format Blank Tapes**: Full-auto `udev` tape handling MUST reject unrecognized or unformatted tapes and notify via `ntfy`. Formatting (`mkltfs`) is strictly an explicit manual CLI operation (`archctl tape init`).
5. **Strictest Privacy (Default-Deny)**: Tier 0 blacklisted files MUST NEVER be sent to Qwen 4, Tika, Proxy/Thumbnail generators, or Meilisearch content fields. Only `(sha256, path, size, volume_id)` metadata is retained in PostgreSQL.
6. **Hardware Abstraction for Testing**: All SCSI/tape operations (`sg_turs`, `stenc`, `ltfs`, `mt`, `bconsole`) MUST sit behind a `TapeDriver` interface with both `RealLtoDriver` and `MockTapeDriver` implementations so the entire automation, dual-copy lock, abort, and restore pipeline can be tested without physical hardware.
7. **Self-Healing Tapes**: Before unmounting any LTFS tape, export that tape's complete catalog slice (`objects`, `locations`, `enrichments`, `object_relations`) as `ARC-xxx.manifest.jsonl.zst` plus `SHA256SUMS` into `/mnt/ltfs/_catalog/`.

---

## 3. Deployment Topology (Docker + Proxmox Native)

| Plane | Target Runtime | Components | Network / Isolation |
| --- | --- | --- | --- |
| **Hardware Control Plane** | Proxmox Backup VM (Ubuntu, native `systemd`) | `udev` rules, `tape-agent` daemon, `stenc`, `ltfs`, `mt`, `flock`, Bacula SD integration, `tape-notify.sh` | Direct access to `/dev/sg2`, `/dev/nst0`, `/mnt/ltfs`, `/mnt/tape_staging`, `/mnt/bacula_backup`; talks to PostgreSQL & `ntfy` over LAN/mTLS |
| **Data & Compute Plane** | **Mode A**: Docker Compose<br>**Mode B**: Proxmox LXC + `uv` + `systemd` | Standalone PostgreSQL 17 (`pgvector`), Meilisearch, Apache Tika (`127.0.0.1:9998`, `skipOcr: true`), `ntfy`, Python Workers (`scanner`, `stage1`, `stage2-ai`, `projector`), `archctl` CLI | Dedicated internal Docker/VLAN network; **AI Worker & Qwen 4 endpoint have zero outbound internet routing** (`internal: true`) |
| **Catalog Disaster Recovery** | Track 1 (Bacula) | Daily `pg_dump` of Archive Catalog DB (`/var/backups/archvault/`) + NAS online `artifacts/` proxy directory | Backed up to `BAC-xxx` tapes via existing Bacula D2D2T; `/etc/stenc/lto9.key` stored offline (paper/QR + password vault) |

---

## 4. Repository Structure

```text
archvault/
├── pyproject.toml                  # Python 3.12+, uv, typer, rich, psycopg[binary], pgvector, pydantic, httpx, meilisearch, pyexiftool
├── docker-compose.yml              # Standalone PG (pgvector), Meilisearch, Tika, ntfy, workers (with internal AI network)
├── deploy/
│   ├── systemd/                    # Native Proxmox VM/LXC units (tape-agent, workers, watermark-check.timer, pg-backup.timer)
│   ├── udev/99-lto9-archvault.rules
│   ├── bacula/                     # Reference snippets for bacula-sd.conf & bacula-dir.conf (operatorcommand/mailcommand)
│   ├── tika/tika-config.xml        # Disables Tika built-in Tesseract OCR (skipOcr=true)
│   └── config/
│       ├── archvault.example.yaml  # Paths, DB DSN, Meilisearch, ntfy, Qwen 4 local endpoint, watermark thresholds
│       └── policy.example.yaml     # Strict 3-tier Default-Deny privacy policy
├── migrations/
│   └── 001_initial_schema.sql      # Full PostgreSQL + pgvector DDL
├── src/archvault/
│   ├── config.py                   # Pydantic v2 settings loader
│   ├── db.py                       # Connection pool, SKIP LOCKED job helpers, transaction wrappers
│   ├── policy.py                   # Strict 3-tier privacy classifier & path/ext matcher
│   ├── notify.py                   # Unified ntfy client (default/high/urgent + tags)
│   ├── scanner.py                  # stat_cache + SHA-256 incremental scanner (NAS-HOT & Staging)
│   ├── plugins/
│   │   ├── base.py                 # ExtractorPlugin Protocol & registry
│   │   ├── exiftool_plugin.py      # Persistent -stay_open ExifTool worker
│   │   ├── tika_plugin.py          # Apache Tika HTTP text/metadata extractor
│   │   ├── proxy_plugin.py         # ffmpeg (3x3 video storyboard, mono audio) + libvips/Pillow (1024px WebP)
│   │   └── qwen4_plugin.py         # Stage 2 local Qwen 4 OpenAI-compatible Structured Outputs + Embeddings
│   ├── worker.py                   # Generic DAG job runner (Stage 1 -> Stage 2 enqueueing via SKIP LOCKED)
│   ├── projector.py                # PostgreSQL -> single Meilisearch index (`archive_files`) hybrid projector
│   ├── packer.py                   # 10-50GB uncompressed .tar bundler recording tarinfo.offset_data
│   ├── tape/
│   │   ├── driver.py               # TapeDriver Protocol + RealLtoDriver + MockTapeDriver
│   │   ├── agent.py                # Full-auto udev state machine (flock, stenc --ckod, 30s abort, dual-track flush)
│   │   ├── watermark.py            # Dynamic 90% disk usage monitor + dual-copy eviction engine
│   │   ├── manifest.py             # /_catalog/ARC-xxx.manifest.jsonl.zst exporter & verifier
│   │   └── restore.py              # Elevator-sorted O(1) lseek extractor + SHA-256 verification
│   └── cli.py                      # `archctl` Typer CLI entrypoint
└── tests/
    ├── test_policy.py              # Mandatory Tier 0 zero-leakage tests
    ├── test_scanner_file_id.py     # Rename/move zero-recompute & modification versioning tests
    ├── test_packer_restore.py      # Tar offset_data O(1) seek + elevator sort + SHA-256 tests
    ├── test_dual_copy_lock.py      # Eviction blocked at 1 copy, allowed at 2 verified copies
    └── test_tape_agent_mock.py     # Full-auto state machine, 30s abort, blank-tape rejection, watermark tests
```

---

## 5. Phased Implementation Roadmap & Acceptance Criteria

Execute strictly in milestone order. Do NOT move to the next milestone until all acceptance tests for the current milestone pass.

### Milestone 1: Foundation, Config, Schema & Privacy Policy
* **Deliverables**: `pyproject.toml`, `docker-compose.yml` (isolated PG17+pgvector, Meilisearch, Tika with `skipOcr`, `ntfy`), `migrations/001_initial_schema.sql`, `config.py`, `db.py`, `policy.py`, `deploy/config/*.example.yaml`.
* **Acceptance Criteria**:
  * `docker compose up -d` boots cleanly; schema migrates cleanly.
  * `pytest tests/test_policy.py` proves 100% enforcement of Default-Deny and proves Tier 0 patterns override Tier 2 allowlist in all combinations.

### Milestone 2: Scanner (`file_id`), Tar Packer & O(1) Elevator Restore
* **Deliverables**: `scanner.py`, `packer.py`, `tape/restore.py`, `tape/manifest.py`.
* **Acceptance Criteria**:
  * `pytest tests/test_scanner_file_id.py`: Renaming/moving a file updates `locations` with zero duplicate `objects` and zero Stage 1/2 job re-enqueues; modifying a file creates a new `sha256` while preserving prior cold locations.
  * `pytest tests/test_packer_restore.py`: Packs mixed small files into uncompressed `.tar`, records `offset_data`, extracts arbitrary files via `seek(offset_data)` without `tarfile` reader, verifies SHA-256, and verifies elevator sort ordering.

### Milestone 3: Plug-and-Play Stage 1 & Stage 2 (Local Qwen 4) + Meilisearch Projector
* **Deliverables**: `plugins/base.py`, `exiftool_plugin.py`, `tika_plugin.py`, `proxy_plugin.py`, `qwen4_plugin.py`, `worker.py`, `projector.py`.
* **Acceptance Criteria**:
  * DAG runner processes Stage 1 via `FOR UPDATE SKIP LOCKED`, persists versioned `enrichments` & `artifacts`, and automatically enqueues Stage 2 ONLY for Tier 2 files.
  * Tier 0 files produce zero `artifacts`, zero `enrichments`, zero `object_embeddings`, and zero content fields in Meilisearch (verified via integration test).
  * `archctl reindex --full` drops and rebuilds Meilisearch purely from PostgreSQL without data loss.

### Milestone 4: Hardware Abstraction, Full-Auto `tape-agent`, Dual-Copy Lock & `ntfy`
* **Deliverables**: `notify.py`, `tape/driver.py` (`RealLtoDriver` + `MockTapeDriver`), `tape/agent.py`, `tape/watermark.py`, `deploy/udev/*`, `deploy/systemd/*`, `deploy/bacula/*`.
* **Acceptance Criteria**:
  * `pytest tests/test_dual_copy_lock.py`: Confirms staging eviction is blocked after Copy A verification and executes automatically only after Copy B verification.
  * `pytest tests/test_tape_agent_mock.py`: Simulates full-auto insertion -> `stenc --ckod` -> 30s abort cancellation -> blank tape rejection -> encrypted append -> manifest export -> eject -> dynamic 70%/85%/90% watermark circuit breaker.

### Milestone 5: `archctl` CLI & Native Proxmox Deployment Packaging
* **Deliverables**: Complete `cli.py` covering all commands in Section 9, plus native Proxmox LXC/VM setup guide (`deploy/PROXMOX_NATIVE.md`) and daily PostgreSQL backup `systemd` timer for Bacula pickup.
* **Acceptance Criteria**:
  * End-to-end smoke test via `archctl` (`scan` -> `stage` -> mock flush Copy A -> mock flush Copy B -> verify eviction -> `search` -> `locate` -> `restore` -> verify SHA-256) passes cleanly.
