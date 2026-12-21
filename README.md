# AmberIndex

**Privacy-first personal cold archive, read-only storage indexer, and local multimodal search engine.**

[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![PostgreSQL 17 + pgvector](https://img.shields.io/badge/PostgreSQL-17%20%2B%20pgvector-4169E1?logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Meilisearch](https://img.shields.io/badge/Meilisearch-Hybrid%20Search-FF5CAA)](https://www.meilisearch.com/)
[![Microsoft Presidio](https://img.shields.io/badge/Desensitization-Microsoft%20Presidio-0078D4)](https://microsoft.github.io/presidio/)
[![Proxmox LXC & Docker](https://img.shields.io/badge/Deploy-Proxmox%20LXC%20%7C%20Docker-E57000)](deploy/lxc/README.md)

**AmberIndex** (CLI: `amberctl`) is built for **10+ year personal data longevity**. It indexes your primary storage backends **strictly read-only**, tracks every file by content-addressed `sha256` across hot NAS volumes, Immich libraries, disk staging, offline USB/SATA cold drives, and LTO-9 LTFS tapes, and keeps offline archives instantaneously searchable with lightweight online proxies and local AI—even when your cold drives or tapes are sitting on a shelf.

---

## Table of Contents

- [Architecture Overview](#architecture-overview)
- [Core Guarantees & Invariants](#core-guarantees--invariants)
- [Key Features](#key-features)
- [Modular Extension Points](#modular-extension-points)
- [Privacy, Locality & Microsoft Presidio](#privacy-locality--microsoft-presidio)
- [Quick Start & Deployment](#quick-start--deployment)
- [Web UI](#web-ui)
- [CLI Reference (`amberctl`)](#cli-reference-amberctl)
- [Configuration Overview](#configuration-overview)
- [Development & Testing](#development--testing)
- [Repository Layout](#repository-layout)

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph RO["Primary Storage Backends (Strictly Read-Only)"]
        NAS["NAS-HOT (POSIX/SMB/NFS)"]
        IMM["Immich Library & DB Dumps"]
        BAR["Bareos / Bacula DiskPool"]
    end

    subgraph CORE["Data & Compute Plane (Proxmox LXC or Docker)"]
        SCAN["Incremental Scanner (stat_cache + SHA-256)"]
        S1["Stage 1 Workers (ExifTool, Tika, Pillow/FFmpeg Proxies)"]
        S2["Stage 2 AI Worker (OpenAI-compat VLM + Embeddings)"]
        DES["Outbound Desensitizer (Microsoft Presidio + Secret Scrubber)"]
        PG[("PostgreSQL 17 + pgvector (Single Source of Truth)")]
        MEILI[("Meilisearch (Rebuildable Hybrid Index)")]
        UI["FastAPI Web UI & amberctl CLI"]
    end

    subgraph COLD["Staging & Media-Agnostic Cold Targets"]
        STG["Staging & Uncompressed PAX .tar Packer (O(1) offsets)"]
        LTO["Copy A: LTO-9 LTFS (stenc AES-256 + Bareos Coexistence)"]
        HDD["Copy B: LTO-9 LTFS or Offline USB/SATA Cold HDD"]
        LOCK["Dual-Copy Eviction Lock (Evict Staging Only at >=2 Verified Copies)"]
    end

    NAS -. "Read-Only (:ro / EROFS)" .-> SCAN
    IMM -. "Read-Only (:ro / EROFS)" .-> SCAN
    BAR -. "Read-Only Monitor" .-> UI

    SCAN --> PG
    PG --> S1 --> PG
    PG --> S2
    S2 -. "If locality: remote" .-> DES
    S2 --> PG
    PG --> MEILI
    PG --> UI
    MEILI --> UI

    NAS -. "Read-Only Copy" .-> STG
    IMM -. "Read-Only Copy" .-> STG
    STG --> LTO
    STG --> HDD
    LTO --> LOCK
    HDD --> LOCK
    LOCK --> PG
```

---

## Core Guarantees & Invariants

| Guarantee | Enforcement Mechanism |
| --- | --- |
| **Strictly Read-Only on Storage Backends** | Three-layer enforcement: (1) Application `ReadOnlyStorageGuard` rejects config overlap, staging-into-source, restore-into-source, cold-disk init on source, and symlinks; (2) `systemd` `ProtectSystem=strict` + `ReadOnlyPaths=` enforces kernel `EROFS`; (3) Docker Compose `:ro` mounts + `cap_drop: [ALL]` + `no-new-privileges:true`. |
| **PostgreSQL is Single Source of Truth** | Every file identity (`sha256`), 1:N physical location, `.tar` payload byte offset, artifact, enrichment, embedding, and asset lineage lives in PostgreSQL 17 (`pgvector`). Meilisearch is completely disposable and rebuildable via `amberctl reindex --full`. |
| **Zero Random Reads on Cold Media** | All hashing, ExifTool, Tika, proxy generation, and AI analysis execute strictly against online disk—never against mounted LTFS tapes or offline cold disks. |
| **Dual-Copy Verified Eviction Lock** | Staging batches are **never** evicted until PostgreSQL proves every single `sha256` in that batch has `state = 'active'` and page-cache-bypassed SHA-256 readback `verified_at IS NOT NULL` on **at least 2 distinct cold volumes** (LTO+LTO, LTO+HDD, or HDD+HDD). |
| **Never Auto-Format Media** | Automated tape handling rejects blank/unknown tapes; `amberctl tape init` and `amberctl target init-disk` refuse overwriting non-blank tapes, non-empty disks, or populated catalog volumes unless explicitly forced. |
| **Locality-Aware Privacy & Desensitization** | Every endpoint declares `locality: local \| remote`. Public internet URLs cannot be marked `local`. Remote calls automatically pass through **Microsoft Presidio** + deterministic secret/PII scrubbing, and Tier 0 files are blocked remotely by default. |
| **Self-Healing Offline Volumes** | Every cold tape or cold disk exports `/_catalog/<volume_id>.manifest.jsonl.zst` + `SHA256SUMS` before unmount so the entire PostgreSQL catalog can be rebuilt from offline media alone (`amberctl tape import-manifest`). |

---

## Key Features

- **Content-Addressed Catalog (`sha256`)**: Renaming or moving files updates `locations` with zero duplicate objects and zero Stage 1/2 re-extraction. Modifying a file creates a new `sha256` while preserving historical cold archive locations.
- **Two-Stage Plug-and-Play Extraction (`FOR UPDATE SKIP LOCKED`)**:
  - **Stage 1 (Fast & Deterministic)**: Incremental `stat_cache` + streaming SHA-256 scanner, persistent `-stay_open` ExifTool, Apache Tika (`skipOcr: true`), and online proxy generator (`1024px` WebP, `320px` thumbnail, `3x3` video storyboard, mono audio, PDF key-page previews).
  - **Stage 2 (Async AI & Embeddings)**: OpenAI-compatible Structured Outputs + semantic embeddings consuming only lightweight online proxies. Never blocks cold archive flushing and runs on an internet-isolated network (`internal: true` / `IPAddressDeny=any`).
- **O(1) Uncompressed `.tar` Packing & Elevator-Sorted Restores**:
  - Small-file trees are bundled into 10–50 GB uncompressed PAX `.tar` containers (relying on native LTO-9 SLDC hardware compression) while logging exact `tarinfo.offset_data` per member.
  - `amberctl restore` groups by volume, sorts strictly by `(container_path ASC, data_offset ASC)`, extracts via raw `seek(data_offset)` (`lseek` → SCSI `LOCATE`) without reading tar headers, writes atomically via temp file, and verifies every SHA-256.
- **Read-Only Immich Backup & Metadata Sync**:
  - Backs up irreplaceable Immich originals (`library/`, `upload/`, `profile/`, `backups/`) while skipping regenerable caches (`thumbs/`, `encoded-video/`).
  - Verifies PostgreSQL dump freshness (or takes an on-demand `pg_dump` with `PGPASSWORD` env isolation and forced Tier 0 classification).
  - Syncs Immich albums, people, favorites, and descriptions via read-only HTTP `GET` API so offline archived photos remain searchable by album and person name.
- **Media-Agnostic Cold Targets + First-Class LTO-9 / Bareos Coexistence**:
  - Mix and match cold targets under one Dual-Copy Eviction Lock: e.g., **Copy A on LTO-9 LTFS (`ARC-001A`) + Copy B on an offline USB/SATA HDD (`DISK-001B`)**, or dual LTO-9 tapes, or dual offline disks.
  - Safely shares a single LTO-9 drive (`/dev/sg2`, `/dev/nst0`) between **Track 1 (Bareos / Bacula D2D2T)** and **Track 2 (LTFS `ARC-xxxA/B`)** via `flock`, `bconsole unmount`, synchronous Copy Job monitoring, `stenc --ckod` AES-256 hardware encryption, `udev` / LXC `sg_turs` edge-triggered automation, 30-second `amberctl abort` countdown, 93% overflow guard, and dynamic 70%/85%/90% staging watermark circuit breaker with `ntfy` alerts.
- **Hardware-Free Testing**: All SCSI/`stenc`/LTFS/`bconsole` interactions sit behind `TapeDriver` (`RealLtoDriver` + `MockTapeDriver`), allowing full automation and recovery testing without physical tape hardware.

---

## Modular Workspace Architecture (3 Independent Packages)

AmberIndex is organized as a single-repo **`uv` Workspace** with three cleanly separated PEP 420 packages sharing the `amberindex.*` namespace—so a read-only Search/Web node never even installs tape, optical, or disk-writing code:

| Package | Role & Responsibility | Install Command |
| --- | --- | --- |
| **`amberindex-core`** | Strictly read-only Universal Search & Catalog Brain: PostgreSQL 17 + `pgvector` SoT, fast `os.scandir()` + parallel SHA-256 scanner, Stage 1/2 plugin workers, Microsoft Presidio desensitization, 3-2-1-1-0 `ProtectionProfiles` compliance radar, Meilisearch projector, FastAPI Web UI & core `amberctl`. **Zero storage-writing code.** | `uv sync --no-dev --package amberindex-core` |
| **`amberindex-connectors`** | Strictly read-only external catalog & source observers: **Immich** library/DB/API sync, **Bareos** PostgreSQL catalog SHA-256 → physical tape volume sync, and **Offsite / China Remote NAS** read-only SHA-256 verification (`remote list` / `remote verify`). Auto-registers via `amberindex.sources` & `amberindex.cli` entry points. | `uv sync --no-dev --package amberindex-connectors [--extra presidio]` |
| **`amberindex-archiver`** | Active cold media hardware & mover executors: uncompressed PAX `.tar` packer, O(1) `lseek` elevator restore, LTO-9 LTFS `stenc` automation, removable cold HDDs, Blu-ray/M-DISC WORM (`par2` + UDF 2.50 ISO), and active offsite NAS `rclone_push` (`remote sync`). Auto-registers via `amberindex.cli`. | `uv sync --no-dev --package amberindex-archiver` |

---

## Modular Extension Points

AmberIndex is structured around five clean `Protocol` / `entry_points` contracts so new capabilities plug in without editing core engine files:

| Extension Point | Package | `entry_points` Group | Built-in Implementations |
| --- | --- | --- | --- |
| **CLI Command Plugins** | `amberindex.cli` | `amberindex.cli` | `amberindex-connectors` (`immich`, `bareos`, `remote list/verify`), `amberindex-archiver` (`stage`, `restore`, `tape`, `target`, `optical`, `remote sync`) |
| **Metadata / AI Extractors** | `amberindex.plugins` | `amberindex.plugins` | `ExifToolPlugin`, `TikaPlugin`, `ProxyPlugin`, `Qwen4UnderstandPlugin`, `EmbedderPlugin` |
| **Backup Sources** | `amberindex.sources` | `amberindex.sources` | `PosixDirectorySource` (`nas-hot`, multi-NAS `nas_volumes`), `ImmichSource` (`immich`) |
| **Cold Archive Targets** | `amberindex.targets` | `amberindex.targets` | `LtfsTapeTarget`, `RemovableDiskTarget`, `OpticalDiscTarget` (Blu-ray WORM), `RemoteNasTarget` (offsite/China NAS) |
| **Redaction Backends** | `amberindex.desensitize` | Composable via `extra_backends` | `DeterministicSecretBackend`, `PresidioLocalBackend`, `PresidioHttpBackend` |

Plugins are self-describing: an `ExtractorPlugin` declares its own `stage`, `depends_on`, `endpoint_locality(config)`, and `to_search_fields(payload)` hook—the `Worker` DAG runner and `MeilisearchProjector` automatically wire upstream dependencies, privacy gating, and search index projection with zero hardcoded plugin names.

---

## Privacy, Locality & Microsoft Presidio

Every processor and service endpoint (`tika`, `ai`/`qwen4`, `meilisearch`, `ntfy`, `web`, `immich`) explicitly declares `locality: local | remote` in `amberindex.yaml`:

- **Local Endpoints (`locality: local`)**: Restricted to loopback (`127.0.0.1`/`localhost`), RFC1918 private LAN IPs, or local/internal DNS (public internet URLs, `0.0.0.0`, and cloud metadata link-local `169.254.x.x` are rejected at config load). When `privacy.allow_sensitive_on_local: true` (default), local processors may index Tier 0 files strictly on-box; set to `false` for maximum local lockdown.
- **Remote Endpoints (`locality: remote`)**:
  - **Tier 0 Hard Blacklist** (`tax/`, `finance/`, `bank/`, `passport/`, `medical/`, `legal/`, `.ssh/`, `*.key`, `*.pem`, `.env`, `*.sql.gz`, etc.): Blocked completely by default (`remote_tier0_policy: block`), or optionally `desensitize_text_only` (strips images/binaries and sends only heavily redacted text).
  - **Tier 1 / Tier 2 Outbound Redaction**: Every outbound prompt, embedding card, Tika text, Meilisearch document/query, notification, and Web response runs through a two-layer pipeline:
    1. **Microsoft Presidio** (`presidio-analyzer` + `presidio-anonymizer`): Contextual NER for `PERSON`, `LOCATION`, `EMAIL_ADDRESS`, `PHONE_NUMBER`, `US_SSN`, `US_PASSPORT`, `MEDICAL_LICENSE`, `CRYPTO`, `IP_ADDRESS`, etc. Supports English & Chinese (`en_core_web_sm` + `zh_core_web_sm`) either in-process (`desensitizer_engine: presidio` via `uv sync --extra presidio`) or via a local zero-egress Presidio container (`desensitizer_engine: presidio_http`).
    2. **Deterministic Secret & Metadata Scrubber**: Always runs alongside Presidio to catch PEM private keys, JWTs, AWS/API tokens, `password=`/`token=` assignments, Luhn-validated credit cards, IBANs, Chinese 18-digit IDs, GPS/author EXIF fields, and sensitive path segments—while preserving safe 64-hex SHA-256 file IDs.

---

## Quick Start & Deployment

### Option A: Proxmox VE Native LXC (Recommended — Ultra-Lightweight, Zero Docker)

Runs PostgreSQL 17 (`pgvector`), Meilisearch, Apache Tika (`skipOcr: true`), `ntfy`, Microsoft Presidio, Python workers, and the FastAPI Web UI directly via hardened `systemd` units inside a ~512 MB–2 GB RAM Proxmox LXC (plus an optional Tape Control LXC running `amberctl tape watch`).

```bash
# Inside your Debian 12 / Ubuntu 24.04 LXC container:
sudo bash deploy/lxc/install-data-lxc.sh
```

See the full step-by-step guide, LXC `.conf` templates, and SCSI tape passthrough instructions in **[deploy/lxc/README.md](deploy/lxc/README.md)**.

### Option B: Docker Compose

```bash
cp .env.example .env
cp deploy/config/amberindex.example.yaml deploy/config/amberindex.yaml
cp deploy/config/policy.example.yaml deploy/config/policy.yaml

# Start core data plane (PostgreSQL 17 + pgvector, Meilisearch, Apache Tika, ntfy):
docker compose up -d

# Optional: include Python workers + FastAPI Web UI:
docker compose --profile workers up -d

# Optional: include local Microsoft Presidio REST microservice (zero internet egress):
docker compose --profile presidio up -d
```

All storage backend mounts (`/mnt/nas_hot`, `/mnt/immich`, `/mnt/bacula_backup`) are mounted `:ro`, Stage 2 AI and Presidio attach to an `internal: true` Docker network, and application containers drop all Linux capabilities (`cap_drop: [ALL]`).

### Option C: Proxmox Backup VM (Native Hardware Control Plane)

For deploying `tape-agent`, `udev` rules, `stenc` AES-256 key setup, and Bareos/Bacula coexistence on a Proxmox Backup VM, see **[deploy/PROXMOX_NATIVE.md](deploy/PROXMOX_NATIVE.md)**.

### Local CLI Setup (`uv`, Python 3.12+)

```bash
# Full all-in-one developer install (core + connectors + archiver + dev tools)
uv sync

# Or install only what a specific node needs:
uv sync --no-dev --package amberindex-core                          # Read-only search brain only
uv sync --no-dev --package amberindex-connectors --extra presidio   # Search + Immich/Bareos + Presidio
uv sync --no-dev --package amberindex-archiver                      # Cold media control node

# Optional spaCy language models for in-process Microsoft Presidio NER:
uv run python -m spacy download en_core_web_sm
# Optional Chinese NER support:
# uv run python -m spacy download zh_core_web_sm

# Initialize schema & verify privacy policy
uv run amberctl policy check photos/private/passport.jpg
uv run amberctl migrate
uv run amberctl status
```

---

## Web UI

Launch the lightweight built-in FastAPI Web UI (`amberctl web --host 127.0.0.1 --port 8080`, or via `amberindex-web.service`):

- **Search & Object Inspector**: Keyword and Hybrid AI search with tier/volume/doc-type/privacy filters, online WebP thumbnails & video storyboards, full 1:N location ledger (hot + cold `.tar` offsets), copyable `amberctl restore` commands, and AV1 lineage.
- **Dashboard**: Real-time health probes (PostgreSQL, Meilisearch, Tika, ntfy), dynamic 70%/85%/90% staging watermark gauge, Stage 1/2/3 job queues, Bareos uncopied pool monitor, and read-only **Immich / BackupSource 3-2-1 coverage** cards.
- **Tapes & Batches**: Active/sealed volume capacity, Copy A / Copy B verification status, and Dual-Copy Eviction Lock state.
- **Privacy Policy & Presidio Sandbox**: Live endpoint locality matrix, policy dry-run tester, and interactive Microsoft Presidio desensitization previewer.

**Web Security Hardening**:
- Enforces `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Permissions-Policy`.
- Protects all mutating `/api/actions/*` endpoints with same-origin `Origin`/`Referer` verification (rejecting `Origin: null`) plus required `X-AmberIndex-Action: 1` header.
- Supports optional `web.auth_token` (`Authorization: Bearer` / `X-AmberIndex-Token`) and `web.read_only_mode: true` (disables all action POSTs for pure read-only browsing).

---

## CLI Reference (`amberctl`)

### Catalog, Search, Compliance & Indexing (`amberindex-core`)
```bash
amberctl migrate                                        # Apply PostgreSQL 17 + pgvector migrations
amberctl status                                         # Watermark, batches, Track 1 queue, volumes, jobs
amberctl scan --volume NAS-HOT                          # Read-only incremental scandir + parallel SHA-256 scan
amberctl search "kyoto sunset" --hybrid --vol ARC-001A  # Universal hybrid search + Where-to-Find locations
amberctl locate <sha256>                                # Full 1:N location ledger & derived lineage
amberctl compliance                                     # 3-2-1-1-0 Protection Profiles gap radar
amberctl reindex --full                                 # Rebuild Meilisearch completely from PostgreSQL SoT
amberctl link-av1 <source_sha256> <derived_sha256>      # Record raw-on-tape <-> online AV1 lineage
amberctl web --host 127.0.0.1 --port 8080               # Start FastAPI Web UI
```

### Read-Only External Connectors (`amberindex-connectors`)
```bash
amberctl source list                                    # List all BackupSource plugins & 2x cold coverage
amberctl source status <nas-hot|immich>                 # Inspect source files, caches & cold coverage
amberctl source scan <nas-hot|immich>                   # Read-only incremental scan of a source
amberctl source backup <nas-hot|immich> --pair ARC-001  # Stage source (requires amberindex-archiver)

amberctl immich status                                  # Originals, skipped caches, DB dump freshness & 2x cold %
amberctl immich scan                                    # Read-only scan (skips thumbs/ & encoded-video/)
amberctl immich sync-meta                               # Sync Immich albums, people & favorites into search
amberctl immich backup --pair ARC-001 [--pg-dump]       # Stage Immich originals + DB snapshot (Tier 0)

amberctl bareos sync [--min-job-id N] [--job-id ID]     # Read-only Bareos catalog SHA-256 -> volume sync
amberctl bareos understand [--job-id ID] [--dry-run]    # SHA-256 bypass + single-pass DiskPool bextract understanding
amberctl bareos status                                  # List synced Bareos volumes & tracked file counts

amberctl remote list                                    # List configured offsite / China remote NAS targets
amberctl remote verify CN-NAS [--manifest SHA256SUMS]   # Strictly read-only SHA-256 / rclone hashsum verification
```

### Cold Archiving, Blu-ray WORM, Offsite Push, LTO-9 & O(1) Restore (`amberindex-archiver`)
```bash
amberctl stage /mnt/nas_hot/photos --pair ARC-001       # Read-only copy & pack small files into .tar batch
amberctl restore <sha256...> --out ./restored           # Elevator-sorted O(1) seek restore + SHA-256 verify

# Media-agnostic offline cold HDD target (can be Copy A or Copy B alongside LTO-9!)
amberctl target init-disk DISK-001B --pair ARC-001 --mount /mnt/cold_hdd
amberctl target flush-disk DISK-001B --pair ARC-001 --mount /mnt/cold_hdd --slot B

# Blu-ray / M-DISC WORM optical disc archiving (PAR2 Reed-Solomon + UDF 2.50 ISO)
amberctl optical plan BD-001 --media mdisc-25g --par2 10
amberctl optical build BD-001 --out-iso /mnt/tape_staging/BD-001.iso --geo-zone home
amberctl optical verify BD-001 --mount /mnt/bluray

# Active policy-driven rclone push to offsite/China remote NAS (requires mode: rclone_push)
amberctl remote sync CN-NAS --source-volume NAS-HOT --dry-run

# LTO-9 LTFS & Bareos / Bacula coexistence
amberctl tape init ARC-001A --pair ARC-001              # Verify blank tape + stenc AES-256 + mkltfs
amberctl tape seal ARC-001                              # Seal dual-copy pair read-only
amberctl tape run-once                                  # Run single full-auto insertion state machine pass
amberctl tape watch --interval 5.0                      # LXC edge-triggered sg_turs tape watcher daemon
amberctl tape import-manifest /mnt/ltfs                 # DR: rebuild PostgreSQL catalog from tape manifest
amberctl tape check-bareos /etc/bareos/bareos-sd.d --dir-conf /etc/bareos/bareos-dir.d
amberctl abort                                          # Cancel active 30-second auto-flush countdown
amberctl watermark                                      # Run staging watermark & Dual-Copy eviction check
```

### Privacy & Policy Diagnostics
```bash
amberctl policy check path/to/file.pdf                  # Dry-run 3-tier classification & endpoint locality matrix
```

### Multi-Node Archiver Fleet & Zero-Trust mTLS (`amberindex-core` + `amberindex-archiver`)
```bash
# 1. On Core LXC: initialize isolated ECDSA P-384 PKI & issue server/node certs
amberctl pki init-ca --pki-dir /etc/amberindex/pki
amberctl pki issue-server --name amber-core --san-dns amber-core.lan --san-ip 10.0.0.10
amberctl pki issue-node archiver-tape-01 --role archiver
amberctl pki issue-node archiver-bluray-01 --role archiver
amberctl pki status

# 2. On Core LXC: run dedicated TLS 1.3 CERT_REQUIRED mTLS Control Plane (:8443)
amberctl node serve --host 0.0.0.0 --port 8443

# 3. On each Archiver node (Tape / Blu-ray / Cold HDD / Offsite):
amberctl node ping                                      # Verify mTLS handshake & pinned identity
amberctl node run                                       # Heartbeat + pull capability-matched tasks

# 4. Fleet management & immediate revocation from Core:
amberctl node list                                      # View online/stale/revoked fleet & cert pins
amberctl node dispatch optical_plan --cap optical_worm --payload '{"volume_id":"BD-001"}'
amberctl node tasks                                     # Inspect queued/running/done tasks
amberctl node revoke archiver-bluray-01                 # Immediate DB revocation
amberctl pki revoke --cert /etc/amberindex/pki/nodes/archiver-bluray-01.crt  # Update CA-signed CRL
```

---

## Configuration Overview

Copy [deploy/config/amberindex.example.yaml](deploy/config/amberindex.example.yaml) and [deploy/config/policy.example.yaml](deploy/config/policy.example.yaml) to `/etc/amberindex/` (or `./`). Any setting can also be overridden via `AMBERINDEX_<SECTION>__<FIELD>` environment variables.

```yaml
paths:
  nas_hot_root: /mnt/nas_hot                 # Strictly read-only
  staging_root: /mnt/tape_staging            # Separate writable staging volume
  artifacts_root: /mnt/nas_artifacts         # Online lightweight WebP/storyboard proxies
  ltfs_mountpoint: /mnt/ltfs
  bacula_backup_root: /mnt/bacula_backup     # Strictly read-only
  readonly_storage_roots: []                 # Optional extra read-only NAS roots

ai:                                          # Generic alias for `qwen4:` (OpenAI-compatible)
  base_url: http://10.0.0.10:8000/v1
  vlm_model: qwen4-vl-local
  embedding_model: qwen4-embed-local
  locality: local                            # 'local' or 'remote' (auto-desensitized)

privacy:
  allow_sensitive_on_local: true
  desensitize_remote_requests: true
  remote_tier0_policy: block                 # 'block' | 'desensitize_text_only'
  desensitizer_engine: auto                  # 'auto' | 'presidio' | 'presidio_http' | 'regex'
  presidio:
    languages: ["en", "zh"]
    spacy_models:
      en: en_core_web_sm
      zh: zh_core_web_sm

immich:
  enabled: false
  upload_location: /mnt/immich               # Strictly read-only
  include_dirs: ["library", "upload", "profile", "backups"]
  exclude_dirs: ["thumbs", "encoded-video"]

web:
  host: 127.0.0.1
  port: 8080
  locality: local
  auth_token: null                           # Set strong secret if exposed beyond loopback
  csrf_protect_actions: true
  read_only_mode: false                      # Set true to disable all /api/actions/* endpoints
```

---

## Development & Testing

All hardware, database, search, AI, and security paths are covered by fast unit and end-to-end tests that run **without physical tape drives or external services**:

```bash
# Lint & static checks
uv run ruff check .

# Full offline test suite (policy, scanner, packer/restore, dual-copy lock, mock LTO-9,
# Presidio desensitization, Immich, Web UI, modular plugins/targets, read-only guards)
uv run pytest -v

# Validate Docker Compose definitions (base + Presidio profile)
docker compose config -q && docker compose --profile presidio config -q

# Optional live PostgreSQL 17 + pgvector integration test
AMBERINDEX_TEST_DB_DSN="postgresql://amberindex:amberindex-dev-password@127.0.0.1:5432/amberindex" \
  uv run pytest tests/test_postgres_integration.py -v
```

---

## Repository Layout

```text
amberindex/
├── pyproject.toml                       # Root uv workspace manifest (amberindex-core/connectors/archiver)
├── migrations/001_initial_schema.sql    # PostgreSQL 17 + pgvector SoT DDL
├── docker-compose.yml                   # Isolated PG17, Meilisearch, Tika, ntfy, workers, Presidio
├── deploy/
│   ├── config/                          # amberindex.example.yaml, policy.example.yaml
│   ├── lxc/                             # Zero-Docker Proxmox LXC installers, units & guide
│   ├── systemd/                         # Hardened systemd units (ProtectSystem=strict, ReadOnlyPaths)
│   ├── bareos/ & bacula/                # Single-drive coexistence & read-only Bareos catalog SQL role
│   ├── tika/tika-config.xml             # Apache Tika config (skipOcr=true)
│   └── udev/                            # LTO-9 SCSI change trigger rules
├── packages/
│   ├── amberindex-core/                 # Read-only Universal Search & Catalog Brain (zero writers!)
│   │   └── src/amberindex/
│   │       ├── config.py, db.py, fs_utils.py, location_fmt.py, storage_guard.py
│   │       ├── policy.py, compliance.py, notify.py, scanner.py, worker.py, projector.py
│   │       ├── services.py, cli.py      # Lean core CLI + dynamic `amberindex.cli` entry-point loader
│   │       ├── catalog/                 # CatalogStore Protocol, PostgresCatalogStore, InMemoryCatalogStore
│   │       ├── desensitize/             # RedactionBackend Protocol, lazy Presidio local/HTTP, scrubber
│   │       ├── plugins/                 # Self-describing ExtractorPlugin registry (ExifTool/Tika/Proxy/AI)
│   │       ├── sources/                 # BackupSource registry (`nas-hot`, `nas_volumes`, entry points)
│   │       └── web/                     # FastAPI app factory, CSRF/auth deps, modular routes & SPA UI
│   ├── amberindex-connectors/           # Strictly read-only external connectors & observers
│   │   └── src/amberindex/
│   │       ├── immich.py                # Read-only Immich library, DB freshness & album/people API sync
│   │       ├── bareos_sync.py           # Read-only Bareos catalog SHA-256 -> physical tape volume sync
│   │       ├── bareos_understand.py     # SHA-256 bypass + single-pass DiskPool `bextract` batch understanding
│   │       ├── remote_nas_observer.py   # Read-only offsite/China NAS SHA256SUMS / rclone hashsum verifier
│   │       └── connectors/              # `ImmichSource` (`amberindex.sources`) & `immich`/`bareos`/`remote` CLI
│   └── amberindex-archiver/             # Cold media hardware & mover executors
│       └── src/amberindex/
│           ├── packer.py                # Uncompressed PAX .tar bundler recording O(1) `offset_data`
│           ├── tape/                    # TapeDriver (Real/Mock), TapeAgent, Watermark, Manifest, Restore
│           ├── targets/                 # LtfsTape, RemovableDisk, OpticalDisc (Blu-ray WORM), RemoteNas
│           └── archiver/cli.py          # `stage`, `restore`, `abort`, `watermark`, `tape`, `target`, `optical`, `remote`
└── tests/                               # 190+ automated unit, security, isolation, read-only & E2E tests
```

For the original design specification and schema details, see [PLAN.md](PLAN.md).
