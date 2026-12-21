# AmberIndex

**Privacy-first universal read-only search engine, 3-2-1-1-0 compliance brain, and distributed multi-media cold archive platform.**

[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![PostgreSQL 17 + pgvector](https://img.shields.io/badge/PostgreSQL-17%20%2B%20pgvector-4169E1?logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Meilisearch](https://img.shields.io/badge/Meilisearch-Hybrid%20Search-FF5CAA)](https://www.meilisearch.com/)
[![Microsoft Presidio](https://img.shields.io/badge/Desensitization-Microsoft%20Presidio-0078D4)](https://microsoft.github.io/presidio/)
[![Proxmox LXC & Docker](https://img.shields.io/badge/Deploy-Proxmox%20LXC%20%7C%20Docker-E57000)](deploy/lxc/README.md)

**AmberIndex** (CLI: `amberctl`) is engineered for **10+ year personal data longevity**. It indexes your primary storage and backup streams **strictly read-only**, tracks every file by content-addressed `sha256` across hot NAS volumes, Immich libraries, Bareos backups, Blu-ray/M-DISC WORM discs, offline cold HDDs, offsite remote NASes, and LTO-9 LTFS tapes—keeping your entire life's archive instantaneously searchable with lightweight online proxies and local AI, even when cold media is sitting on a shelf.

> Looking for deep architectural diagrams, dataflows, and the complete swappable `Protocol` interface reference? See **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

---

## Table of Contents

- [Architecture Overview](#architecture-overview)
- [Core Guarantees & Invariants](#core-guarantees--invariants)
- [Key Features](#key-features)
- [Modular Workspace (3 Independent Packages)](#modular-workspace-architecture-3-independent-packages)
- [Swappable Module Interfaces & Extension Points](#swappable-module-interfaces--extension-points)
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
    subgraph RO["Primary Storage & Backup Streams (Strictly Read-Only)"]
        NAS["NAS-HOT & Multi-NAS Shares (:ro)"]
        IMM["Immich Library & DB Dumps (:ro)"]
        CLI["Workstations / VMs (Single Bareos TLS Stream)"]
    end

    subgraph CORE["Search & Control Plane LXC (amberindex-core + amberindex-connectors)"]
        SCAN["Incremental Scanner (os.scandir + parallel SHA-256)"]
        S1["Stage 1 Workers (ExifTool, Tika, Pillow/FFmpeg Proxies)"]
        S2["Stage 2 AI Worker (OpenAI-compat VLM + Embeddings)"]
        DES["Outbound Desensitizer (Microsoft Presidio + Secret Scrubber)"]
        PG[("PostgreSQL 17 + pgvector (SoT + TLS 1.3 cert map)")]
        MEILI[("Meilisearch (Rebuildable Hybrid Index)")]
        UI["FastAPI Web UI (:8080) & amberctl CLI"]
        RPC["Zero-Trust mTLS Control Plane (:8443)"]
    end

    subgraph ARCH["Distributed Archiver Fleet (amberindex-archiver, Outbound mTLS Only)"]
        LTO["LTO-9 Tape Node (LTFS + stenc AES-256 + Bareos DiskPool bextract)"]
        BD["Blu-ray / M-DISC WORM (PAR2 ECC + UDF 2.50 ISO)"]
        HDD["Offline USB/SATA Cold HDD (O(1) .tar + Self-Healing Manifest)"]
        OFF["Offsite / Geo-Redundant NAS (rclone_crypt + SHA256SUMS)"]
    end

    NAS -. "Read-Only (:ro / EROFS)" .-> SCAN
    IMM -. "Read-Only (:ro / GET API)" .-> SCAN
    CLI -- "Bareos DiskPool (SHA-256)" --> LTO

    SCAN --> PG
    PG --> S1 --> PG
    PG --> S2
    S2 -. "If locality: remote" .-> DES
    S2 --> PG
    PG --> MEILI
    PG --> UI
    MEILI --> UI
    PG --> RPC

    LTO -- "Outbound TLS 1.3 mTLS :8443 & PG :5432" --> RPC
    LTO -. "SHA-256 Bypass + Single-Pass bextract" .-> PG
    BD -- "Outbound mTLS :8443" --> RPC
    HDD -- "Outbound mTLS :8443" --> RPC
    OFF -. "Read-Only Verify / rclone_push" .-> RPC
```

---

## Core Guarantees & Invariants

| Guarantee | Enforcement Mechanism |
| --- | --- |
| **Strictly Read-Only on Storage Backends** | Four-layer enforcement: (1) Physical package split (`amberindex-archiver` is never installed on Search/Web LXC); (2) Application `ReadOnlyStorageGuard` rejects overlap, staging/restore-into-source, disk init on source, and symlinks; (3) `systemd` `ProtectSystem=strict` + `ReadOnlyPaths=` enforces kernel `EROFS`; (4) Docker `:ro` mounts + `cap_drop: [ALL]` + `no-new-privileges:true`. |
| **PostgreSQL is Single Source of Truth** | Every file identity (`sha256`), 1:N physical location, `.tar` payload byte offset, artifact, enrichment, embedding, asset lineage, and distributed node task lives in PostgreSQL 17 (`pgvector`). Meilisearch is completely disposable and rebuildable via `amberctl reindex --full`. |
| **Zero Random Reads on Cold Media** | All hashing, ExifTool, Tika, proxy generation, Bareos DiskPool `bextract`, and AI analysis execute strictly against online disk—never against mounted LTFS tapes, optical discs, or offline cold disks. |
| **Dual-Copy Verified Eviction Lock** | Staging batches are **never** evicted until PostgreSQL proves every single `sha256` in that batch has `state = 'active'` and page-cache-bypassed SHA-256 readback `verified_at IS NOT NULL` on **at least 2 distinct cold volumes** (LTO+LTO, LTO+HDD, or HDD+HDD). |
| **Never Auto-Format Media** | Automated tape handling rejects blank/unknown tapes; `amberctl tape init` and `amberctl target init-disk` refuse overwriting non-blank tapes, non-empty disks, or populated catalog volumes unless explicitly forced. |
| **Locality-Aware Privacy & Atomic Tier Lock** | Every endpoint declares `locality: local \| remote`. Public URLs cannot be marked `local`. Remote calls pass through **Microsoft Presidio** + deterministic secret scrubbing. Worker commits acquire `SELECT privacy_tier FOR SHARE` so concurrent Tier 0 downgrades abort and purge orphaned artifacts atomically. |
| **Self-Healing Offline Volumes** | Every cold tape, cold disk, or Blu-ray WORM disc exports `/_catalog/<volume_id>.manifest.jsonl.zst` + `SHA256SUMS` before unmount/burn so the entire PostgreSQL catalog can be rebuilt from offline media alone (`amberctl tape import-manifest`). |

---

## Key Features

- **Universal Hybrid Search ("Where Is My File?")**: Search by filename, EXIF/camera metadata, extracted document text, Immich albums/people, or multimodal AI semantics across hot NAS disks, Bareos backups, Blu-ray discs, offline HDDs, offsite NASes, and LTO-9 tapes—with instant online WebP thumbnails, video storyboards, and copyable restore commands.
- **Content-Addressed Catalog (`sha256`)**: Renaming or moving files updates `locations` with zero duplicate objects and zero Stage 1/2 re-extraction. Modifying a file creates a new `sha256` while preserving historical cold locations.
- **Single-Stream Multi-Client Bareos DiskPool `sha256` Bypass & Understanding**:
  - Back up laptops, workstations, and VMs once to Bareos DiskPool (`Signature = SHA256`)—no direct client mounts required.
  - After each job, `amberctl bareos understand` queries Bareos PG read-only, **bypasses any `sha256` already understood or Tier 0 blacklisted**, blocks tape media (Invariant 2), generates exact 64-bit `VolAddr` + compressed `FileIndex` `.bsr` bootstraps, runs single-pass bounded `bextract` batches (<= 2 GiB), runs Stage 1 plugins, immediately shreds temporary files in `finally:`, and enqueues async Stage 2 AI + Stage 3 search projection.
- **Two-Stage Plug-and-Play Extraction (`FOR UPDATE SKIP LOCKED`)**:
  - **Stage 1 (Fast & Deterministic)**: Parallel `os.scandir()` + SHA-256 scanner, persistent `-stay_open` ExifTool, Apache Tika (`skipOcr: true`), and online proxy generator (`1024px` WebP, `320px` thumbnail, `3x3` video storyboard, mono audio, PDF key-page previews).
  - **Stage 2 (Async AI & Embeddings)**: OpenAI-compatible Structured Outputs + semantic embeddings consuming only lightweight online proxies. Never blocks archiving and runs on an internet-isolated network (`internal: true` / `IPAddressDeny=any`).
  - **Stage 3 (Coalesced Hybrid Projection)**: Batched Meilisearch indexing with a `dirty` flag preventing lost updates under concurrent writes.
- **3-2-1-1-0 Multi-Media Protection Profiles & Cold Targets**:
  - Define path-based policies (e.g., `crown_jewels` requiring Blu-ray WORM + `offsite_cn`, `bulk_cold` requiring 2x LTO-9/HDD) and monitor real-time gaps via `amberctl compliance`.
  - **LTO-9 LTFS**: Uncompressed 10–50 GB PAX `.tar` bundles with exact `tarinfo.offset_data` for O(1) `lseek` → SCSI `LOCATE` elevator-sorted restores, `stenc --ckod` AES-256 hardware encryption, Bareos coexistence guard, 30-second `amberctl abort` window, 93% overflow guard, and 70%/85%/90% watermark circuit breaker.
  - **Blu-ray / M-DISC WORM**: Capacity planning, 10% PAR2 Reed-Solomon ECC blocks, portable UDF 2.50 ISO builds (`xorriso`), and post-burn readback verification.
  - **Offline USB/SATA Cold HDDs & Offsite / China Remote NAS**: Media-agnostic Dual-Copy lock (`ARC-001A` + `DISK-001B`) and `rclone_crypt` geo-redundant verification/sync.
- **Distributed Multi-Node Archiver Fleet over Zero-Trust mTLS**:
  - Dedicated ECDSA P-384 PKI (`amberctl pki`), TLS 1.3 `CERT_REQUIRED` Control Plane (`:8443`), fail-closed CRL checking, TOFU cert pinning (`amberctl node unpin` rotation), background task lease keepalive, and native **PostgreSQL 17 TLS 1.3 `cert map`** authentication—with **zero inbound ports** required on Archiver nodes.
- **Read-Only Immich Backup & Metadata Sync**: Archives irreplaceable Immich originals (`library/`, `upload/`, `profile/`, `backups/`), skips regenerable caches (`thumbs/`, `encoded-video/`), verifies DB dump freshness, and syncs albums/people/favorites via read-only `GET` API.

---

## Modular Workspace Architecture (3 Independent Packages)

AmberIndex is organized as a single-repo **`uv` Workspace** with three cleanly separated PEP 420 packages sharing the `amberindex.*` namespace:

| Package | Role & Responsibility | Install Command |
| --- | --- | --- |
| **`amberindex-core`** | Strictly read-only Universal Search & Catalog Brain: PostgreSQL 17 + `pgvector` SoT, fast scanner, Stage 1/2/3 workers, Microsoft Presidio desensitization, 3-2-1-1-0 compliance radar, centralized provider factories, Web UI (`:8080`), PKI & mTLS Control Plane (`:8443`). **Zero storage-writing code.** | `uv sync --no-dev --package amberindex-core` |
| **`amberindex-connectors`** | Strictly read-only external catalog & source observers: **Immich** library/DB/API sync, **Bareos** catalog sync & DiskPool `sha256` Bypass + `bextract` batch understanding, and **Offsite NAS** read-only SHA-256 verification. | `uv sync --no-dev --package amberindex-connectors [--extra presidio]` |
| **`amberindex-archiver`** | Active cold media hardware & mover executors: PAX `.tar` packer, O(1) elevator restore, LTO-9 LTFS `stenc` automation, cold HDDs, Blu-ray WORM (`par2` + UDF 2.50), active offsite `rclone_push`, and outbound mTLS `ArchiverNodeAgent`. | `uv sync --no-dev --package amberindex-archiver` |

---

## Swappable Module Interfaces & Extension Points

Every subsystem sits behind a clean Python `Protocol` with either a `pyproject.toml` `entry_points` group or constructor DI so backends can be swapped without modifying core engine code. See **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** for full contracts and copy-paste plugin recipes.

| Subsystem | `Protocol` Interface | Swapping / Discovery Mechanism | Built-in Implementations |
| --- | --- | --- | --- |
| **Catalog SoT** | `CatalogStore` | `amberindex.catalog_stores` + `database.provider` | `PostgresCatalogStore`, `InMemoryCatalogStore` |
| **Search Index** | `SearchIndexClient` | `amberindex.search_clients` + `meilisearch.provider` | `MeilisearchAdapter`, `InMemorySearchIndexClient` |
| **Notifications** | `Notifier` | `amberindex.notifiers` + `ntfy.provider` | `NtfyNotifier`, `NullNotifier`, `RecordingNotifier` |
| **Stage 1/2 Extractors** | `ExtractorPlugin` | `amberindex.plugins` (auto-discovered) | `ExifToolPlugin`, `TikaPlugin`, `ProxyPlugin`, `Qwen4UnderstandPlugin`, `Qwen4EmbedderPlugin` |
| **PII / Secret Redaction** | `RedactionBackend` | `amberindex.redaction_backends` (auto-attached) | `DeterministicRegexBackend`, `PresidioLocalBackend`, `PresidioHttpBackend` |
| **Backup Sources** | `BackupSource` | `amberindex.sources` (auto-discovered) | `PosixDirectorySource` (`nas-hot`, `nas_volumes`), `ImmichSource` |
| **Offsite Verifier** | `RemoteObserver` | `amberindex.remote_verify` | `RemoteNasObserver`, `RemoteNasTarget` |
| **Bareos Catalog & Extractor** | `BareosCatalogReader` / `DiskPoolExtractor` | Constructor DI (`reader=`, `extractor=`) | `PostgresBareosCatalogReader`, `BextractDiskPoolExtractor` |
| **Cold Archive Targets** | `ArchiveTarget` / `OpticalArchiveTarget` / `RemoteSyncTarget` | `amberindex.targets` + `TargetRegistry` | `LtfsTapeTarget`, `RemovableDiskTarget`, `OpticalDiscTarget`, `RemoteNasTarget` |
| **Tape Hardware Driver** | `TapeDriver` | Constructor DI (`driver=`) | `RealLtoDriver`, `MockTapeDriver` |
| **Node RPC Transport & Handlers** | `NodeControlPlaneClient` / `TaskHandler` | Constructor DI + `amberindex.node_handlers` | `MtlsNodeClient` + 9 built-in archiver handlers |
| **CLI Subcommand Plugins** | `register_cli(app)` | `amberindex.cli` (auto-discovered) | `amberindex-connectors`, `amberindex-archiver` |

---

## Privacy, Locality & Microsoft Presidio

Every processor and service endpoint (`tika`, `ai`/`qwen4`, `meilisearch`, `ntfy`, `web`, `immich`) explicitly declares `locality: local | remote` in `amberindex.yaml`:

- **Local Endpoints (`locality: local`)**: Restricted to loopback (`127.0.0.1`/`localhost`), RFC1918 private LAN IPs, or local/internal DNS (public internet URLs, `0.0.0.0`, and cloud metadata `169.254.x.x` are rejected at config load).
- **Remote Endpoints (`locality: remote`)**:
  - **Tier 0 Hard Blacklist** (`tax/`, `finance/`, `bank/`, `passport/`, `medical/`, `legal/`, `.ssh/`, `*.key`, `*.pem`, `.env`, `*.sql.gz`, etc.): Blocked completely by default (`remote_tier0_policy: block`), and raw binaries are never sent to remote Tika.
  - **Tier 1 / Tier 2 Outbound Redaction**: Every outbound prompt, embedding card, Tika text, Meilisearch document/query, notification, and Web response runs through:
    1. **Microsoft Presidio** (`presidio-analyzer` + `presidio-anonymizer`, English + Chinese `en_core_web_sm` / `zh_core_web_sm`) in-process or via a local zero-egress container.
    2. **Deterministic Secret & Metadata Scrubber** (PEM keys, JWTs, API tokens, Luhn credit cards, IBANs, Chinese 18-digit IDs, EXIF GPS/author fields, sensitive path segments) while preserving safe 64-hex SHA-256 IDs.
    3. Any custom `RedactionBackend` installed via `amberindex.redaction_backends`.

---

## Quick Start & Deployment

### Option A: Proxmox VE Native LXC (Recommended — Ultra-Lightweight, Zero Docker)

Runs PostgreSQL 17 (`pgvector`), Meilisearch, Apache Tika (`skipOcr: true`), `ntfy`, Microsoft Presidio, Python workers, Web UI (`:8080`), and the mTLS Control Plane (`:8443`) inside an unprivileged Proxmox LXC—with **zero `amberindex-archiver` write code installed**:

```bash
# Inside your Debian 12 / Ubuntu 24.04 Search Core LXC:
sudo bash deploy/lxc/install-data-lxc.sh
```

See the full step-by-step LXC guide (including PG 17 TLS 1.3 mTLS and multi-node setup) in **[deploy/lxc/README.md](deploy/lxc/README.md)**.

### Option B: Proxmox Backup / Archiver VM (LTO-9 LTFS + Bareos DiskPool + mTLS Agent)

For deploying `amberindex-archiver`, compiling upstream `LinearTapeFileSystem/ltfs` with native HPE LTO-9 support, `stenc` AES-256 key generation, Bareos DiskPool separation + `Signature = SHA256`, and `amberindex-archiver-agent.service` over TLS 1.3 mTLS, see **[deploy/PROXMOX_NATIVE.md](deploy/PROXMOX_NATIVE.md)**.

### Option C: Docker Compose

```bash
cp .env.example .env
cp deploy/config/amberindex.example.yaml deploy/config/amberindex.yaml
cp deploy/config/policy.example.yaml deploy/config/policy.yaml

# Core data plane (PostgreSQL 17 + pgvector, Meilisearch, Apache Tika, ntfy):
docker compose up -d

# Optional: Python workers + FastAPI Web UI / local Microsoft Presidio REST service:
docker compose --profile workers up -d
docker compose --profile presidio up -d
```

### Local Development Setup (`uv`, Python 3.12+)

```bash
# Full developer workspace (core + connectors + archiver + dev tools)
uv sync

# Or install only what a specific node role needs:
uv sync --no-dev --package amberindex-core                          # Read-only search brain only
uv sync --no-dev --package amberindex-connectors --extra presidio   # Search + Immich/Bareos + Presidio
uv sync --no-dev --package amberindex-archiver                      # Cold media control node

# Initialize schema (migrations 001..003) & verify policy
uv run amberctl policy check photos/private/passport.jpg
uv run amberctl migrate
uv run amberctl status
```

---

## Web UI

Launch the built-in FastAPI Web UI (`amberctl web --host 127.0.0.1 --port 8080`, or `amberindex-web.service`):

- **Search & Object Inspector**: Keyword and Hybrid AI search with tier/volume/doc-type/privacy filters, online WebP thumbnails & video storyboards, 1:N location ledger (hot + Bareos + Blu-ray + offsite + `.tar` offsets), copyable restore commands, and AV1 lineage.
- **Dashboard & 3-2-1-1-0 Radar**: Live probes (PostgreSQL, Meilisearch, Tika, ntfy), dynamic 70%/85%/90% staging watermark gauge, Stage 1/2/3 queues, Protection Profiles compliance breakdown, and distributed Archiver fleet status.
- **Privacy & Presidio Sandbox**: Live endpoint locality matrix, policy dry-run tester, and interactive Microsoft Presidio desensitization previewer.
- **Security Hardening**: Strict CSP/framing headers, CSRF `Origin`/`Referer` + `X-AmberIndex-Action: 1` guard on mutating routes, optional bearer `web.auth_token`, and `web.read_only_mode: true`.

---

## CLI Reference (`amberctl`)

### Catalog, Search, Compliance & Web (`amberindex-core`)
```bash
amberctl migrate                                        # Apply PostgreSQL 17 migrations (001..003)
amberctl status                                         # Watermark, batches, Track 1 queue, volumes, jobs
amberctl scan --volume NAS-HOT                          # Read-only incremental scandir + parallel SHA-256 scan
amberctl search "kyoto sunset" --hybrid --vol ARC-001A  # Universal hybrid search + Where-to-Find locations
amberctl locate <sha256>                                # Full 1:N location ledger & derived lineage
amberctl compliance                                     # 3-2-1-1-0 Protection Profiles gap radar
amberctl reindex --full                                 # Rebuild Meilisearch completely from PostgreSQL SoT
amberctl link-av1 <source_sha256> <derived_sha256>      # Record raw-on-tape <-> online AV1 lineage
amberctl policy check path/to/file.pdf                  # Dry-run 3-tier classification & endpoint matrix
amberctl web --host 127.0.0.1 --port 8080               # Start FastAPI Web UI
```

### Read-Only External Connectors (`amberindex-connectors`)
```bash
amberctl source list                                    # List BackupSource plugins & 2x cold coverage
amberctl source status <nas-hot|immich>                 # Inspect files, skipped caches & cold coverage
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

# Media-agnostic offline cold HDD target (Copy A or Copy B alongside LTO-9)
amberctl target init-disk DISK-001B --pair ARC-001 --mount /mnt/cold_hdd
amberctl target flush-disk DISK-001B --pair ARC-001 --mount /mnt/cold_hdd --slot B

# Blu-ray / M-DISC WORM optical disc archiving (PAR2 Reed-Solomon + UDF 2.50 ISO)
amberctl optical plan BD-001 --media mdisc-25g --par2 10
amberctl optical build BD-001 --out-iso /mnt/tape_staging/BD-001.iso --geo-zone home
amberctl optical verify BD-001 --mount /mnt/bluray

# Active policy-driven rclone push to offsite remote NAS (requires mode: rclone_push)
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

### Multi-Node Archiver Fleet & Zero-Trust mTLS (`amberindex-core` + `amberindex-archiver`)
```bash
# 1. On Core LXC: initialize isolated ECDSA P-384 PKI & issue server/PG/node certs
amberctl pki init-ca --pki-dir /etc/amberindex/pki
amberctl pki issue-server --name amber-core --san-dns amber-core.lan --san-ip 10.0.0.10
amberctl pki issue-server --name amber-pg --san-ip 10.0.0.10 --out-prefix pg-server
amberctl pki issue-node archiver-lto9-01 --role archiver
amberctl pki status

# 2. On Core LXC: run dedicated TLS 1.3 CERT_REQUIRED mTLS Control Plane (:8443)
amberctl node serve --host 0.0.0.0 --port 8443

# 3. On each Archiver node (Tape / Blu-ray / Cold HDD / Offsite):
amberctl node ping                                      # Verify mTLS handshake & pinned identity
amberctl node run                                       # Heartbeat + pull capability-matched tasks

# 4. Fleet dispatch, cert rotation & immediate revocation from Core:
amberctl node list                                      # View online/stale/revoked fleet & cert pins
amberctl node dispatch bareos_understand --cap bareos_understand --payload '{"job_id":42,"dry_run":true}'
amberctl node dispatch optical_plan --cap optical_worm --payload '{"volume_id":"BD-001"}'
amberctl node tasks                                     # Inspect queued/running/done tasks
amberctl node unpin archiver-lto9-01                    # Clear TOFU cert pin for controlled cert rotation
amberctl node revoke archiver-lto9-01                   # Immediate DB revocation
amberctl pki revoke --cert /etc/amberindex/pki/nodes/archiver-lto9-01.crt  # Update CA-signed CRL
```

---

## Configuration Overview

Copy [deploy/config/amberindex.example.yaml](deploy/config/amberindex.example.yaml) and [deploy/config/policy.example.yaml](deploy/config/policy.example.yaml) to `/etc/amberindex/` (or `./`). Any field can also be overridden via `AMBERINDEX_<SECTION>__<FIELD>` environment variables.

```yaml
database:
  provider: postgres                         # Swappable via `amberindex.catalog_stores`
  dsn: postgresql://amberindex:strong-password@127.0.0.1:5432/amberindex
  # Optional PostgreSQL 17 TLS 1.3 mTLS (for remote Archiver nodes):
  # ssl_mode: verify-full
  # ssl_root_cert: /etc/amberindex/pki/ca.crt
  # ssl_cert: /etc/amberindex/pki/archiver-lto9-01.crt
  # ssl_key: /etc/amberindex/pki/archiver-lto9-01.key

meilisearch:
  provider: meilisearch                      # Swappable via `amberindex.search_clients`
  url: http://127.0.0.1:7700
  locality: local

qwen4:                                       # OpenAI-compatible VLM & Embeddings
  base_url: http://10.0.0.10:8000/v1
  vlm_model: qwen4-vl-local
  embedding_model: qwen4-embed-local
  locality: local                            # 'local' or 'remote' (auto-desensitized)

privacy:
  allow_sensitive_on_local: true
  desensitize_remote_requests: true
  remote_tier0_policy: block                 # 'block' | 'desensitize_text_only'
  desensitizer_engine: auto                  # 'auto' | 'presidio' | 'presidio_http' | 'regex'

bareos:
  enabled: false
  catalog_dsn: postgresql://amberindex_ro:password@127.0.0.1:5432/bareos
  extract_device_name: FileStorage           # DiskPool ONLY (tape media hard-blocked)
  understand_min_privacy_tier: 2             # Only Tier 2 allowlisted paths unpacked
```

---

## Development & Testing

All hardware, database, search, AI, mTLS, Bareos, and security paths are verified by fast offline tests requiring **no physical tape drives or external services**:

```bash
# Lint & static checks
uv run ruff check .

# Full offline test suite (policy, scanner, packer/restore, dual-copy lock, mock LTO-9,
# Presidio desensitization, Immich, Bareos sync & bextract bypass, Web UI, mTLS fleet,
# read-only guards, swappable module Protocols & entry-point factories)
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
├── pyproject.toml                       # Root uv workspace manifest (core / connectors / archiver)
├── docs/ARCHITECTURE.md                 # Full architecture, dataflows & swappable Protocol reference
├── migrations/
│   ├── 001_initial_schema.sql           # Core SoT tables, pgvector halfvec, SKIP LOCKED queue
│   ├── 002_archiver_nodes.sql           # Distributed Archiver fleet registry & mTLS task queue
│   └── 003_hardening_constraints_and_indexes.sql  # Stage 3 dirty flag, constraints & perf indexes
├── docker-compose.yml                   # Isolated PG17, Meilisearch, Tika, ntfy, workers, Presidio
├── deploy/
│   ├── PROXMOX_NATIVE.md                # Proxmox Backup/Archiver VM, LTFS build, PG17 mTLS & Bareos guide
│   ├── config/                          # amberindex.example.yaml, policy.example.yaml
│   ├── lxc/                             # Zero-Docker Proxmox LXC installers, units & guide
│   ├── postgres/pg_hba.mtls.conf        # PostgreSQL 17 TLS 1.3 cert map=amberindex_nodes reference
│   ├── systemd/                         # Hardened systemd units (ProtectSystem=strict, ReadOnlyPaths)
│   ├── bareos/ & bacula/                # Single-drive coexistence, read-only SQL role & understand hook
│   ├── tika/tika-config.xml             # Apache Tika config (skipOcr=true)
│   └── udev/                            # LTO-9 SCSI change trigger rules
├── packages/
│   ├── amberindex-core/                 # Read-only Universal Search & Catalog Brain (zero writers!)
│   │   └── src/amberindex/
│   │       ├── config.py, db.py, factories.py, fs_utils.py, location_fmt.py, storage_guard.py
│   │       ├── policy.py, compliance.py, notify.py, remote_verify.py, scanner.py, worker.py, projector.py
│   │       ├── pki.py, mtls.py, services.py, cli.py, cli_pki.py, cli_node.py
│   │       ├── catalog/                 # CatalogStore Protocol, PostgresCatalogStore, InMemoryCatalogStore
│   │       ├── desensitize/             # RedactionBackend Protocol, lazy Presidio local/HTTP, scrubber
│   │       ├── plugins/                 # Self-describing ExtractorPlugin registry (ExifTool/Tika/Proxy/AI)
│   │       ├── sources/                 # BackupSource registry (`nas-hot`, `nas_volumes`, entry points)
│   │       └── web/                     # FastAPI Web UI (:8080) & mTLS Node Control Plane (:8443)
│   ├── amberindex-connectors/           # Strictly read-only external connectors & observers
│   │   └── src/amberindex/
│   │       ├── immich.py                # Read-only Immich library, DB freshness & album/people API sync
│   │       ├── bareos_sync.py           # BareosCatalogReader Protocol & read-only SHA-256 volume sync
│   │       ├── bareos_understand.py     # DiskPoolExtractor Protocol, sha256 Bypass & bextract batching
│   │       ├── remote_nas_observer.py   # Read-only RemoteObserver for offsite NAS SHA256SUMS/rclone
│   │       └── connectors/              # `ImmichSource` & `immich`/`bareos`/`remote` CLI plugins
│   └── amberindex-archiver/             # Cold media hardware & distributed archiver executors
│       └── src/amberindex/
│           ├── packer.py                # Uncompressed PAX .tar bundler recording O(1) `offset_data`
│           ├── tape/                    # TapeDriver (Real/Mock), TapeAgent, Watermark, Manifest, Restore
│           ├── targets/                 # MediaTarget/ArchiveTarget/Optical/RemoteSync Protocols & drivers
│           └── archiver/                # `NodeControlPlaneClient`, `ArchiverNodeAgent` & archiver CLI
└── tests/                               # 199+ automated unit, security, isolation, mTLS & E2E tests
```

For the historical initial design specification, see [PLAN.md](PLAN.md).
