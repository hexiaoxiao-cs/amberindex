# AmberIndex Architecture & Swappable Module Interfaces

This document describes AmberIndex's multi-plane architecture, dataflows, security boundaries,
database schema, and **complete catalog of swappable `Protocol` interfaces and Python
`entry_points` extension hooks**.

---

## 1. Three-Package Workspace & Physical Isolation

AmberIndex is organized as a single-repository `uv` workspace producing **three independent PEP 420
packages** sharing the `amberindex.*` namespace:

| Package | Deployment Target | Responsibility | Storage Write Access |
| --- | --- | --- | --- |
| **`amberindex-core`** | Read-Only Search & Control Plane LXC (and Archiver nodes as base lib) | PostgreSQL 17 + `pgvector` SoT (`CatalogStore`), incremental `os.scandir()` + parallel SHA-256 scanner, Stage 1/2 DAG workers, Microsoft Presidio outbound desensitizer, 3-2-1-1-0 `ProtectionProfiles` compliance radar, Meilisearch projector (`SearchIndexClient`), centralized provider factories, FastAPI Web UI (`:8080`), Zero-Trust ECDSA P-384 PKI & mTLS Control Plane (`:8443`). | **Zero** storage-writing code physically present |
| **`amberindex-connectors`** | Read-Only Search LXC & Backup Bridge Nodes | Read-only external observers: **Immich** library/DB freshness & album/people API sync, **Bareos** PostgreSQL catalog SHA-256 → volume sync, **Bareos DiskPool `sha256` Bypass + `bextract` batch understanding**, and **Offsite NAS** read-only `SHA256SUMS` / `rclone hashsum` verification. | Read-only reads (plus ephemeral `0700` temp unpack deleted in `finally:` for DiskPool understanding) |
| **`amberindex-archiver`** | Dedicated Hardware Archiver VMs / Workstations ONLY | Active cold-media executors: uncompressed PAX `.tar` packer (`offset_data`), O(1) `lseek` elevator restore, LTO-9 LTFS `stenc` automation, removable cold HDDs, Blu-ray/M-DISC WORM (`par2` + UDF 2.50 ISO), active offsite NAS `rclone_push`, staging watermark/Dual-Copy eviction engine, and outbound-only mTLS `ArchiverNodeAgent`. | Writes strictly to designated cold targets & staging (`ReadOnlyStorageGuard` blocks primary roots) |

> **Defense-in-Depth**: Installing only `--package amberindex-core --package amberindex-connectors`
> on the Search/Web LXC guarantees that **no tape, optical, disk-formatting, or mover code even
> exists in the Python environment** of your always-online search server.

---

## 2. Multi-Node Zero-Trust mTLS Topology

```mermaid
flowchart LR
    subgraph CLIENTS["Endpoints & Primary Storage (Read-Only to AmberIndex)"]
        NAS["NAS-HOT & Multi-NAS Shares (:ro)"]
        IMM["Immich Library & API (:ro)"]
        MAC["Laptops / Workstations / VMs"]
    end

    subgraph CORE["Search & Control Plane LXC (amberindex-core + amberindex-connectors)"]
        PG[("PostgreSQL 17 + pgvector (SoT + TLS 1.3 cert map)")]
        MEILI[("Meilisearch (Rebuildable Hybrid Index)")]
        TIKA["Apache Tika (skipOcr=true)"]
        PRES["Microsoft Presidio + Secret Scrubber"]
        AI["Local / Remote OpenAI-compat VLM & Embeddings"]
        WORK["Stage 1 / Stage 2 / Stage 3 Workers"]
        WEB["FastAPI Web UI (:8080)"]
        RPC["mTLS Node Control Plane (:8443, TLS 1.3 CERT_REQUIRED)"]
    end

    subgraph ARCH["Heterogeneous Archiver Fleet (Zero Inbound Ports)"]
        TAPE["Archiver VM: LTO-9 LTFS (stenc AES-256) + Bareos DiskPool"]
        BD["Blu-ray Workstation: BD-R / M-DISC (PAR2 + UDF 2.50)"]
        HDD["Offline Cold HDD Dock (USB/SATA)"]
        OFF["Offsite / Geo-Redundant NAS (rclone_crypt)"]
    end

    NAS -. "Read-Only Scan" .-> WORK
    IMM -. "Read-Only Scan & GET API" .-> WORK
    MAC -- "Single TLS 1.3 Backup Stream" --> TAPE

    WORK --> PG
    WORK --> TIKA
    WORK -. "If locality: remote" .-> PRES
    PRES --> AI
    WORK --> MEILI
    PG --> WEB
    MEILI --> WEB
    PG --> RPC

    TAPE -- "Outbound mTLS :8443 + PG TLS 1.3" --> RPC
    TAPE -- "PG 17 cert map=amberindex_nodes" --> PG
    BD -- "Outbound mTLS :8443" --> RPC
    HDD -- "Outbound mTLS :8443" --> RPC
    OFF -. "Read-Only SHA256SUMS / rclone_push" .-> RPC
```

### Zero-Trust Node Security Model
- **Dedicated ECDSA P-384 PKI** (`amberctl pki`): Root CA (`ca.crt` / `ca.key`), Server cert with explicit DNS/IP SANs, per-node client certs (`CN=<node_id>`, `OU=role:<archiver|observer|admin>`), and CA-signed CRL (`crl.pem`).
- **Fail-Closed Verification**: Every `/api/node-rpc/*` request requires TLS 1.3 `CERT_REQUIRED`, checks the CA-signed CRL (rejects if expired/corrupt/unreadable), enforces strict `CN == node_id` and role RBAC, and verifies TOFU SHA-256 certificate pinning (`amberctl node unpin <node_id>` for controlled rotation).
- **Native PostgreSQL 17 mTLS**: Remote Archiver nodes authenticate directly to PostgreSQL 17 using the **same PKI client cert** via `hostssl amberindex amberindex <archiver-ip>/32 cert map=amberindex_nodes` (see [deploy/postgres/pg_hba.mtls.conf](../deploy/postgres/pg_hba.mtls.conf)), with zero shared DB passwords over the LAN.
- **Long-Running Lease Keepalive**: `ArchiverNodeAgent` runs a background keepalive thread renewing node heartbeats and task leases (`POST /api/node-rpc/tasks/{id}/extend`) during multi-hour LTO-9 or Blu-ray jobs so tasks never go `stale`.

---

## 3. Core Dataflows

### 3.1 Two-Stage Extraction DAG & Atomic Privacy Commit

```mermaid
flowchart TD
    SCAN["Scanner / Connector (os.scandir + parallel SHA-256)"] -->|"upsert_object (min privacy_tier) + locations"| PG[("PostgreSQL SoT")]
    PG -->|"FOR UPDATE SKIP LOCKED (Stage 1)"| S1["Stage 1: ExifTool, Tika, Pillow/FFmpeg Proxies"]
    S1 -->|"commit_job_result (SELECT privacy_tier FOR SHARE)"| PG
    PG -->|"Stage 1 done + Tier 2 allowed"| S2["Stage 2: Async VLM Understanding & Embeddings (Proxies Only)"]
    S2 -->|"commit_job_result (re-checks privacy_tier FOR SHARE)"| PG
    PG -->|"Sets dirty=true on Stage 3 projector job"| S3["Stage 3: Meilisearch Projector (Batched Upsert)"]
    S3 -->|"Single Index: archive_files"| MEILI[("Meilisearch")]
```

Key race-safety guarantees:
- **Atomic Privacy Downgrade Protection**: `commit_job_result()` locks `objects` with `SELECT privacy_tier FROM objects WHERE sha256 = %s FOR SHARE` before writing `artifacts`, `enrichments`, or `object_embeddings`. If a concurrent scan downgraded the file to Tier 0 while extraction was in flight, the commit aborts and orphaned proxy files are immediately unlinked.
- **Coalesced Stage 3 Re-Projection (`dirty` flag)**: If a file changes while a Stage 3 projector job is already `running`, `enqueue_job()` sets `dirty = TRUE` so completion atomically re-queues it as `pending` instead of silently dropping the update.
- **Expired Lease Reaper**: Crashed worker jobs whose `locked_until < now()` are atomically failed when `attempts >= max_attempts` and otherwise cleanly reclaimed.

### 3.2 Bareos DiskPool `sha256` Bypass & Single-Pass `bextract` Understanding

Clients (macOS, Linux, Windows, Proxmox VMs) send **one single encrypted stream** to Bareos DiskPool (`Signature = SHA256`). AmberIndex never needs direct filesystem mounts on every client:

```mermaid
flowchart LR
    CAT["Bareos PostgreSQL (Read-Only amberindex_ro)"] -->|"Keyset SQL: sha256 + jobmedia VolAddr"| GATE["Fast SQL Bypass Gate"]
    GATE -->|"Already understood in PG"| BYP1["BYPASS (0 bytes read)"]
    GATE -->|"Tier 0 Blacklist or non-File Tape Media"| BYP2["HARD BLOCK (Invariant 2 & 5)"]
    GATE -->|"Readable copy exists on NAS-HOT"| ONL["Enqueue Stage 1 Directly"]
    GATE -->|"New Tier 2 / Eligible DiskPool Files"| BSR["Build .bsr Bootstrap (64-bit VolAddr + FileIndex Ranges)"]
    BSR -->|"Bounded <=2 GiB Single-Pass Batch"| BEX["DiskPoolExtractor (bextract -b)"]
    BEX -->|"Verify SHA-256 + Stage 1 Plugins + finally: shred temp dir"| PG[("PostgreSQL SoT + Online Proxies")]
    PG -->|"Async Stage 2 AI + Stage 3 Search"| SEARCH["Universal Search Ready"]
```

---

## 4. Complete Swappable Module Interface Matrix

Every major subsystem in AmberIndex sits behind a clean Python `typing.Protocol` so you can
replace or extend individual components without modifying core orchestration code.

### 4.1 Core Data, Search, AI, Privacy & Notification Interfaces (`amberindex-core`)

| Subsystem | `Protocol` & File | Built-in Implementations | How to Swap / Extend | Example Replacements |
| --- | --- | --- | --- | --- |
| **Catalog SoT** | `CatalogStore`<br>[catalog/protocol.py](../packages/amberindex-core/src/amberindex/catalog/protocol.py) | `PostgresCatalogStore`, `InMemoryCatalogStore` | `entry_points`: **`amberindex.catalog_stores`** + YAML `database.provider` via [factories.py](../packages/amberindex-core/src/amberindex/factories.py) | CockroachDB, Citus, SQLite (dev), custom multi-region store |
| **Search Engine** | `SearchIndexClient`<br>[projector.py](../packages/amberindex-core/src/amberindex/projector.py) | `MeilisearchAdapter`, `InMemorySearchIndexClient` | `entry_points`: **`amberindex.search_clients`** + YAML `meilisearch.provider` via [factories.py](../packages/amberindex-core/src/amberindex/factories.py) | OpenSearch, Typesense, Elasticsearch, Qdrant, Tantivy |
| **Notifications** | `Notifier`<br>[notify.py](../packages/amberindex-core/src/amberindex/notify.py) | `NtfyNotifier`, `NullNotifier`, `RecordingNotifier` | `entry_points`: **`amberindex.notifiers`** + YAML `ntfy.provider` via [factories.py](../packages/amberindex-core/src/amberindex/factories.py) | Gotify, Pushover, Slack/Discord webhook, Telegram, SMTP |
| **Stage 1 / 2 Extractors** | `ExtractorPlugin`<br>[plugins/base.py](../packages/amberindex-core/src/amberindex/plugins/base.py) | `ExifToolPlugin`, `TikaPlugin`, `ProxyPlugin`, `Qwen4UnderstandPlugin`, `Qwen4EmbedderPlugin` | `entry_points`: **`amberindex.plugins`** (auto-discovered by `build_default_registry()`) | Whisper audio transcription, PaddleOCR, Claude/OpenAI/Ollama VLM, CAD/RAW parsers |
| **PII / Secret Redaction** | `RedactionBackend`<br>[desensitize/base.py](../packages/amberindex-core/src/amberindex/desensitize/base.py) | `DeterministicRegexBackend`, `PresidioLocalBackend`, `PresidioHttpBackend` | `entry_points`: **`amberindex.redaction_backends`** (auto-attached by `Desensitizer`) or `extra_backends=` | Custom medical/legal NER, GLiNER, domain employee-ID scrubbers |
| **Backup Sources** | `BackupSource`<br>[sources/base.py](../packages/amberindex-core/src/amberindex/sources/base.py) | `PosixDirectorySource` (`nas-hot` + `nas_volumes`), `ImmichSource` | `entry_points`: **`amberindex.sources`** (auto-discovered by `build_default_source_registry()`) | Paperless-ngx, Nextcloud, PhotoPrism, ZFS snapshot reader |
| **Offsite Read-Only Verifier** | `RemoteObserver`<br>[remote_verify.py](../packages/amberindex-core/src/amberindex/remote_verify.py) | `RemoteNasObserver` (`amberindex-connectors`), `RemoteNasTarget` (`amberindex-archiver`) | Implement `RemoteObserver` + share pure `reconcile_remote_sha256_manifest()` | S3/B2 inventory verifier, Synology HyperBackup manifest observer, rsync checksum verifier |
| **CLI Command Groups** | `register_cli(app)`<br>[cli.py](../packages/amberindex-core/src/amberindex/cli.py) | `amberindex-connectors`, `amberindex-archiver` | `entry_points`: **`amberindex.cli`** (auto-loaded at CLI startup) | Any custom operational or vendor subcommand group |

### 4.2 External Connector & Backup Stream Interfaces (`amberindex-connectors`)

| Subsystem | `Protocol` & File | Built-in Implementations | How to Swap / Extend | Example Replacements |
| --- | --- | --- | --- | --- |
| **Backup Catalog Reader** | `BareosCatalogReader`<br>[bareos_sync.py](../packages/amberindex-connectors/src/amberindex/bareos_sync.py) | `PostgresBareosCatalogReader` | Inject `reader=` into `BareosCatalogSyncer` / `BareosBatchUnderstander` | Bacula MySQL/PG reader, Proxmox Backup Server (PBS) index reader, Restic snapshot reader |
| **DiskPool Batch Extractor** | `DiskPoolExtractor`<br>[bareos_understand.py](../packages/amberindex-connectors/src/amberindex/bareos_understand.py) | `BextractDiskPoolExtractor` (`bextract -b`) | Inject `extractor=` into `BareosBatchUnderstander` | `restic dump`, `borg extract`, `proxmox-backup-client`, custom tar/zstd stream reader |

### 4.3 Cold Media Hardware & Distributed Archiver Interfaces (`amberindex-archiver`)

| Subsystem | `Protocol` & File | Built-in Implementations | How to Swap / Extend | Example Replacements |
| --- | --- | --- | --- | --- |
| **Sequential Cold Archive Target** | `ArchiveTarget(MediaTarget)`<br>[targets/base.py](../packages/amberindex-archiver/src/amberindex/targets/base.py) | `LtfsTapeTarget` (`tape_ltfs`), `RemovableDiskTarget` (`hdd_offline`) | `entry_points`: **`amberindex.targets`** + `TargetRegistry` | AWS S3 Glacier Deep Archive, RDX cartridges, Ceph cold pool, ZFS send/recv dock |
| **Optical WORM Target** | `OpticalArchiveTarget(MediaTarget)`<br>[targets/base.py](../packages/amberindex-archiver/src/amberindex/targets/base.py) | `OpticalDiscTarget` (`optical_worm`: BD-R / BDXL / M-DISC + PAR2 + UDF 2.50) | Implement `OpticalArchiveTarget` | Autoloader disc robotic publisher, DVD-R/Archival Disc writer |
| **Remote Geo-Sync Target** | `RemoteSyncTarget(MediaTarget)`<br>[targets/base.py](../packages/amberindex-archiver/src/amberindex/targets/base.py) | `RemoteNasTarget` (`nas_offsite`: `rclone_push` + `rclone hashsum`) | Implement `RemoteSyncTarget` | Tailscale `rsync --checksum`, Syncthing/Kopía push target, S3-compatible offsite sync |
| **Tape Drive / SCSI Driver** | `TapeDriver`<br>[tape/driver.py](../packages/amberindex-archiver/src/amberindex/tape/driver.py) | `RealLtoDriver`, `MockTapeDriver` | Inject `driver=` into `TapeAgent` / `LtfsTapeTarget` | Autoloader/tape-library `mtx` changer driver, IBM Spectrum Archive driver, cloud VTL |
| **Node Control Plane Transport** | `NodeControlPlaneClient`<br>[archiver/node_agent.py](../packages/amberindex-archiver/src/amberindex/archiver/node_agent.py) | `MtlsNodeClient` (outbound TLS 1.3 HTTPS `:8443`) | Inject `client=` into `ArchiverNodeAgent` | gRPC over mTLS, NATS JetStream worker transport, in-memory test harness |
| **Archiver Node Task Handlers** | `TaskHandler`<br>[archiver/node_agent.py](../packages/amberindex-archiver/src/amberindex/archiver/node_agent.py) | `tape_flush`, `optical_plan/build/verify`, `remote_sync`, `hdd_flush`, `watermark_evict`, `restore`, `bareos_understand` | `entry_points`: **`amberindex.node_handlers`** (auto-loaded by `build_default_archiver_handlers()`) | Custom hardware burn/verify/tape-changer/cloud-upload task handlers |

### 4.4 Intentionally Concrete Components (Why They Are Not Plugin-Swappable)

A few security-critical and OS-coupled layers are **intentionally kept concrete and deterministic**
rather than behind dynamic plugin hooks:
1. **`PrivacyPolicy` (`policy.py`)**: Enforces Invariant 5 (Strict Default-Deny, `Tier 0 > Tier 2 > Tier 1`, `min(existing, new)` monotonicity). Making classification arbitrarily pluggable could accidentally weaken Tier 0 blocking. Domain-specific PII rules belong in `RedactionBackend` (`amberindex.redaction_backends`) instead.
2. **`ReadOnlyStorageGuard` (`storage_guard.py`)**: Enforces Invariant 1/2/Read-Only Guarantees across every writer path. Must stay auditable and impossible to override via third-party packages.
3. **`mtls.py` & `pki.py`**: ECDSA P-384 X.509 issuance, TLS 1.3 `CERT_REQUIRED`, CRL fail-closed verification, and TOFU cert pinning are core zero-trust primitives.
4. **Online Proxy Storage (`paths.artifacts_root`)**: Currently targets a local or network-mounted POSIX directory because `ffmpeg`, `Pillow`, and FastAPI `FileResponse` operate directly on filesystem paths with zero double-copy overhead. If object-store proxy backing is needed later, mount via FUSE (e.g., JuiceFS/s3fs) or introduce an `ArtifactStore` adapter behind `artifacts_root`.

---

## 5. Plug-and-Play Extension Recipes

### Recipe A: Swap Meilisearch for OpenSearch (or Gotify for ntfy)

Implement `SearchIndexClient` (or `Notifier`) in a small external package and register an entry point:

```toml
# pyproject.toml of your plugin package
[project.entry-points."amberindex.search_clients"]
opensearch = "my_amber_opensearch:create_client"

[project.entry-points."amberindex.notifiers"]
gotify = "my_amber_gotify:create_notifier"
```

```python
# my_amber_opensearch.py
from amberindex.config import AmberindexConfig

def create_client(*, config: AmberindexConfig):
    return MyOpenSearchClient(url=config.meilisearch.url, api_key=config.meilisearch.api_key)
```

Then switch in `/etc/amberindex/amberindex.yaml` with **zero changes to AmberIndex**:

```yaml
meilisearch:
  provider: opensearch
  url: http://127.0.0.1:9200
ntfy:
  provider: gotify
  url: http://127.0.0.1:8070
```

### Recipe B: Add a Self-Describing Stage 1 or Stage 2 `ExtractorPlugin`

```toml
[project.entry-points."amberindex.plugins"]
whisper_transcript = "my_amber_whisper:WhisperPlugin"
```

```python
from amberindex.plugins.base import ExtractionContext, ExtractionResult

class WhisperPlugin:
    name = "whisper_transcript"
    version = 1
    stage = 2
    min_privacy_tier = 2
    mime_prefixes = ("audio/", "video/")
    depends_on = ("proxy",)  # consumes Stage 1 `audio_mono` online proxy!

    def endpoint_locality(self, config):
        return config.ai.locality

    def to_search_fields(self, payload):
        return {"text_content": payload.get("transcript", "")}

    def run(self, ctx: ExtractionContext) -> ExtractionResult:
        audio_proxy = ctx.existing_artifacts.get("audio_mono")
        if audio_proxy is None:
            return ExtractionResult(skipped=True, skip_reason="no audio_mono proxy")
        transcript = transcribe_locally(audio_proxy)
        return ExtractionResult(payload={"transcript": transcript})
```

`Worker` and `MeilisearchProjector` automatically discover it, enforce its privacy locality,
schedule its dependencies, and index its `text_content` into search!

### Recipe C: Add a Custom Archiver Node Handler (e.g. S3 Glacier / Tape Changer)

```toml
[project.entry-points."amberindex.node_handlers"]
s3_glacier_push = "my_glacier_plugin:make_glacier_handler"
```

```python
def make_glacier_handler(rt):
    def _handle(payload: dict) -> dict:
        # Execute archive job using rt.store, rt.config, rt.policy
        return {"uploaded": True, "vault": payload["vault"]}
    return _handle
```

Advertise `"s3_glacier"` in `node_agent.capabilities` on the node, then dispatch remotely from Core:

```bash
amberctl node dispatch s3_glacier_push --cap s3_glacier --payload '{"vault":"family-deep"}'
```

---

## 6. Database Schema & Migrations

All schema migrations live under [migrations/](../migrations/) and apply idempotently via
`amberctl migrate`:

| Migration | Tables / Objects Added | Key Purpose |
| --- | --- | --- |
| [`001_initial_schema.sql`](../migrations/001_initial_schema.sql) | `volumes`, `objects`, `locations`, `stat_cache`, `artifacts`, `enrichments`, `object_embeddings`, `object_relations`, `jobs`, `staging_batches` | Content-addressed `sha256` SoT, 1:N physical locations with `data_offset` for O(1) `.tar` seeks, `pgvector` `halfvec(1536)` embeddings, `FOR UPDATE SKIP LOCKED` DAG queue, Dual-Copy staging tracker |
| [`002_archiver_nodes.sql`](../migrations/002_archiver_nodes.sql) | `archiver_nodes`, `node_tasks` | Multi-node Archiver fleet registry, TOFU SHA-256 cert pinning, capability matching, mTLS remote task dispatch & lease tracking |
| [`003_hardening_constraints_and_indexes.sql`](../migrations/003_hardening_constraints_and_indexes.sql) | `jobs.dirty` column, `CHECK` constraints, partial & covering indexes | Coalesced Stage 3 re-projection (`dirty` flag), strict state integrity constraints, fast lookup & eviction-lock query performance |
