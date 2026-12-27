"""Pydantic v2 configuration loader for AmberIndex.

Supports YAML configuration files merged with `AMBERINDEX_<SECTION>__<KEY>` environment overrides.
"""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

from amberindex.desensitize.base import DEFAULT_PRESIDIO_ENTITIES

EndpointLocality = Literal["local", "remote"]
DesensitizerEngine = Literal["auto", "presidio", "presidio_http", "regex"]


@dataclass(frozen=True, slots=True)
class EndpointDescriptor:
    """Uniform metadata describing any configured AmberIndex processor or network endpoint."""

    key: str
    name: str
    target: str
    locality: EndpointLocality
    requires_tier2: bool = False
    is_notification: bool = False


DEFAULT_CONFIG_SEARCH_PATHS: tuple[Path, ...] = (
    Path("amberindex.yaml"),
    Path("/etc/amberindex/amberindex.yaml"),
)

_PRIVATE_HOST_SUFFIXES: tuple[str, ...] = (
    ".internal",
    ".local",
    ".lan",
    ".home.arpa",
    ".localdomain",
)


def _is_private_or_local_host(hostname: str) -> bool:
    """Return True if hostname points to localhost, RFC1918/private IP, or local/internal DNS."""
    host = hostname.strip().lower().rstrip(".")
    if not host:
        return False
    if host in {"localhost", "localhost.localdomain"}:
        return True
    # Single-label hostname (e.g., Docker Compose service name like `qwen4` or `vllm`)
    if "." not in host and ":" not in host:
        return True
    if any(host.endswith(suffix) for suffix in _PRIVATE_HOST_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:8.8.8.8 -> 8.8.8.8)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    # Reject 0.0.0.0 / :: (unspecified) and link-local 169.254.0.0/16 (cloud metadata SSRF)
    if ip.is_unspecified or ip.is_link_local or ip.is_multicast:
        return False
    return ip.is_loopback or ip.is_private


class PathsConfig(BaseModel):
    nas_hot_root: Path = Path("/mnt/nas_hot")
    staging_root: Path = Path("/mnt/tape_staging")
    artifacts_root: Path = Path("/mnt/nas_artifacts")
    ltfs_mountpoint: Path = Path("/mnt/ltfs")
    bacula_backup_root: Path = Path("/mnt/bacula_backup")
    # Optional additional primary storage backend roots enforced strictly read-only.
    readonly_storage_roots: list[Path] = Field(default_factory=list)
    policy_file: Path = Path("/etc/amberindex/policy.yaml")
    abort_flag_file: Path = Path("/run/amberindex/abort")
    drive_lock_file: Path = Path("/var/lock/lto9.lock")
    circuit_breaker_flag_file: Path = Path("/run/amberindex/staging_paused")


class DatabaseConfig(BaseModel):
    provider: str = "postgres"
    dsn: str = "postgresql://amberindex:amberindex-dev-password@127.0.0.1:5432/amberindex"
    pool_min_size: int = Field(default=2, ge=1)
    pool_max_size: int = Field(default=10, ge=1)
    # Optional native PostgreSQL mTLS client authentication (reuses AmberIndex PKI CA + node cert)
    ssl_mode: (
        Literal["disable", "allow", "prefer", "require", "verify-ca", "verify-full"] | None
    ) = None
    ssl_root_cert: Path | None = None
    ssl_cert: Path | None = None
    ssl_key: Path | None = None
    # Optional: Bareos (or Bacula) PostgreSQL catalog DSN for uncopied DiskPool monitoring
    bareos_dsn: str | None = None
    bacula_dsn: str | None = None

    @property
    def track1_catalog_dsn(self) -> str | None:
        return self.bareos_dsn or self.bacula_dsn

    @model_validator(mode="after")
    def _check_pool_bounds(self) -> DatabaseConfig:
        if self.pool_min_size > self.pool_max_size:
            raise ValueError("database.pool_min_size must be <= database.pool_max_size")
        return self


def _validate_endpoint_locality(
    field_name: str,
    url: str,
    locality: EndpointLocality,
    *,
    allow_non_private: bool = False,
) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"{field_name} must be a valid http(s) URL, got: {url!r}")
    if (
        locality == "local"
        and not allow_non_private
        and not _is_private_or_local_host(parsed.hostname)
    ):
        raise ValueError(
            f"{field_name} host {parsed.hostname!r} is not a private/local address, "
            "so it cannot be configured with locality='local'. "
            "Set locality='remote' to enable mandatory outbound desensitization."
        )


class MeilisearchConfig(BaseModel):
    provider: str = "meilisearch"
    url: str = "http://127.0.0.1:7700"
    api_key: str = ""
    index_name: str = "archive_files"
    embedding_dimensions: int = Field(default=1536, ge=1)
    locality: EndpointLocality = "local"

    @model_validator(mode="after")
    def _check_locality(self) -> MeilisearchConfig:
        _validate_endpoint_locality("meilisearch.url", self.url, self.locality)
        return self


class TikaConfig(BaseModel):
    url: str = "http://127.0.0.1:9998"
    timeout_seconds: float = Field(default=60.0, gt=0)
    skip_ocr: bool = True
    locality: EndpointLocality = "local"

    @model_validator(mode="after")
    def _check_locality(self) -> TikaConfig:
        _validate_endpoint_locality("tika.url", self.url, self.locality)
        return self


class Qwen4Config(BaseModel):
    base_url: str = "http://qwen4.internal:8000/v1"
    api_key: str = "local-no-key"
    vlm_model: str = "qwen4-vl-local"
    embedding_model: str = "qwen4-embed-local"
    embedding_dimensions: int = Field(default=1536, ge=1)
    timeout_seconds: float = Field(default=120.0, gt=0)
    max_tokens: int = Field(default=8192, ge=1)
    locality: EndpointLocality = "local"
    allow_non_private_endpoints: bool = False
    # Optional pinned CA/self-signed TLS cert file for LAN HTTPS inference servers
    ca_cert_file: Path | None = None
    # Bypass HTTP_PROXY/HTTPS_PROXY by default so local/LAN calls never hit corporate/system proxy
    trust_env: bool = False
    # Reasoning effort for reasoning-capable VLMs (e.g. Qwen 4); keeps JSON responses fast & intact
    reasoning_effort: Literal["low", "medium", "high", "xhigh"] | None = "low"
    # Native PDF deep extraction: send online PDFs directly (no multi-page proxy bloat)
    # with adaptive or fixed reasoning effort & output budget for full Markdown + JSON extraction.
    # `'auto'` selects `'high'` for complex/multi-page scans and `'low'` for simple/digital PDFs.
    pdf_send_original: bool = True
    pdf_max_bytes: int = Field(default=64 * 1024 * 1024, ge=1024)
    pdf_reasoning_effort: Literal["auto", "low", "medium", "high", "xhigh"] | None = "auto"
    pdf_max_tokens: int = Field(default=24576, ge=256)
    pdf_timeout_seconds: float = Field(default=360.0, gt=0)
    # Auto-complexity thresholds used when `pdf_reasoning_effort == "auto"`:
    pdf_auto_high_min_pages: int = Field(default=2, ge=1)
    pdf_auto_high_min_scan_bytes: int = Field(default=400 * 1024, ge=1024)
    pdf_auto_digital_text_chars: int = Field(default=500, ge=0)
    # Automatic chunking for multi-page or oversized PDFs (prevents VLM page/payload limits)
    pdf_chunking_enabled: bool = True
    pdf_chunk_max_pages: int = Field(default=10, ge=1, le=64)
    pdf_chunk_max_bytes: int = Field(default=8 * 1024 * 1024, ge=256 * 1024)
    pdf_max_chunks: int = Field(default=20, ge=1, le=100)
    # Automatically retry once with `low` effort on truncation or timeout under `high`
    pdf_fallback_to_low_on_truncation: bool = True
    pdf_fallback_to_low_on_timeout: bool = True
    # Optional dedicated PDF model/endpoint (e.g., Glimmer 1.5, dots.ocr, olmOCR)
    pdf_base_url: str | None = None
    pdf_api_key: str | None = None
    pdf_vlm_model: str | None = None
    pdf_ca_cert_file: Path | None = None
    # Optional dedicated/toggleable embeddings server (some VLM servers lack /embeddings)
    embedding_enabled: bool = True
    embedding_base_url: str | None = None
    embedding_api_key: str | None = None
    embedding_ca_cert_file: Path | None = None

    @model_validator(mode="after")
    def _enforce_local_endpoint(self) -> Qwen4Config:
        _validate_endpoint_locality(
            "qwen4.base_url",
            self.base_url,
            self.locality,
            allow_non_private=self.allow_non_private_endpoints,
        )
        if self.pdf_base_url:
            _validate_endpoint_locality(
                "qwen4.pdf_base_url",
                self.pdf_base_url,
                self.locality,
                allow_non_private=self.allow_non_private_endpoints,
            )
        if self.embedding_base_url:
            _validate_endpoint_locality(
                "qwen4.embedding_base_url",
                self.embedding_base_url,
                self.locality,
                allow_non_private=self.allow_non_private_endpoints,
            )
        return self


class NtfyConfig(BaseModel):
    provider: str = "ntfy"
    url: str = "http://127.0.0.1:8090"
    topic: str = "amberindex-tape"
    token: str | None = None
    enabled: bool = True
    locality: EndpointLocality = "local"

    @model_validator(mode="after")
    def _check_locality(self) -> NtfyConfig:
        _validate_endpoint_locality("ntfy.url", self.url, self.locality)
        return self


class TapeConfig(BaseModel):
    sg_device: str = "/dev/sg2"
    nst_device: str = "/dev/nst0"
    stenc_key_file: Path = Path("/etc/stenc/lto9.key")
    stenc_algorithm: int = Field(default=1, ge=1)
    abort_window_seconds: int = Field(default=30, ge=0)
    max_tape_usage_ratio: float = Field(default=0.93, gt=0.0, le=1.0)
    tar_target_min_gb: int = Field(default=10, ge=1)
    tar_target_max_gb: int = Field(default=50, ge=1)
    small_file_threshold_mb: int = Field(default=100, ge=1)
    # Track 1 (Bareos / Bacula) coexistence settings
    track1_engine: str = "bareos"  # 'bareos' | 'bacula'
    track1_storage_name: str = "LTO9"
    track1_copy_job: str = "CopyUncopiedToTape"
    track1_sd_config_path: Path = Path("/etc/bareos/bareos-sd.d")
    track1_label_regex: str = r"\b((?:BAR|BAC|BAREOS)-\d{3,})\b"
    track1_disk_pool: str | None = "DiskPool"
    encrypt_track1_tapes: bool = False
    # 'readonly_notify': hands-off when a Bareos tape is inserted (safest, notify only)
    # 'auto_copy': run configured Track 1 Copy Job using restricted `bconsole_config_path`
    track1_mode: Literal["auto_copy", "readonly_notify"] = "auto_copy"
    # Optional dedicated restricted bconsole config (chmod 0600, Console ACL restricted)
    bconsole_config_path: Path | None = None
    # Deprecated alias preserved for compatibility with older Bacula configs
    bacula_storage_name: str | None = None

    @property
    def effective_track1_storage(self) -> str:
        return self.bacula_storage_name or self.track1_storage_name

    @model_validator(mode="after")
    def _check_tar_bounds(self) -> TapeConfig:
        if self.tar_target_min_gb > self.tar_target_max_gb:
            raise ValueError("tape.tar_target_min_gb must be <= tape.tar_target_max_gb")
        if self.track1_engine not in {"bareos", "bacula"}:
            raise ValueError("tape.track1_engine must be 'bareos' or 'bacula'")
        return self


class WatermarkConfig(BaseModel):
    warn_percent: float = Field(default=70.0, gt=0.0, lt=100.0)
    high_percent: float = Field(default=85.0, gt=0.0, lt=100.0)
    circuit_breaker_percent: float = Field(default=90.0, gt=0.0, le=100.0)
    max_uncopied_batch_age_days: int = Field(default=30, ge=1)
    max_bacula_uncopied_age_days: int = Field(default=14, ge=1)

    @model_validator(mode="after")
    def _check_threshold_order(self) -> WatermarkConfig:
        if not (self.warn_percent < self.high_percent < self.circuit_breaker_percent):
            raise ValueError(
                "Watermark thresholds must satisfy "
                "warn_percent < high_percent < circuit_breaker_percent"
            )
        return self


class WorkerConfig(BaseModel):
    poll_interval_seconds: float = Field(default=2.0, gt=0.0)
    lock_timeout_seconds: int = Field(default=300, ge=10)
    batch_size: int = Field(default=10, ge=1)
    scanner_chunk_bytes: int = Field(default=4 * 1024 * 1024, ge=4096)
    # Bounded thread pool for GIL-releasing SHA-256 hashing during scans
    scanner_hash_workers: int = Field(default=4, ge=1, le=32)
    # Bounded worker concurrency for I/O-bound Stage 1/2 extraction plugins
    concurrency: int = Field(default=4, ge=1, le=32)
    # Optional per-stage concurrency overrides (e.g. keep Stage 1 = 4, Stage 2 single-GPU = 1)
    concurrency_stage1: int | None = Field(default=None, ge=1, le=32)
    concurrency_stage2: int | None = Field(default=None, ge=1, le=32)
    # Projector batch size sent in one Meilisearch `add_documents` call
    projector_batch_size: int = Field(default=250, ge=1, le=5000)

    def concurrency_for_stage(self, stage: Literal[1, 2]) -> int:
        override = self.concurrency_stage1 if stage == 1 else self.concurrency_stage2
        return override if override is not None else self.concurrency


class PresidioConfig(BaseModel):
    """Microsoft Presidio NER + contextual PII anonymizer settings."""

    languages: list[str] = Field(default_factory=lambda: ["en"])
    spacy_models: dict[str, str] = Field(
        default_factory=lambda: {"en": "en_core_web_sm"}
    )
    score_threshold: float = Field(default=0.45, ge=0.0, le=1.0)
    entities: list[str] = Field(default_factory=lambda: list(DEFAULT_PRESIDIO_ENTITIES))
    # Only used when `desensitizer_engine == "presidio_http"` (MUST be local/private URL!)
    analyzer_url: str = "http://127.0.0.1:3000"
    anonymizer_url: str | None = None
    timeout_seconds: float = Field(default=15.0, gt=0.0)

    @model_validator(mode="after")
    def _validate_local_presidio_urls(self) -> PresidioConfig:
        # A PII desensitizer microservice receives raw PII and MUST remain local/private.
        _validate_endpoint_locality("privacy.presidio.analyzer_url", self.analyzer_url, "local")
        if self.anonymizer_url:
            _validate_endpoint_locality(
                "privacy.presidio.anonymizer_url", self.anonymizer_url, "local"
            )
        return self


class PrivacyRuntimeConfig(BaseModel):
    """Locality-aware privacy rules governing local vs. remote endpoint transit."""

    # Local processors (`locality: local`) MAY process sensitive (Tier 0) files locally when True.
    # Set to False for maximum lockdown where Tier 0 is skipped even by local extractors.
    allow_sensitive_on_local: bool = True
    # Mandatory desensitization (PII, secrets, GPS, sensitive path redaction) on ALL remote calls.
    desensitize_remote_requests: bool = True
    # How `locality: remote` endpoints handle Tier 0 files:
    #   - 'block': never send Tier 0 files or metadata to remote endpoints (default, safest)
    #   - 'desensitize_text_only': send strictly redacted text/metadata only (never media/files)
    remote_tier0_policy: Literal["block", "desensitize_text_only"] = "block"
    # Desensitization engine:
    #   - 'auto': use Microsoft Presidio if installed (+ secret/path layer), else regex fallback
    #   - 'presidio': require local in-process Microsoft Presidio (fail-closed if missing)
    #   - 'presidio_http': call local Presidio REST microservice (fail-closed if unreachable)
    #   - 'regex': built-in zero-RAM deterministic regex/Luhn redactor only
    desensitizer_engine: DesensitizerEngine = "auto"
    presidio: PresidioConfig = Field(default_factory=PresidioConfig)
    custom_redact_patterns: list[str] = Field(default_factory=list)


class ImmichConfig(BaseModel):
    """Read-only Immich library & database backup integration settings."""

    enabled: bool = False
    upload_location: Path = Path("/mnt/immich")
    volume_id: str = "IMMICH"
    # Critical directories that cannot be regenerated and MUST be backed up to cold storage.
    include_dirs: list[str] = Field(
        default_factory=lambda: ["library", "upload", "profile", "backups"]
    )
    # Regenerable caches excluded from archival staging by default.
    exclude_dirs: list[str] = Field(default_factory=lambda: ["thumbs", "encoded-video"])
    include_db_backups: bool = True
    max_db_backup_age_hours: int = Field(default=48, ge=1)
    # Optional direct PostgreSQL DSN to take an on-demand `pg_dump` snapshot before staging.
    database_dsn: str | None = None
    # Optional read-only Immich HTTP API for syncing album names, people, favorites & descriptions.
    api_url: str | None = None
    api_key: str | None = None
    locality: EndpointLocality = "local"
    default_tape_pair: str = "ARC-001"
    timeout_seconds: float = Field(default=30.0, gt=0.0)

    @model_validator(mode="after")
    def _validate_api_locality(self) -> ImmichConfig:
        if self.api_url:
            _validate_endpoint_locality("immich.api_url", self.api_url, self.locality)
        return self


class WebConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = Field(default=8080, ge=1, le=65535)
    title: str = "AmberIndex"
    locality: EndpointLocality = "local"
    # Optional shared secret token (`Authorization: Bearer <token>` or `X-AmberIndex-Token`).
    # Strongly recommended whenever `web.locality == 'remote'` or exposed via reverse proxy.
    auth_token: str | None = None
    # Require same-origin + `X-AmberIndex-Action: 1` header on mutating `/api/actions/*` POSTs.
    csrf_protect_actions: bool = True
    # When True, Web UI blocks all mutating `/api/actions/*` endpoints (pure read-only catalog UI).
    read_only_mode: bool = False


class NasVolumeConfig(BaseModel):
    """Additional read-only NAS share/disk volume registered for Universal Search."""

    name: str
    volume_id: str
    path: Path
    label: str = ""
    exclude_dirs: list[str] = Field(default_factory=list)
    default_pair_id: str = "ARC-001"


class BareosSyncConfig(BaseModel):
    """Strictly read-only Bareos PostgreSQL catalog sync & DiskPool batch understanding settings."""

    enabled: bool = False
    catalog_dsn: str | None = None
    tape_media_types: list[str] = Field(
        default_factory=lambda: ["LTO-9", "LTO-8", "LTO-7", "LTO-6", "LTO", "Tape"]
    )
    tape_pool_names: list[str] = Field(
        default_factory=lambda: ["TapePool", "OffsiteTape", "FullTape"]
    )
    # Map Bareos client name -> mount prefix stripped for fallback path matching
    client_path_prefixes: dict[str, str] = Field(default_factory=dict)
    # When True, SHA-256 files existing only on Bareos tapes (deleted from NAS) stay searchable
    index_offline_files: bool = True
    sync_batch_limit: int = Field(default=50_000, ge=1)
    # DiskPool batch `bextract` understanding (HARD-BLOCKED on tape media & Tier 0!)
    extract_device_name: str = "FileStorage"
    allowed_extract_media_types: list[str] = Field(default_factory=lambda: ["File"])
    extract_temp_root: Path = Path("/var/tmp/amberindex-extract")
    understand_min_privacy_tier: int = Field(default=2, ge=1, le=2)
    understand_max_file_size_mb: int = Field(default=500, ge=1)
    understand_batch_max_mb: int = Field(default=2048, ge=16)
    understand_batch_max_files: int = Field(default=500, ge=1)


class RemoteNasConfig(BaseModel):
    """Offsite / geo-redundant NAS target (e.g., China NAS via Tailscale + rclone/SHA256SUMS)."""

    volume_id: str = "CN-NAS"
    label: str = "Offsite China NAS"
    geo_zone: str = "offsite_cn"
    mode: Literal["verify_only", "rclone_push"] = "verify_only"
    rclone_remote: str = ""
    encrypted_transport: bool = True
    bwlimit: str | None = "4M"
    allow_tier0: bool = False
    rclone_config_file: Path | None = None


class MtlsConfig(BaseModel):
    """Zero-trust Mutual TLS (mTLS) settings for inter-node Control Plane <-> Archiver traffic."""

    enabled: bool = False
    pki_dir: Path = Path("/etc/amberindex/pki")
    ca_cert: Path = Path("/etc/amberindex/pki/ca.crt")
    server_cert: Path = Path("/etc/amberindex/pki/server.crt")
    server_key: Path = Path("/etc/amberindex/pki/server.key")
    crl_file: Path | None = Path("/etc/amberindex/pki/crl.pem")
    client_cert: Path | None = None
    client_key: Path | None = None
    node_api_host: str = "0.0.0.0"
    node_api_port: int = Field(default=8443, ge=1, le=65535)
    min_tls_version: Literal["TLSv1.2", "TLSv1.3"] = "TLSv1.3"
    # Optional: allow mTLS termination behind a trusted local reverse proxy (Caddy/Nginx/Envoy)
    trust_proxy_headers: bool = False
    trusted_proxies: list[str] = Field(default_factory=lambda: ["127.0.0.1", "::1"])
    proxy_cert_header: str = "x-ssl-client-cert"
    heartbeat_timeout_seconds: int = Field(default=180, ge=10)
    task_lock_seconds: int = Field(default=1800, ge=30)


class NodeAgentConfig(BaseModel):
    """Per-node identity & capability declaration for distributed Archiver nodes."""

    node_id: str = "archiver-01"
    display_name: str = "Primary Archiver Node"
    # HTTPS mTLS endpoint of the Core Control Plane (e.g. https://amber-core.lan:8443)
    control_plane_url: str = "https://127.0.0.1:8443"
    # Supported capabilities: tape_ltfs, optical_worm, hdd_offline, remote_push, restore,
    # watermark_evict, bareos_track1
    capabilities: list[str] = Field(default_factory=lambda: ["tape_ltfs", "restore"])
    geo_zone: str = "home"
    poll_interval_seconds: float = Field(default=10.0, gt=0)
    heartbeat_interval_seconds: float = Field(default=30.0, gt=0)
    request_timeout_seconds: float = Field(default=30.0, gt=0)

    @model_validator(mode="after")
    def _validate_control_plane_url(self) -> NodeAgentConfig:
        parsed = urlparse(self.control_plane_url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError(
                "node_agent.control_plane_url MUST use `https://` for mandatory mTLS transport, "
                f"got: {self.control_plane_url!r}"
            )
        return self


class AmberindexConfig(BaseModel):
    paths: PathsConfig = Field(default_factory=PathsConfig)
    database: DatabaseConfig = Field(default_factory=DatabaseConfig)
    meilisearch: MeilisearchConfig = Field(default_factory=MeilisearchConfig)
    tika: TikaConfig = Field(default_factory=TikaConfig)
    qwen4: Qwen4Config = Field(default_factory=Qwen4Config)
    ntfy: NtfyConfig = Field(default_factory=NtfyConfig)
    tape: TapeConfig = Field(default_factory=TapeConfig)
    watermark: WatermarkConfig = Field(default_factory=WatermarkConfig)
    worker: WorkerConfig = Field(default_factory=WorkerConfig)
    privacy: PrivacyRuntimeConfig = Field(default_factory=PrivacyRuntimeConfig)
    immich: ImmichConfig = Field(default_factory=ImmichConfig)
    bareos: BareosSyncConfig = Field(default_factory=BareosSyncConfig)
    nas_volumes: list[NasVolumeConfig] = Field(default_factory=list)
    remote_targets: list[RemoteNasConfig] = Field(default_factory=list)
    mtls: MtlsConfig = Field(default_factory=MtlsConfig)
    node_agent: NodeAgentConfig = Field(default_factory=NodeAgentConfig)
    web: WebConfig = Field(default_factory=WebConfig)

    @model_validator(mode="before")
    @classmethod
    def _support_ai_alias(cls, data: Any) -> Any:
        # Allow users to configure generic `ai:` section as an alias for `qwen4:`
        if isinstance(data, dict) and "ai" in data and "qwen4" not in data:
            copied = dict(data)
            copied["qwen4"] = copied.pop("ai")
            return copied
        return data

    @property
    def ai(self) -> Qwen4Config:
        """Generic OpenAI-compatible AI endpoint alias for `qwen4`."""
        return self.qwen4

    def iter_endpoints(self) -> tuple[EndpointDescriptor, ...]:
        """Enumerate all configured processors/endpoints uniformly for policy & UI reporting."""
        endpoints: list[EndpointDescriptor] = [
            EndpointDescriptor(
                key="exiftool",
                name="ExifTool",
                target="local subprocess",
                locality="local",
            ),
            EndpointDescriptor(
                key="proxy",
                name="Proxy Generator",
                target="local Pillow/FFmpeg",
                locality="local",
            ),
            EndpointDescriptor(
                key="tika",
                name="Apache Tika",
                target=self.tika.url,
                locality=self.tika.locality,
            ),
            EndpointDescriptor(
                key="qwen4",
                name="Qwen 4 AI / Embeddings",
                target=self.qwen4.base_url,
                locality=self.qwen4.locality,
                requires_tier2=True,
            ),
            EndpointDescriptor(
                key="meilisearch",
                name="Meilisearch",
                target=self.meilisearch.url,
                locality=self.meilisearch.locality,
            ),
            EndpointDescriptor(
                key="ntfy",
                name="ntfy Notifications",
                target=self.ntfy.url,
                locality=self.ntfy.locality,
                is_notification=True,
            ),
            EndpointDescriptor(
                key="web",
                name="Web UI",
                target=f"http://{self.web.host}:{self.web.port}",
                locality=self.web.locality,
            ),
        ]
        if self.immich.api_url:
            endpoints.append(
                EndpointDescriptor(
                    key="immich",
                    name="Immich API",
                    target=self.immich.api_url,
                    locality=self.immich.locality,
                )
            )
        return tuple(endpoints)

    @model_validator(mode="after")
    def _enforce_readonly_storage_separation(self) -> AmberindexConfig:
        from amberindex.storage_guard import assert_config_paths_disjoint

        assert_config_paths_disjoint(self)
        return self

    @field_validator("paths", mode="before")
    @classmethod
    def _default_empty_section(cls, value: Any) -> Any:
        return {} if value is None else value


def _apply_env_overrides(data: dict[str, Any], env: Mapping[str, str]) -> dict[str, Any]:
    """Apply AMBERINDEX_<SECTION>__<FIELD> overrides onto a mutable config dict."""
    merged: dict[str, Any] = {
        k: (dict(v) if isinstance(v, dict) else v) for k, v in data.items()
    }
    valid_sections = set(AmberindexConfig.model_fields.keys())

    # Convenience alias for policy file path
    if "AMBERINDEX_POLICY_FILE" in env and env["AMBERINDEX_POLICY_FILE"]:
        merged.setdefault("paths", {})
        merged["paths"]["policy_file"] = env["AMBERINDEX_POLICY_FILE"]

    prefix = "AMBERINDEX_"
    for key, raw_value in env.items():
        if not key.startswith(prefix) or "__" not in key:
            continue
        remainder = key[len(prefix) :]
        parts = [part.lower() for part in remainder.split("__") if part]
        if len(parts) != 2:
            continue
        section, field = parts
        if section not in valid_sections:
            continue
        merged.setdefault(section, {})
        if not isinstance(merged[section], dict):
            merged[section] = {}
        merged[section][field] = None if raw_value.lower() == "null" else raw_value
    return merged


def _resolve_config_path(
    config_path: str | Path | None,
    env: Mapping[str, str],
) -> Path | None:
    if config_path is not None:
        resolved = Path(config_path)
        if not resolved.exists():
            raise FileNotFoundError(f"AmberIndex config file not found: {resolved}")
        return resolved

    env_path = env.get("AMBERINDEX_CONFIG")
    if env_path:
        resolved = Path(env_path)
        if not resolved.exists():
            raise FileNotFoundError(
                f"AmberIndex config file from AMBERINDEX_CONFIG not found: {resolved}"
            )
        return resolved

    for candidate in DEFAULT_CONFIG_SEARCH_PATHS:
        if candidate.exists():
            return candidate
    return None


def load_config(
    config_path: str | Path | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> AmberindexConfig:
    """Load AmberIndex configuration from YAML plus environment overrides."""
    environ = os.environ if env is None else env
    resolved_path = _resolve_config_path(config_path, environ)

    raw_data: dict[str, Any] = {}
    if resolved_path is not None:
        loaded = yaml.safe_load(resolved_path.read_text(encoding="utf-8"))
        if loaded is not None:
            if not isinstance(loaded, dict):
                raise ValueError(
                    f"Config file {resolved_path} must contain a YAML mapping at top level."
                )
            raw_data = loaded

    merged = _apply_env_overrides(raw_data, environ)
    return AmberindexConfig.model_validate(merged)
