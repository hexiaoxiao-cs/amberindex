"""Zero-trust Mutual TLS (mTLS) transport, Uvicorn peer-cert extractor & FastAPI verification.

Provides:
- `build_server_ssl_context`: TLS 1.3 (or 1.2+) `CERT_REQUIRED` server SSLContext + CRL check
- `build_client_ssl_context`: strict CA-verified client SSLContext presenting node cert/key
- `MtlsH11Protocol`: Uvicorn H11 protocol subclass injecting verified socket peer DER certificate
  into ASGI `scope["extensions"]["tls"]["client_cert_der"]`
- `extract_request_mtls_identity`: validates peer cert signature, validity window, CLIENT_AUTH EKU,
  CRL revocation, and returns authenticated `MtlsIdentity`
"""

from __future__ import annotations

import asyncio
import inspect
import ssl
import threading
from collections.abc import Collection
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID
from fastapi import Request
from uvicorn.protocols.http.h11_impl import H11Protocol

from amberindex.config import MtlsConfig
from amberindex.pki import (
    assert_private_key_permissions,
    cert_fingerprint_sha256,
    extract_cert_cn,
    extract_cert_role,
    load_revoked_serials,
    verify_cert_signed_by_ca,
)


class MtlsAuthError(PermissionError):
    """Raised when a client fails mTLS certificate presentation, trust, role, or CRL checks."""

    def __init__(self, detail: str, *, status_code: int = 401) -> None:
        super().__init__(detail)
        self.detail = detail
        self.status_code = status_code


@dataclass(frozen=True, slots=True)
class MtlsIdentity:
    """Verified cryptographic identity extracted from a peer mTLS client certificate."""

    node_id: str
    role: str
    fingerprint_sha256: str
    serial_hex: str
    subject: str
    not_after: datetime
    tls_version: str = "TLSv1.3"


def _resolve_min_tls(version: str) -> ssl.TLSVersion:
    if version == "TLSv1.3":
        return ssl.TLSVersion.TLSv1_3
    return ssl.TLSVersion.TLSv1_2


def build_server_ssl_context(mtls_cfg: MtlsConfig) -> ssl.SSLContext:
    """Build a hardened server SSLContext requiring CA-signed client certificates."""
    if not mtls_cfg.ca_cert.is_file():
        raise FileNotFoundError(f"mTLS CA certificate not found: {mtls_cfg.ca_cert}")
    if not mtls_cfg.server_cert.is_file():
        raise FileNotFoundError(f"mTLS server certificate not found: {mtls_cfg.server_cert}")
    assert_private_key_permissions(mtls_cfg.server_key)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = _resolve_min_tls(mtls_cfg.min_tls_version)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_cert_chain(certfile=str(mtls_cfg.server_cert), keyfile=str(mtls_cfg.server_key))
    ctx.load_verify_locations(cafile=str(mtls_cfg.ca_cert))

    if mtls_cfg.crl_file is not None:
        if not mtls_cfg.crl_file.is_file():
            raise FileNotFoundError(
                f"Configured mTLS CRL file not found (fail-closed): {mtls_cfg.crl_file}"
            )
        ctx.load_verify_locations(cafile=str(mtls_cfg.crl_file))
        ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF

    return ctx


def build_client_ssl_context(
    *,
    ca_cert: str | Path,
    client_cert: str | Path,
    client_key: str | Path,
    min_tls_version: str = "TLSv1.3",
) -> ssl.SSLContext:
    """Build a hardened client SSLContext verifying server against CA and presenting node cert."""
    ca_path = Path(ca_cert)
    cert_path = Path(client_cert)
    key_path = Path(client_key)
    if not ca_path.is_file():
        raise FileNotFoundError(f"mTLS CA certificate not found: {ca_path}")
    if not cert_path.is_file():
        raise FileNotFoundError(f"mTLS client certificate not found: {cert_path}")
    assert_private_key_permissions(key_path)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = _resolve_min_tls(min_tls_version)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(ca_path))
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return ctx


class MtlsH11Protocol(H11Protocol):
    """Uvicorn H11 protocol subclass injecting verified peer cert into ASGI `extensions.tls`."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._peer_cert_der: bytes | None = None
        self._tls_version: str = ""
        orig_app = self.app

        async def _inject_tls_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            if self._peer_cert_der is not None:
                exts = scope.setdefault("extensions", {})
                exts["tls"] = {
                    "client_cert_der": self._peer_cert_der,
                    "tls_version": self._tls_version,
                }
            await orig_app(scope, receive, send)

        self.app = _inject_tls_app  # type: ignore[assignment]

    def connection_made(self, transport: asyncio.Transport) -> None:  # type: ignore[override]
        super().connection_made(transport)
        ssl_obj = transport.get_extra_info("ssl_object")
        if ssl_obj is not None:
            der = ssl_obj.getpeercert(binary_form=True)
            if isinstance(der, bytes) and der:
                self._peer_cert_der = der
            ver = ssl_obj.version()
            if isinstance(ver, str):
                self._tls_version = ver


# mtime/size/inode-keyed process caches so hot mTLS RPCs avoid re-parsing CA & CRL files on disk
# while still picking up CRL revocations immediately upon file modification or atomic replacement.
_CERT_CACHE_LOCK = threading.Lock()
_CA_CERT_CACHE: dict[Path, tuple[tuple[int, int, int], x509.Certificate]] = {}
_CRL_CACHE: dict[
    tuple[Path, Path | None],
    tuple[tuple[int, int, int], tuple[int, int, int] | None, frozenset[int]],
] = {}


def _stat_sig(path: Path) -> tuple[int, int, int]:
    st = path.stat()
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def _load_cached_ca_cert(ca_cert_path: Path) -> x509.Certificate:
    sig = _stat_sig(ca_cert_path)
    with _CERT_CACHE_LOCK:
        cached = _CA_CERT_CACHE.get(ca_cert_path)
        if cached is not None and cached[0] == sig:
            return cached[1]
    cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    with _CERT_CACHE_LOCK:
        _CA_CERT_CACHE[ca_cert_path] = (sig, cert)
    return cert


def _load_cached_revoked_serials(
    crl_path: Path, ca_cert_path: Path | None
) -> frozenset[int]:
    crl_sig = _stat_sig(crl_path)
    ca_sig = (
        _stat_sig(ca_cert_path)
        if ca_cert_path is not None and ca_cert_path.is_file()
        else None
    )
    key = (crl_path, ca_cert_path)
    with _CERT_CACHE_LOCK:
        cached = _CRL_CACHE.get(key)
        if cached is not None and cached[0] == crl_sig and cached[1] == ca_sig:
            return cached[2]
    revoked = frozenset(load_revoked_serials(crl_path, ca_cert_path=ca_cert_path))
    with _CERT_CACHE_LOCK:
        _CRL_CACHE[key] = (crl_sig, ca_sig, revoked)
    return revoked


def clear_mtls_caches() -> None:
    """Clear in-process CA and CRL caches (useful in tests or forced reload)."""
    with _CERT_CACHE_LOCK:
        _CA_CERT_CACHE.clear()
        _CRL_CACHE.clear()


def verify_peer_certificate(
    cert: x509.Certificate,
    *,
    ca_cert_path: Path | None = None,
    crl_path: Path | None = None,
    allowed_roles: Collection[str] | None = None,
    tls_version: str = "TLSv1.3",
) -> MtlsIdentity:
    """Validate an X.509 peer leaf certificate and extract its cryptographic `MtlsIdentity`."""
    now = datetime.now(UTC)
    if now < cert.not_valid_before_utc:
        raise MtlsAuthError("Client certificate is not yet valid.", status_code=401)
    if now > cert.not_valid_after_utc:
        raise MtlsAuthError("Client certificate has expired.", status_code=401)

    # Require CLIENT_AUTH ExtendedKeyUsage (reject server certs or CA certs presented as clients)
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        if bc.ca:
            raise MtlsAuthError("CA certificate cannot authenticate as a client.", status_code=403)
    except x509.ExtensionNotFound:
        pass

    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
            raise MtlsAuthError(
                "Client certificate lacks required CLIENT_AUTH ExtendedKeyUsage.",
                status_code=403,
            )
    except x509.ExtensionNotFound as exc:
        raise MtlsAuthError(
            "Client certificate missing ExtendedKeyUsage extension.", status_code=403
        ) from exc

    if ca_cert_path is not None:
        if not ca_cert_path.is_file():
            raise MtlsAuthError("Server CA certificate unavailable.", status_code=500)
        ca_cert = _load_cached_ca_cert(ca_cert_path)
        try:
            verify_cert_signed_by_ca(cert, ca_cert)
        except Exception as exc:
            raise MtlsAuthError(
                f"Client certificate is not trusted by AmberIndex CA: {type(exc).__name__}",
                status_code=401,
            ) from exc

    if crl_path is not None:
        if not crl_path.is_file():
            raise MtlsAuthError(
                f"Configured mTLS CRL unavailable (fail-closed): {crl_path}",
                status_code=503,
            )
        revoked = _load_cached_revoked_serials(crl_path, ca_cert_path=ca_cert_path)
        if cert.serial_number in revoked:
            raise MtlsAuthError(
                f"Client certificate serial {cert.serial_number:x} has been revoked.",
                status_code=403,
            )

    try:
        node_id = extract_cert_cn(cert)
    except ValueError as exc:
        raise MtlsAuthError(str(exc), status_code=403) from exc

    role = extract_cert_role(cert) or ""
    if allowed_roles is not None and role not in allowed_roles:
        raise MtlsAuthError(
            f"Client cert role {role!r} is not authorized (expected {sorted(allowed_roles)})",
            status_code=403,
        )

    return MtlsIdentity(
        node_id=node_id,
        role=role,
        fingerprint_sha256=cert_fingerprint_sha256(cert),
        serial_hex=format(cert.serial_number, "x"),
        subject=cert.subject.rfc4514_string(),
        not_after=cert.not_valid_after_utc,
        tls_version=tls_version,
    )


def extract_request_mtls_identity(
    request: Request,
    mtls_cfg: MtlsConfig,
    *,
    allowed_roles: Collection[str] | None = ("archiver", "operator"),
) -> MtlsIdentity:
    """Extract & verify the peer mTLS client certificate from an incoming FastAPI request."""
    tls_ext = (request.scope.get("extensions") or {}).get("tls") or {}
    der = tls_ext.get("client_cert_der")
    tls_ver = str(tls_ext.get("tls_version") or "TLSv1.3")

    cert: x509.Certificate | None = None
    if isinstance(der, (bytes, bytearray)) and der:
        try:
            cert = x509.load_der_x509_certificate(bytes(der))
        except Exception as exc:
            raise MtlsAuthError(
                f"Malformed DER client certificate on TLS socket: {type(exc).__name__}",
                status_code=401,
            ) from exc
    elif mtls_cfg.trust_proxy_headers:
        peer_ip = request.client.host if request.client else ""
        if peer_ip not in set(mtls_cfg.trusted_proxies):
            raise MtlsAuthError(
                f"Untrusted proxy source {peer_ip!r} attempted forwarded mTLS header.",
                status_code=403,
            )
        # Read ONLY the single explicitly configured trusted proxy header (no fallback header)
        raw_pem_hdr = (request.headers.get(mtls_cfg.proxy_cert_header) or "").strip()
        if raw_pem_hdr:
            pem_text = unquote(raw_pem_hdr)
            if "BEGIN CERTIFICATE" not in pem_text:
                pem_text = f"-----BEGIN CERTIFICATE-----\n{pem_text}\n-----END CERTIFICATE-----\n"
            try:
                cert = x509.load_pem_x509_certificate(pem_text.encode("utf-8"))
            except Exception as exc:
                raise MtlsAuthError(
                    f"Malformed proxy-forwarded client cert: {type(exc).__name__}",
                    status_code=401,
                ) from exc

    if cert is None:
        raise MtlsAuthError(
            "Mutual TLS client certificate is required on the Control Plane API.",
            status_code=401,
        )

    return verify_peer_certificate(
        cert,
        ca_cert_path=mtls_cfg.ca_cert,
        crl_path=mtls_cfg.crl_file,
        allowed_roles=allowed_roles,
        tls_version=tls_ver,
    )


def build_mtls_uvicorn_config(
    app: Any,
    mtls_cfg: MtlsConfig,
    *,
    host: str | None = None,
    port: int | None = None,
    log_level: str = "info",
) -> Any:
    """Create a `uvicorn.Config` configured with `MtlsH11Protocol` + strict `CERT_REQUIRED` SSL."""
    import uvicorn

    bind_host = host or mtls_cfg.node_api_host
    bind_port = port if port is not None else mtls_cfg.node_api_port
    ssl_ctx = build_server_ssl_context(mtls_cfg)

    sig = inspect.signature(uvicorn.Config.__init__)
    if "ssl_context_factory" in sig.parameters:
        return uvicorn.Config(
            app=app,
            host=bind_host,
            port=bind_port,
            http=MtlsH11Protocol,
            ssl_context_factory=lambda _cfg, _default: ssl_ctx,
            log_level=log_level,
        )
    # Fallback for older Uvicorn versions without `ssl_context_factory`
    cfg = uvicorn.Config(
        app=app,
        host=bind_host,
        port=bind_port,
        http=MtlsH11Protocol,
        log_level=log_level,
    )
    cfg.load()
    cfg.ssl = ssl_ctx
    return cfg


__all__ = [
    "MtlsAuthError",
    "MtlsH11Protocol",
    "MtlsIdentity",
    "build_client_ssl_context",
    "build_mtls_uvicorn_config",
    "build_server_ssl_context",
    "clear_mtls_caches",
    "extract_request_mtls_identity",
    "verify_peer_certificate",
]
