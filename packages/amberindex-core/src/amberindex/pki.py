"""Built-in Zero-Trust ECDSA P-384 Internal PKI for AmberIndex Multi-Node mTLS.

Generates and manages:
- Isolated Root CA (`ca.crt`, `ca.key` mode `0600`, `crl.pem`)
- Control Plane TLS server certificates (`server.crt`, `server.key` mode `0600`) with SANs
- Per-Archiver-Node mTLS client certificates (`nodes/<node_id>.crt`, `.key` mode `0600`)
  encoding `CN=<node_id>` and `OU=role:<role>` with strict `CLIENT_AUTH` EKU
- Signed X.509 Certificate Revocation Lists (`crl.pem`) for immediate node/cert revocation

The exact same CA and node client certificates also work natively with PostgreSQL 17 mTLS
(`sslmode=verify-full`, `pg_hba.conf hostssl ... cert`).
"""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

NodeRole = Literal["archiver", "connector", "operator"]

_SAFE_NODE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}$")
_VALID_ROLES: frozenset[str] = frozenset({"archiver", "connector", "operator"})


@dataclass(frozen=True, slots=True)
class CertInfo:
    """Parsed summary of an X.509 certificate."""

    subject: str
    common_name: str
    role: str | None
    serial_hex: str
    fingerprint_sha256: str
    not_before: datetime
    not_after: datetime
    is_ca: bool
    sans: tuple[str, ...]
    days_remaining: float


@dataclass(frozen=True, slots=True)
class IssuedCertificate:
    """Paths and cryptographic metadata for a newly issued certificate & private key."""

    cert_path: Path
    key_path: Path
    ca_cert_path: Path
    common_name: str
    role: str | None
    serial_hex: str
    fingerprint_sha256: str
    not_after: datetime


def validate_node_id(node_id: str) -> str:
    cleaned = node_id.strip()
    if not _SAFE_NODE_ID_RE.match(cleaned):
        raise ValueError(
            f"Invalid node_id {node_id!r}: must match ^[a-z0-9][a-z0-9._-]{{1,62}}$."
        )
    return cleaned


def assert_private_key_permissions(key_path: Path) -> None:
    """Reject missing private keys or keys readable by group/others (`chmod 0600` required)."""
    if not key_path.is_file():
        raise FileNotFoundError(f"Private key file not found: {key_path}")
    mode = key_path.stat().st_mode & 0o777
    if mode & 0o077:
        raise PermissionError(
            f"Private key {key_path} has overly broad permissions ({oct(mode)}); "
            "run `chmod 0600` before using it for mTLS."
        )


def _write_private_key_0600(key_path: Path, pem_bytes: bytes) -> None:
    """Create private key file atomically with strict `0600` permissions from birth."""
    key_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = key_path.with_suffix(key_path.suffix + ".tmp")
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, pem_bytes)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, key_path)
    os.chmod(key_path, 0o600)


def _write_public_file_0644(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    tmp_path.write_bytes(content)
    os.chmod(tmp_path, 0o644)
    os.replace(tmp_path, path)


def cert_fingerprint_sha256(cert: x509.Certificate) -> str:
    """Return lowercase 64-char SHA-256 fingerprint of an X.509 certificate."""
    return cert.fingerprint(hashes.SHA256()).hex()


def extract_cert_role(cert: x509.Certificate) -> str | None:
    """Extract `role:<name>` from certificate OrganizationalUnit attributes."""
    for attr in cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME):
        val = str(attr.value).strip()
        if val.startswith("role:"):
            return val[5:]
    return None


def extract_cert_cn(cert: x509.Certificate) -> str:
    attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not attrs:
        raise ValueError("Certificate is missing CommonName (CN) attribute.")
    return str(attrs[0].value).strip()


def inspect_cert(cert_path: str | Path) -> CertInfo:
    """Parse an X.509 PEM certificate and return structured inspection metadata."""
    cert = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
    now = datetime.now(UTC)
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        is_ca = bool(bc.ca)
    except x509.ExtensionNotFound:
        is_ca = False

    sans: list[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        for name in san_ext:
            if isinstance(name, x509.DNSName):
                sans.append(f"DNS:{name.value}")
            elif isinstance(name, x509.IPAddress):
                sans.append(f"IP:{name.value}")
            else:
                sans.append(str(name.value))
    except x509.ExtensionNotFound:
        pass

    remaining = (cert.not_valid_after_utc - now).total_seconds() / 86400.0
    return CertInfo(
        subject=cert.subject.rfc4514_string(),
        common_name=extract_cert_cn(cert),
        role=extract_cert_role(cert),
        serial_hex=format(cert.serial_number, "x"),
        fingerprint_sha256=cert_fingerprint_sha256(cert),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        is_ca=is_ca,
        sans=tuple(sans),
        days_remaining=round(remaining, 2),
    )


def _load_ca(pki_dir: Path) -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    ca_cert_path = pki_dir / "ca.crt"
    ca_key_path = pki_dir / "ca.key"
    if not ca_cert_path.is_file():
        raise FileNotFoundError(
            f"CA certificate not found at {ca_cert_path}. Run `amberctl pki init-ca` first."
        )
    assert_private_key_permissions(ca_key_path)
    ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
    if not isinstance(ca_key, ec.EllipticCurvePrivateKey):
        raise TypeError(f"Expected EC private key for AmberIndex CA, got {type(ca_key).__name__}")
    return ca_cert, ca_key


def _write_crl(
    pki_dir: Path,
    ca_cert: x509.Certificate,
    ca_key: ec.EllipticCurvePrivateKey,
    revoked_entries: Sequence[tuple[int, datetime]],
    *,
    validity_days: int = 3650,
) -> Path:
    now = datetime.now(UTC)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now - timedelta(minutes=1))
        .next_update(now + timedelta(days=validity_days))
    )
    for serial, revoked_at in revoked_entries:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(revoked_at)
            .build()
        )
    crl = builder.sign(private_key=ca_key, algorithm=hashes.SHA384())
    crl_path = pki_dir / "crl.pem"
    _write_public_file_0644(crl_path, crl.public_bytes(serialization.Encoding.PEM))
    return crl_path


def init_ca(
    pki_dir: str | Path,
    *,
    common_name: str = "AmberIndex Root CA",
    days: int = 3650,
    force: bool = False,
) -> IssuedCertificate:
    """Initialize an isolated ECDSA P-384 Root CA + initial signed CRL."""
    root = Path(pki_dir)
    ca_cert_path = root / "ca.crt"
    ca_key_path = root / "ca.key"
    if (ca_cert_path.exists() or ca_key_path.exists()) and not force:
        raise FileExistsError(
            f"CA already exists in {root}. Pass `force=True` only if rotating the entire PKI."
        )

    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o750)

    now = datetime.now(UTC)
    ca_key = ec.generate_private_key(ec.SECP384R1())
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AmberIndex"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA384())
    )

    _write_private_key_0600(
        ca_key_path,
        ca_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )
    _write_public_file_0644(ca_cert_path, ca_cert.public_bytes(serialization.Encoding.PEM))
    _write_crl(root, ca_cert, ca_key, [])

    return IssuedCertificate(
        cert_path=ca_cert_path,
        key_path=ca_key_path,
        ca_cert_path=ca_cert_path,
        common_name=common_name,
        role=None,
        serial_hex=format(ca_cert.serial_number, "x"),
        fingerprint_sha256=cert_fingerprint_sha256(ca_cert),
        not_after=ca_cert.not_valid_after_utc,
    )


def issue_server_cert(
    pki_dir: str | Path,
    *,
    common_name: str = "amber-core",
    san_dns: Sequence[str] = ("localhost",),
    san_ips: Sequence[str] = ("127.0.0.1", "::1"),
    days: int = 365,
    out_prefix: str = "server",
) -> IssuedCertificate:
    """Issue a TLS server certificate signed by the AmberIndex Root CA."""
    root = Path(pki_dir)
    ca_cert, ca_key = _load_ca(root)

    now = datetime.now(UTC)
    key = ec.generate_private_key(ec.SECP384R1())
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AmberIndex"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "role:control-plane"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )

    san_entries: list[x509.GeneralName] = []
    seen_dns: set[str] = set()
    for d in san_dns:
        cleaned = d.strip()
        if cleaned and cleaned not in seen_dns:
            seen_dns.add(cleaned)
            san_entries.append(x509.DNSName(cleaned))
    seen_ip: set[str] = set()
    for ip_str in san_ips:
        cleaned = ip_str.strip()
        if cleaned and cleaned not in seen_ip:
            seen_ip.add(cleaned)
            san_entries.append(x509.IPAddress(ipaddress.ip_address(cleaned)))
    if not san_entries:
        raise ValueError("At least one SAN DNS name or IP address is required for a server cert.")

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA384())
    )

    cert_path = root / f"{out_prefix}.crt"
    key_path = root / f"{out_prefix}.key"
    _write_private_key_0600(
        key_path,
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )
    _write_public_file_0644(cert_path, cert.public_bytes(serialization.Encoding.PEM))

    return IssuedCertificate(
        cert_path=cert_path,
        key_path=key_path,
        ca_cert_path=root / "ca.crt",
        common_name=common_name,
        role="control-plane",
        serial_hex=format(cert.serial_number, "x"),
        fingerprint_sha256=cert_fingerprint_sha256(cert),
        not_after=cert.not_valid_after_utc,
    )


def issue_node_cert(
    pki_dir: str | Path,
    *,
    node_id: str,
    role: NodeRole = "archiver",
    days: int = 365,
    out_dir: str | Path | None = None,
) -> IssuedCertificate:
    """Issue a per-node mTLS client certificate (`CN=<node_id>`, `OU=role:<role>`)."""
    safe_id = validate_node_id(node_id)
    if role not in _VALID_ROLES:
        raise ValueError(f"Unsupported node role {role!r}; expected one of {sorted(_VALID_ROLES)}")

    root = Path(pki_dir)
    ca_cert, ca_key = _load_ca(root)

    now = datetime.now(UTC)
    key = ec.generate_private_key(ec.SECP384R1())
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AmberIndex"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, f"role:{role}"),
            x509.NameAttribute(NameOID.COMMON_NAME, safe_id),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA384())
    )

    target_dir = Path(out_dir) if out_dir is not None else (root / "nodes")
    target_dir.mkdir(parents=True, exist_ok=True)
    cert_path = target_dir / f"{safe_id}.crt"
    key_path = target_dir / f"{safe_id}.key"
    _write_private_key_0600(
        key_path,
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )
    _write_public_file_0644(cert_path, cert.public_bytes(serialization.Encoding.PEM))

    return IssuedCertificate(
        cert_path=cert_path,
        key_path=key_path,
        ca_cert_path=root / "ca.crt",
        common_name=safe_id,
        role=role,
        serial_hex=format(cert.serial_number, "x"),
        fingerprint_sha256=cert_fingerprint_sha256(cert),
        not_after=cert.not_valid_after_utc,
    )


def revoke_cert(
    pki_dir: str | Path,
    *,
    serial_hex: str | None = None,
    cert_path: str | Path | None = None,
) -> tuple[Path, str]:
    """Revoke a certificate by serial hex or cert path and regenerate CA-signed `crl.pem`."""
    if serial_hex is None and cert_path is None:
        raise ValueError("Provide either `serial_hex` or `cert_path` to revoke.")
    if cert_path is not None:
        leaf = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
        target_serial = leaf.serial_number
    else:
        assert serial_hex is not None
        target_serial = int(serial_hex.strip().removeprefix("0x"), 16)

    root = Path(pki_dir)
    ca_cert, ca_key = _load_ca(root)
    existing: dict[int, datetime] = {}
    crl_path = root / "crl.pem"
    if crl_path.is_file():
        old_crl = x509.load_pem_x509_crl(crl_path.read_bytes())
        for rev in old_crl:
            existing[rev.serial_number] = rev.revocation_date_utc

    existing[target_serial] = datetime.now(UTC)
    new_crl_path = _write_crl(root, ca_cert, ca_key, list(existing.items()))
    return new_crl_path, format(target_serial, "x")


def load_revoked_serials(
    crl_path: str | Path,
    *,
    ca_cert_path: str | Path | None = None,
) -> set[int]:
    """Load revoked serials from `crl.pem`, verifying CA signature when `ca_cert_path` is set."""
    p = Path(crl_path)
    if not p.is_file():
        return set()
    crl = x509.load_pem_x509_crl(p.read_bytes())
    if ca_cert_path is not None:
        ca_cert = x509.load_pem_x509_certificate(Path(ca_cert_path).read_bytes())
        if not crl.is_signature_valid(ca_cert.public_key()):
            raise ValueError(f"CRL signature invalid against CA {ca_cert_path}")
    return {rev.serial_number for rev in crl}


def verify_cert_signed_by_ca(cert: x509.Certificate, ca_cert: x509.Certificate) -> None:
    """Cryptographically verify `cert` was issued and signed by `ca_cert`."""
    if cert.issuer != ca_cert.subject:
        raise ValueError("Certificate issuer does not match AmberIndex Root CA subject.")
    cert.verify_directly_issued_by(ca_cert)


__all__ = [
    "CertInfo",
    "IssuedCertificate",
    "NodeRole",
    "assert_private_key_permissions",
    "cert_fingerprint_sha256",
    "extract_cert_cn",
    "extract_cert_role",
    "init_ca",
    "inspect_cert",
    "issue_node_cert",
    "issue_server_cert",
    "load_revoked_serials",
    "revoke_cert",
    "validate_node_id",
    "verify_cert_signed_by_ca",
]
