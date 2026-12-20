"""Internal ECDSA P-384 PKI CLI subcommands (`amberctl pki ...`)."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.table import Table

from amberindex.config import load_config
from amberindex.pki import (
    NodeRole,
    init_ca,
    inspect_cert,
    issue_node_cert,
    issue_server_cert,
    load_revoked_serials,
    revoke_cert,
)


def register_pki_cli(root_app: typer.Typer) -> typer.Typer:
    """Attach `amberctl pki` subcommands onto `root_app` and return the subapp."""
    from amberindex.cli import console

    pki_app = typer.Typer(
        help="Internal ECDSA P-384 PKI for zero-trust inter-node mTLS & PostgreSQL client certs."
    )

    @pki_app.command("init-ca")
    def pki_init_ca(
        pki_dir: Annotated[
            Path | None, typer.Option("--pki-dir", help="PKI directory (default from config)")
        ] = None,
        cn: Annotated[str, typer.Option("--cn", help="Root CA Common Name")] = "AmberIndex Root CA",
        days: Annotated[int, typer.Option("--days", help="CA validity in days")] = 3650,
        force: Annotated[bool, typer.Option("--force", help="Overwrite existing CA")] = False,
        config: Annotated[Path | None, typer.Option("--config")] = None,
    ) -> None:
        """Initialize an isolated ECDSA P-384 Root CA and initial signed CRL."""
        target_dir = pki_dir or load_config(config).mtls.pki_dir
        issued = init_ca(target_dir, common_name=cn, days=days, force=force)
        console.print(
            f"[green]Initialized AmberIndex Root CA[/green] in {target_dir}\n"
            f"  CA Cert:     {issued.cert_path}\n"
            f"  CA Key:      {issued.key_path} (chmod 0600)\n"
            f"  Fingerprint: {issued.fingerprint_sha256}\n"
            f"  Expires:     {issued.not_after.isoformat()}"
        )

    @pki_app.command("issue-server")
    def pki_issue_server(
        name: Annotated[str, typer.Option("--name", help="Server CN")] = "amber-core",
        san_dns: Annotated[
            list[str] | None, typer.Option("--san-dns", help="DNS SAN (repeatable)")
        ] = None,
        san_ip: Annotated[
            list[str] | None, typer.Option("--san-ip", help="IP SAN (repeatable)")
        ] = None,
        days: Annotated[int, typer.Option("--days")] = 365,
        out_prefix: Annotated[
            str, typer.Option("--out-prefix", help="Output filename prefix (e.g. server, postgres)")
        ] = "server",
        pki_dir: Annotated[Path | None, typer.Option("--pki-dir")] = None,
        config: Annotated[Path | None, typer.Option("--config")] = None,
    ) -> None:
        """Issue a TLS server certificate for the Core mTLS Control Plane (`:8443`) or Postgres."""
        target_dir = pki_dir or load_config(config).mtls.pki_dir
        issued = issue_server_cert(
            target_dir,
            common_name=name,
            san_dns=tuple(san_dns) if san_dns else ("localhost", name),
            san_ips=tuple(san_ip) if san_ip else ("127.0.0.1", "::1"),
            days=days,
            out_prefix=out_prefix,
        )
        console.print(
            f"[green]Issued server cert[/green] CN={issued.common_name}\n"
            f"  Cert:        {issued.cert_path}\n"
            f"  Key:         {issued.key_path} (chmod 0600)\n"
            f"  Fingerprint: {issued.fingerprint_sha256}"
        )

    @pki_app.command("issue-node")
    def pki_issue_node(
        node_id: Annotated[
            str, typer.Argument(help="Unique Archiver node_id, e.g. archiver-tape-01")
        ],
        role: Annotated[
            str, typer.Option("--role", help="Certificate role: archiver|connector|operator")
        ] = "archiver",
        days: Annotated[int, typer.Option("--days")] = 365,
        pki_dir: Annotated[Path | None, typer.Option("--pki-dir")] = None,
        out_dir: Annotated[Path | None, typer.Option("--out-dir")] = None,
        config: Annotated[Path | None, typer.Option("--config")] = None,
    ) -> None:
        """Issue a per-node mTLS client certificate (`CN=<node_id>`, `OU=role:<role>`)."""
        target_dir = pki_dir or load_config(config).mtls.pki_dir
        role_typed: NodeRole = role  # type: ignore[assignment]
        issued = issue_node_cert(
            target_dir,
            node_id=node_id,
            role=role_typed,
            days=days,
            out_dir=out_dir,
        )
        console.print(
            f"[green]Issued mTLS node cert[/green] CN={issued.common_name} (role={issued.role})\n"
            f"  Cert:        {issued.cert_path}\n"
            f"  Key:         {issued.key_path} (chmod 0600)\n"
            f"  Serial:      {issued.serial_hex}\n"
            f"  Fingerprint: {issued.fingerprint_sha256}"
        )

    @pki_app.command("revoke")
    def pki_revoke(
        cert: Annotated[
            Path | None, typer.Option("--cert", help="Path to node .crt to revoke")
        ] = None,
        serial: Annotated[str | None, typer.Option("--serial", help="Hex serial to revoke")] = None,
        pki_dir: Annotated[Path | None, typer.Option("--pki-dir")] = None,
        config: Annotated[Path | None, typer.Option("--config")] = None,
    ) -> None:
        """Revoke a certificate and update the CA-signed CRL (`crl.pem`)."""
        target_dir = pki_dir or load_config(config).mtls.pki_dir
        crl_path, serial_hex = revoke_cert(target_dir, serial_hex=serial, cert_path=cert)
        console.print(
            f"[yellow]Revoked certificate serial {serial_hex}[/yellow] — updated CRL at {crl_path}"
        )

    @pki_app.command("status")
    def pki_status(
        pki_dir: Annotated[Path | None, typer.Option("--pki-dir")] = None,
        config: Annotated[Path | None, typer.Option("--config")] = None,
    ) -> None:
        """Inspect CA, server cert, issued node certs, and CRL revocation count."""
        target_dir = pki_dir or load_config(config).mtls.pki_dir
        if not target_dir.is_dir():
            console.print(f"[yellow]PKI directory does not exist:[/yellow] {target_dir}")
            raise typer.Exit(code=1)

        crl_path = target_dir / "crl.pem"
        ca_path = target_dir / "ca.crt"
        revoked = load_revoked_serials(
            crl_path, ca_cert_path=ca_path if ca_path.is_file() else None
        )
        tbl = Table(title=f"AmberIndex PKI ({target_dir}) · {len(revoked)} revoked")
        tbl.add_column("File", overflow="fold")
        tbl.add_column("CN", no_wrap=True)
        tbl.add_column("Role")
        tbl.add_column("Serial")
        tbl.add_column("Days Left", justify="right")
        tbl.add_column("Status")

        for crt in sorted(target_dir.rglob("*.crt")):
            info = inspect_cert(crt)
            is_rev = int(info.serial_hex, 16) in revoked
            st = (
                "[red]REVOKED[/red]"
                if is_rev
                else (
                    "[red]EXPIRED[/red]" if info.days_remaining <= 0 else "[green]VALID[/green]"
                )
            )
            tbl.add_row(
                str(crt.relative_to(target_dir)),
                info.common_name,
                info.role or ("CA" if info.is_ca else "-"),
                info.serial_hex[:16],
                f"{info.days_remaining:.1f}",
                st,
            )
        console.print(tbl)

    root_app.add_typer(pki_app, name="pki")
    return pki_app
