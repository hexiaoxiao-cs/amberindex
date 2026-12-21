# Proxmox Native Deployment Guide (Archiver VM + Zero-Trust mTLS + Bareos Coexistence)

This guide covers deploying the **Hardware Archiver Plane** (`amberindex-archiver` + optional
`amberindex-connectors` for Bareos DiskPool understanding) natively on a **Proxmox Backup/Archiver
VM** (Ubuntu 24.04/25.04 or Debian 12 with SAS HBA passthrough) talking to your **Read-Only Search
Core LXC** over **Zero-Trust TLS 1.3 mTLS**—with zero shared DB passwords and zero inbound ports on
the Archiver VM.

For deploying the Read-Only Search Core LXC itself, see [deploy/lxc/README.md](lxc/README.md).

---

## 1. Architecture Split & Node Isolation

| Host | Packages Installed | Role & Access |
| --- | --- | --- |
| **Core Search LXC** (`<core-host>`, e.g. `10.0.0.10`) | `amberindex-core` + `amberindex-connectors` *(NO `amberindex-archiver`!)* | PostgreSQL 17 (`pgvector`, TLS 1.3 mTLS `:5432`), Meilisearch, Tika, `ntfy`, Presidio, Stage 1/2/3 workers, Web UI (`:8080`), mTLS Node Control Plane (`:8443`). |
| **Archiver VM** (`<archiver-host>`, e.g. `10.0.0.20`) | `amberindex-core` + `amberindex-connectors` + `amberindex-archiver` | Owns physical LTO-9 drive (`/dev/sg2`, `/dev/nst0`), `stenc` AES-256 encryption, `ltfs`/`mkltfs`, Bareos DiskPool + `bextract`, staging & cold targets, and outbound-only `amberindex-archiver-agent.service`. |

---

## 2. Archiver VM Prerequisites (HPE LTO-9, `stenc`, Upstream LTFS)

Install base SCSI, encryption, compression, and media dependencies:

```bash
sudo apt-get update
sudo apt-get install -y \
  sg3-utils mt-st lsscsi stenc zstd fuse3 libfuse3-dev \
  build-essential autoconf automake libtool pkg-config uuid-dev \
  libicu-dev libxml2-dev libsnmp-dev \
  exiftool ffmpeg python3-pip git curl
```

Confirm your HPE LTO-9 drive is visible via SAS HBA passthrough:

```bash
lsscsi -g
# Example output:
# [6:0:0:0]  tape  HPE  Ultrium 9-SCSI  M571  /dev/st0  /dev/sg2
```

### Build Upstream `LinearTapeFileSystem/ltfs` with Native HPE LTO-9 Support

Ubuntu/Debian repositories often ship older or missing `ltfs` packages lacking `Ultrium 9-SCSI`
tables. Build upstream `LinearTapeFileSystem/ltfs` cleanly from source (remember `--recursive` for
its ICU/vendored submodules!):

```bash
git clone --recursive https://github.com/LinearTapeFileSystem/ltfs.git /usr/local/src/ltfs
cd /usr/local/src/ltfs
./autogen.sh
./configure --prefix=/usr/local
make -j"$(nproc)"
sudo make install
sudo ldconfig
ltfs --version
mkltfs --version
```

### Generate an Independent LTO-9 AES-256 Hardware Key (`stenc`)

> **CRITICAL:** Back up `/etc/stenc/lto9.key` offline (printed paper/QR code + offline password
> vault). **Never** store this key on the tapes it encrypts or inside the Git repo.

```bash
sudo mkdir -p /etc/stenc
sudo stenc -g 256 -k /etc/stenc/lto9.key -kd "AMBERINDEX-LTO9-2026"
sudo chmod 0400 /etc/stenc/lto9.key
sudo chown root:root /etc/stenc/lto9.key
```

---

## 3. Install AmberIndex on the Archiver VM

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
sudo mkdir -p /opt/amberindex /etc/amberindex/pki /mnt/ltfs /mnt/tape_staging /var/run/amberindex
sudo git clone https://github.com/hexiaoxiao-cs/amberindex.git /opt/amberindex
cd /opt/amberindex
sudo uv sync --no-dev --package amberindex-core --package amberindex-connectors --package amberindex-archiver

sudo cp deploy/config/amberindex.example.yaml /etc/amberindex/amberindex.yaml
sudo cp deploy/config/policy.example.yaml /etc/amberindex/policy.yaml
```

---

## 4. Zero-Trust PKI, mTLS Control Plane (`:8443`) & PostgreSQL 17 mTLS (`:5432`)

### 4.1 Issue Certificates on the Core Search LXC (`<core-host>`)

```bash
# 1. Initialize ECDSA P-384 CA (once)
sudo -u amberindex /opt/amberindex/.venv/bin/amberctl pki init-ca --pki-dir /etc/amberindex/pki

# 2. Issue Control Plane server cert (:8443) and PostgreSQL 17 TLS server cert (:5432)
sudo -u amberindex /opt/amberindex/.venv/bin/amberctl pki issue-server \
  --name amber-core --san-dns amber-core.lan --san-ip 10.0.0.10
sudo -u amberindex /opt/amberindex/.venv/bin/amberctl pki issue-server \
  --name amber-pg --san-ip 10.0.0.10 --out-prefix pg-server

# 3. Issue per-node client cert for the Archiver VM (CN MUST match node_agent.node_id)
sudo -u amberindex /opt/amberindex/.venv/bin/amberctl pki issue-node \
  archiver-lto9-01 --role archiver
```

### 4.2 Enable Native PostgreSQL 17 TLS 1.3 `cert map` on the Core LXC

Copy `ca.crt`, `pg-server.crt`, and `pg-server.key` (`0600`, owned by `postgres:postgres`) into
`/etc/postgresql/17/main/`, set `ssl = on`, `ssl_min_protocol_version = 'TLSv1.3'`,
`ssl_ca_file`, `ssl_cert_file`, `ssl_key_file`, and configure `pg_ident.conf` + `pg_hba.conf`
using [deploy/postgres/pg_hba.mtls.conf](postgres/pg_hba.mtls.conf):

```text
# /etc/postgresql/17/main/pg_ident.conf
amberindex_nodes  /^archiver-[a-z0-9-]+$/  amberindex

# /etc/postgresql/17/main/pg_hba.conf
hostssl  amberindex  amberindex  10.0.0.20/32  cert map=amberindex_nodes
```

Reload PostgreSQL (`systemctl reload postgresql`) and enable `amberindex-node-api.service` (`:8443`).

### 4.3 Distribute Node Credentials to the Archiver VM (`<archiver-host>`)

Copy **only** `ca.crt`, `archiver-lto9-01.crt`, and `archiver-lto9-01.key` (`chmod 0600`) to
`/etc/amberindex/pki/` on the Archiver VM—**never** copy `ca.key`. Configure
`/etc/amberindex/amberindex.yaml` on the Archiver VM:

```yaml
database:
  dsn: postgresql://amberindex@10.0.0.10:5432/amberindex
  ssl_mode: verify-full
  ssl_root_cert: /etc/amberindex/pki/ca.crt
  ssl_cert: /etc/amberindex/pki/archiver-lto9-01.crt
  ssl_key: /etc/amberindex/pki/archiver-lto9-01.key

mtls:
  enabled: true
  ca_cert: /etc/amberindex/pki/ca.crt
  client_cert: /etc/amberindex/pki/archiver-lto9-01.crt
  client_key: /etc/amberindex/pki/archiver-lto9-01.key

node_agent:
  node_id: archiver-lto9-01
  display_name: "Proxmox LTO-9 & Bareos Archiver VM"
  control_plane_url: https://10.0.0.10:8443
  capabilities: ["tape_ltfs", "hdd_offline", "restore", "watermark_evict", "bareos_understand"]
```

Verify end-to-end TLS 1.3 mTLS and start the agent:

```bash
AMBERINDEX_CONFIG=/etc/amberindex/amberindex.yaml /opt/amberindex/.venv/bin/amberctl node ping
sudo cp /opt/amberindex/deploy/systemd/amberindex-archiver-agent.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now amberindex-archiver-agent.service
```

> **Certificate Rotation**: If you reissue a node's certificate, clear its TOFU fingerprint pin on
> the Core LXC with `amberctl node unpin archiver-lto9-01` before restarting the node agent.

---

## 5. Bareos DiskPool Separation & Single-Stream Understanding

### 5.1 Detach Bareos from the LTO-9 Tape Drive (Recommended Single-Owner Mode)

Let Bareos own encrypted multi-client **DiskPool** backups (`MediaType = File`) while AmberIndex
exclusively owns the physical LTO-9 drive:

1. In `/etc/bareos/bareos-sd.d/device/<tape-device>.conf`, enforce:
   ```ini
   Always Open = no
   Automatic Mount = no
   Label Media = no
   ```
   Verify with:
   ```bash
   amberctl tape check-bareos /etc/bareos/bareos-sd.d --dir-conf /etc/bareos/bareos-dir.d
   ```
2. Upgrade your Bareos `FileSet` definitions to `Signature = SHA256` so every backed-up file carries
   a content-addressed SHA-256 digest matching AmberIndex.
3. Create the strictly read-only Bareos PostgreSQL role (`SELECT` only) using
   [deploy/bareos/postgres-readonly-role.sql](bareos/postgres-readonly-role.sql).

### 5.2 Enable Single-Pass `sha256` Bypass + `bextract` Understanding

Configure `bareos:` in `/etc/amberindex/amberindex.yaml` on the Archiver VM (setting
`extract_device_name: FileStorage` — tape media is hard-blocked by Invariant 2). Test dry-run
first, either locally or dispatched remotely from the Core LXC over mTLS:

```bash
# Directly on Archiver VM:
amberctl bareos sync
amberctl bareos understand --dry-run

# Or remotely from Core LXC via mTLS :8443:
amberctl node dispatch bareos_understand --cap bareos_understand --payload '{"dry_run": true}'
```

To trigger understanding automatically after every Bareos backup job, attach the non-blocking
`Run Script` hook in
[deploy/bareos/bareos-dir.d/jobdefs/AmberIndex-Understand-Hook.conf.example](bareos/bareos-dir.d/jobdefs/AmberIndex-Understand-Hook.conf.example).

---

## 6. LTO-9 `udev` Automation, Watermark Timer & First Tape Pair

Install `udev` rules, `tape-agent`, and the hourly watermark/Dual-Copy eviction timer on the
Archiver VM:

```bash
sudo cp /opt/amberindex/deploy/udev/99-lto9-amberindex.rules /etc/udev/rules.d/
sudo cp /opt/amberindex/deploy/systemd/amberindex-tape-agent@.service /etc/systemd/system/
sudo cp /opt/amberindex/deploy/systemd/amberindex-watermark.{service,timer} /etc/systemd/system/
sudo cp /opt/amberindex/deploy/bacula/tape-notify.sh /usr/local/bin/tape-notify.sh
sudo chmod +x /usr/local/bin/tape-notify.sh
sudo udevadm control --reload-rules
sudo systemctl daemon-reload
sudo systemctl enable --now amberindex-watermark.timer
```

Initialize your first dual-copy LTFS tape pair manually (blank tapes are **never** auto-formatted):

```bash
# Insert blank tape A, then run:
amberctl tape init ARC-001A --pair ARC-001

# Insert blank tape B, then run:
amberctl tape init ARC-001B --pair ARC-001
```

To cancel an in-flight 30-second auto-flush countdown at any time:

```bash
amberctl abort
```

---

## 7. Catalog Disaster Recovery

On the Core LXC, `amberindex-pg-backup.timer` exports daily compressed PostgreSQL dumps (`UMask=0077`)
to `/var/backups/archvault/` for pickup into Bareos (see
[deploy/bareos/bareos-dir.d/fileset/AmberIndex-Catalog-DR.conf](bareos/bareos-dir.d/fileset/AmberIndex-Catalog-DR.conf)).

Even if both your NAS and PostgreSQL server are lost completely, every cold LTO-9 tape, cold HDD,
and Blu-ray WORM disc carries a self-healing `/_catalog/<volume_id>.manifest.jsonl.zst` +
`SHA256SUMS` that rebuilds the catalog cleanly:

```bash
amberctl tape import-manifest /mnt/ltfs
amberctl reindex --full
```
