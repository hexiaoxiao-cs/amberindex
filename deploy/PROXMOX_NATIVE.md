# Proxmox Native Deployment Guide (Hardware Control Plane + Mode B LXC Data/Compute Plane)

This guide covers deploying `amberindex` natively on Proxmox VE without requiring Docker for the
Data & Compute Plane (Mode B), alongside the mandatory Proxmox Backup VM Hardware Control Plane.

---

## 1. Hardware Control Plane (Proxmox Backup VM — Ubuntu 24.04)

The Backup VM has direct SCSI passthrough for the HPE LTO-9 drive (`/dev/sg2`, `/dev/nst0`),
runs Bacula SD, and executes `tape-agent` natively under `systemd` + `udev`.

### 1.1 Install System Packages

```bash
sudo apt-get update
sudo apt-get install -y \
  sg3-utils mt-st stenc curl zstd python3.12 python3.12-venv
# Install HPE StoreOpen LTFS (`ltfs`, `mkltfs`) per HPE LTO-9 Ubuntu package instructions.
```

### 1.2 Generate & Back Up LTO-9 AES-256 Key (CRITICAL)

```bash
sudo mkdir -p /etc/stenc
sudo stenc -g 256 -k /etc/stenc/lto9.key -kd "AMBERINDEX-LTO9-KEY-2026"
sudo chmod 0400 /etc/stenc/lto9.key
sudo chown root:root /etc/stenc/lto9.key
```

> **Disaster Recovery Requirement:** Immediately print `/etc/stenc/lto9.key` (paper + QR code) and
> store an encrypted copy in your offline password vault. Losing this key permanently prevents
> decrypting any `ARC-xxxA/B` tape.

### 1.3 Install `amberindex` with `uv`

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
sudo mkdir -p /opt/amberindex /etc/amberindex /mnt/ltfs /mnt/tape_staging /run/amberindex
sudo cp -r . /opt/amberindex/
cd /opt/amberindex && sudo uv sync --no-dev

sudo cp deploy/config/amberindex.example.yaml /etc/amberindex/amberindex.yaml
sudo cp deploy/config/policy.example.yaml /etc/amberindex/policy.yaml
sudo chmod 640 /etc/amberindex/amberindex.yaml /etc/amberindex/policy.yaml
```

Edit `/etc/amberindex/amberindex.yaml` to point `database.dsn` and `ntfy.url` to your Data Plane
LXC/Docker host over LAN/mTLS.

### 1.4 Verify Bareos Coexistence Safeguards

Install the modular Bareos config snippets from `deploy/bareos/` into `/etc/bareos/bareos-sd.d/`
and `/etc/bareos/bareos-dir.d/` (ensuring `CopyUncopiedToTape` has **no automatic Schedule** so
`tape-agent` controls drive access via `/var/lock/lto9.lock`), install the alert wrapper, and run
the pre-flight verifier:

```bash
sudo install -m 0755 deploy/bacula/tape-notify.sh /usr/local/bin/tape-notify.sh
/opt/amberindex/.venv/bin/amberctl tape check-bareos \
  /etc/bareos/bareos-sd.d \
  --dir-conf /etc/bareos/bareos-dir.d
```

### 1.5 Enable `udev` Auto-Insertion & Hourly Watermark Timer

```bash
sudo cp deploy/udev/99-lto9-amberindex.rules /etc/udev/rules.d/
sudo cp deploy/systemd/amberindex-tape-agent@.service /etc/systemd/system/
sudo cp deploy/systemd/amberindex-watermark.service /etc/systemd/system/
sudo cp deploy/systemd/amberindex-watermark.timer /etc/systemd/system/

sudo udevadm control --reload-rules && sudo udevadm trigger
sudo systemctl daemon-reload
sudo systemctl enable --now amberindex-watermark.timer
```

### 1.6 Initialize Your First Dual-Copy Tape Pair

Blank/unformatted tapes are **always rejected** by full-auto `udev` (Invariant 4). Format manually:

```bash
# Insert blank cartridge #1
sudo /opt/amberindex/.venv/bin/amberctl tape init ARC-001A --pair ARC-001
# Eject, insert blank cartridge #2
sudo /opt/amberindex/.venv/bin/amberctl tape init ARC-001B --pair ARC-001
```

---

## 2. Data & Compute Plane — Mode B (Proxmox LXC + `uv` + `systemd`)

You can run the Data & Compute Plane via either `docker compose up -d` (Mode A) or natively inside
a dedicated Debian/Ubuntu Proxmox LXC container (Mode B):

### 2.1 Core Services in LXC

1. **PostgreSQL 17 + `pgvector`**:
   - Install `postgresql-17` and `postgresql-17-pgvector`.
   - Create database `amberindex` and role `amberindex`.
   - Apply schema:
     ```bash
     /opt/amberindex/.venv/bin/amberctl migrate
     ```
2. **Meilisearch v1.13+**:
   - Configure `MEILI_MASTER_KEY` and `MEILI_NO_ANALYTICS=true`.
3. **Apache Tika Server (`127.0.0.1:9998`, `skipOcr: true`)**:
   - Launch with `-h 127.0.0.1 -p 9998 -c /etc/amberindex/tika-config.xml` (copied from
     `deploy/tika/tika-config.xml`).
4. **ntfy**:
   - Run self-hosted `ntfy serve` on internal LAN/VPN.
5. **System Extractor Tools**:
   ```bash
   sudo apt-get install -y exiftool ffmpeg libvips42 poppler-utils
   ```

### 2.2 Enable Python Workers & Daily Catalog Backup Timer

```bash
sudo useradd --system --home /opt/amberindex --shell /usr/sbin/nologin amberindex
sudo cp deploy/systemd/amberindex-worker-stage1.service /etc/systemd/system/
sudo cp deploy/systemd/amberindex-worker-stage2-ai.service /etc/systemd/system/
sudo cp deploy/systemd/amberindex-projector.service /etc/systemd/system/
sudo cp deploy/systemd/amberindex-pg-backup.service /etc/systemd/system/
sudo cp deploy/systemd/amberindex-pg-backup.timer /etc/systemd/system/

sudo systemctl daemon-reload
sudo systemctl enable --now \
  amberindex-worker-stage1.service \
  amberindex-worker-stage2-ai.service \
  amberindex-projector.service \
  amberindex-pg-backup.timer
```

> **Zero-Egress AI Isolation:** `amberindex-worker-stage2-ai.service` enforces `IPAddressDeny=any`
> with `IPAddressAllow` limited strictly to loopback and RFC1918 private LAN/VLAN addresses. Pair
> this with Proxmox firewall egress rules on the Qwen 4 host/VLAN so neither the AI worker nor the
> Qwen 4 inference server has any outbound internet route.

---

## 3. Disaster Recovery Checklist

1. **Daily PostgreSQL Dump**: `amberindex-pg-backup.timer` writes zstd-compressed custom dumps to
   `/var/backups/amberindex/` at `02:30` daily for Bacula Track 1 (`BAC-xxx`) pickup.
2. **Online Proxies**: `/mnt/nas_artifacts` is included in Bacula Track 1 FileSet so thumbnails and
   VLM proxies survive NAS failure.
3. **Self-Healing Tapes**: Every LTFS tape carries `/_catalog/<volume_id>.manifest.jsonl.zst` and
   `/_catalog/SHA256SUMS` (Invariant 7). To reconstruct the PostgreSQL catalog directly from a
   mounted tape after catastrophic catalog loss, run:
   ```bash
   /opt/amberindex/.venv/bin/amberctl tape import-manifest /mnt/ltfs
   /opt/amberindex/.venv/bin/amberctl reindex --full
   ```
4. **Meilisearch Rebuild**: At any time, run `amberctl reindex --full` to rebuild `archive_files`
   purely from PostgreSQL SoT.
