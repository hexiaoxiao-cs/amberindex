# Proxmox VE Native LXC Deployment Guide (Zero Docker, Ultra-Lightweight)

AmberIndex runs natively on **Proxmox VE LXC containers** with zero Docker overhead—requiring
roughly **512 MB–2 GB RAM** for the entire Read-Only Search & Control Plane stack and **256–512 MB
RAM** for an optional Tape/Archiver node.

---

## Choose Your Topology

| Topology | Hosts / Containers | Security & Package Split | Memory Footprint |
| --- | --- | --- | --- |
| **Read-Only Search Core LXC + Dedicated Archiver VM/LXC (Recommended)** | `CT-Data` (unprivileged LXC) + Archiver VM/LXC (HBA/SCSI passthrough) | `CT-Data` installs **only** `amberindex-core` + `amberindex-connectors` (**zero** `amberindex-archiver` write code); Archiver connects outbound over TLS 1.3 mTLS (`:8443` + PG 17 `:5432`). | `CT-Data`: 2 GB<br>Archiver: 512 MB–1 GB |
| **Single-LXC All-in-One** | One privileged LXC (`fuse=1`, SCSI passthrough, host NAS bind mounts) | Simplest single-container homelab setup (installs all 3 packages). | 2–3 GB total |

---

## 1. Create `CT-Data` (Unprivileged Read-Only Search & Control Plane LXC)

On the **Proxmox Host**:

```bash
# Create an unprivileged Ubuntu 24.04 / Debian 12 LXC (example CTID 201)
pct create 201 local:vztmpl/ubuntu-24.04-standard_24.04-2_amd64.tar.zst \
  --hostname amberindex-core \
  --unprivileged 1 \
  --cores 2 --memory 2048 --swap 512 \
  --rootfs local-lvm:24 \
  --net0 name=eth0,bridge=vmbr0,firewall=1,ip=dhcp \
  --start 0
```

Mount your NAS shares **once on the Proxmox host**, then bind-mount primary storage **strictly
read-only (`ro=1`)** into `CT-Data` (see [pve-data-lxc.conf.example](pve-data-lxc.conf.example)):

```bash
pct set 201 -mp0 /mnt/pve/nas_hot,mp=/mnt/nas_hot,ro=1
pct set 201 -mp1 /mnt/pve/nas_artifacts,mp=/mnt/nas_artifacts
# Optional read-only Immich mount:
# pct set 201 -mp2 /mnt/pve/immich,mp=/mnt/immich,ro=1
pct start 201
```

Inside `CT-Data`, run the installer (which installs **only** `amberindex-core` +
`amberindex-connectors`, keeping `amberindex-archiver` physically absent):

```bash
git clone https://github.com/hexiaoxiao-cs/amberindex.git /tmp/amberindex
sudo bash /tmp/amberindex/deploy/lxc/install-data-lxc.sh
```

Then configure PostgreSQL 17, migrations (`001`–`003`), and services:

1. Create the PostgreSQL role, UTF-8 database `amberindex`, and required extensions (`vector` requires superuser):
   ```bash
   sudo -u postgres psql -c "CREATE USER amberindex WITH PASSWORD 'strong-password';"
   sudo -u postgres psql -c "CREATE DATABASE amberindex OWNER amberindex ENCODING 'UTF8' TEMPLATE template0 LC_COLLATE 'C.UTF-8' LC_CTYPE 'C.UTF-8';"
   sudo -u postgres psql -d amberindex -c "CREATE EXTENSION IF NOT EXISTS vector; CREATE EXTENSION IF NOT EXISTS pg_trgm;"
   ```
2. Update `/etc/amberindex/amberindex.yaml` with the PostgreSQL DSN, Meilisearch master key (from
   `/etc/amberindex/meilisearch.env`), and your local/LAN Qwen 4 (or OpenAI-compatible) endpoint.
3. Run migrations (`001_initial_schema.sql`, `002_archiver_nodes.sql`, `003_hardening_constraints_and_indexes.sql`) and enable services:
   ```bash
   sudo -u amberindex AMBERINDEX_CONFIG=/etc/amberindex/amberindex.yaml \
     /opt/amberindex/.venv/bin/amberctl migrate

   systemctl enable --now meilisearch apache-tika ntfy \
     amberindex-worker-stage1 amberindex-worker-stage2-ai \
     amberindex-projector amberindex-web amberindex-pg-backup.timer
   ```
4. *(Optional)* Enable **Microsoft Presidio** NER desensitization (English + Chinese) for any
   `locality: remote` endpoints:
   ```bash
   sudo -u amberindex bash -c 'cd /opt/amberindex && uv sync --no-dev --package amberindex-core --package amberindex-connectors --extra presidio \
     && uv pip install --python .venv/bin/python \
       https://github.com/explosion/spacy-models/releases/download/en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl \
       https://github.com/explosion/spacy-models/releases/download/zh_core_web_sm-3.8.0/zh_core_web_sm-3.8.0-py3-none-any.whl'
   systemctl restart amberindex-worker-stage1 amberindex-worker-stage2-ai amberindex-projector amberindex-web
   ```
5. *(Recommended for Multi-Node Archivers)* Enable the **Zero-Trust mTLS Control Plane (`:8443`)**
   and **PostgreSQL 17 TLS 1.3 `cert map`** authentication:
   ```bash
   sudo -u amberindex /opt/amberindex/.venv/bin/amberctl pki init-ca --pki-dir /etc/amberindex/pki
   sudo -u amberindex /opt/amberindex/.venv/bin/amberctl pki issue-server \
     --name amber-core --san-dns amber-core.lan --san-ip 10.0.0.10
   sudo -u amberindex /opt/amberindex/.venv/bin/amberctl pki issue-server \
     --name amber-pg --san-ip 10.0.0.10 --out-prefix pg-server
   sudo -u amberindex /opt/amberindex/.venv/bin/amberctl pki issue-node \
     archiver-lto9-01 --role archiver

   systemctl enable --now amberindex-node-api.service
   ```
   See [../postgres/pg_hba.mtls.conf](../postgres/pg_hba.mtls.conf) and
   [../PROXMOX_NATIVE.md](../PROXMOX_NATIVE.md) for wiring PostgreSQL 17 `cert map=amberindex_nodes`
   to remote Archiver nodes.

> **Security Hardening Built In:**
> - `amberindex-worker-stage2-ai.service` enforces `IPAddressDeny=any` (allowing only loopback and
>   RFC1918 LANs).
> - `amberindex-pg-backup.service` writes daily dumps with `UMask=0077` so backups are never
>   world-readable.
> - All core units run with `ProtectSystem=strict` and `ReadOnlyPaths=/mnt/nas_hot`.

---

## 2. Optional `CT-Tape` (Lightweight Archiver / Tape LXC)

If your LTO-9 drive is attached to the Proxmox host rather than a dedicated Backup VM, you can
run the Archiver plane in a small privileged LXC (`fuse=1` + SCSI passthrough; see
[pve-tape-lxc.conf.example](pve-tape-lxc.conf.example)):

```bash
lsscsi -g
# Example: [6:0:0:0] tape HPE Ultrium 9-SCSI /dev/st0 /dev/sg2

pct create 202 local:vztmpl/ubuntu-24.04-standard_24.04-2_amd64.tar.zst \
  --hostname amberindex-tape \
  --unprivileged 0 \
  --features fuse=1 \
  --cores 2 --memory 512 --swap 256 \
  --rootfs local-lvm:8 \
  --net0 name=eth0,bridge=vmbr0,firewall=1,ip=dhcp \
  --start 0

pct set 202 -dev0 /dev/nst0,mode=0660 -dev1 /dev/sg2,mode=0660
pct set 202 -mp0 /mnt/pve/tape_staging,mp=/mnt/tape_staging
pct start 202
```

Inside `CT-Tape`:

```bash
git clone https://github.com/hexiaoxiao-cs/amberindex.git /tmp/amberindex
sudo bash /tmp/amberindex/deploy/lxc/install-archiver-lxc.sh
```

### Handling Tape Insertion Events in LXC (Two Options)

Because LXC containers share the Proxmox host kernel, container `systemd-udevd` does not reliably
receive SCSI `DISK_MEDIA_CHANGE` uevents. Choose either:

1. **Option A — Built-in `amberindex-tape-watcher.service` (Zero host config, recommended):**
   Runs `amberctl tape watch --interval 5.0` inside `CT-Tape`—an edge-triggered `sg_turs` daemon
   that fires once on tape insertion (`absent -> ready`), respects `/var/lock/lto9.lock`, and waits
   for ejection/removal before re-arming:
   ```bash
   systemctl enable --now amberindex-tape-watcher.service amberindex-watermark.timer amberindex-archiver-agent.service
   ```
2. **Option B — Host `udev` → `pct exec` (Zero polling):**
   Install [99-lto9-pve-host-lxc.rules](99-lto9-pve-host-lxc.rules) on the **Proxmox Host**
   (updating CTID `202`), then reload host udev (`udevadm control --reload-rules`).

---

## 3. Single-LXC All-in-One Shortcut

To run **everything inside one container**, create a privileged LXC with `features: fuse=1`,
`memory: 2560`, SCSI passthrough (`dev0`/`dev1`), and NAS bind mounts (`mp0..mp2`), then run both
installers inside that container:

```bash
sudo bash deploy/lxc/install-data-lxc.sh
sudo bash deploy/lxc/install-archiver-lxc.sh
```

---

## 4. Verify Bareos Coexistence & Initialize First Tape Pair

```bash
/opt/amberindex/.venv/bin/amberctl tape check-bareos \
  /etc/bareos/bareos-sd.d \
  --dir-conf /etc/bareos/bareos-dir.d

# Format Copy A & Copy B manually (blank tapes are NEVER auto-formatted)
/opt/amberindex/.venv/bin/amberctl tape init ARC-001A --pair ARC-001
/opt/amberindex/.venv/bin/amberctl tape init ARC-001B --pair ARC-001
```
