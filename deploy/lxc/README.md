# Proxmox VE Native LXC Deployment Guide (Zero Docker, Ultra-Lightweight)

AmberIndex runs natively on **Proxmox VE LXC containers** with zero Docker overhead—requiring
roughly **512 MB–2 GB RAM** for the entire Data/Compute stack and **256–512 MB RAM** for the
LTO-9 Tape/Bareos Control Plane.

---

## Choose Your LXC Topology

| Topology | Containers | Best For | Memory Footprint |
| --- | --- | --- | --- |
| **Dual-LXC (Recommended)** | `CT-Data` (unprivileged) + `CT-Tape` (privileged, `fuse=1`, SCSI passthrough) | Clean security boundary: Data/AI services stay unprivileged; only the minimal tape LXC touches `/dev/sg2` & `/dev/nst0` | `CT-Data`: 2 GB<br>`CT-Tape`: 512 MB |
| **Single-LXC All-in-One** | One privileged LXC (`fuse=1`, SCSI passthrough, host NAS bind mounts) | Simplest single-container homelab setup | 2–3 GB total |

---

## 1. Create `CT-Data` (Unprivileged Data & Compute LXC)

On the **Proxmox Host**:

```bash
# Create an unprivileged Ubuntu 24.04 / Debian 12 LXC (example CTID 201)
pct create 201 local:vztmpl/ubuntu-24.04-standard_24.04-2_amd64.tar.zst \
  --hostname amberindex-data \
  --unprivileged 1 \
  --cores 2 --memory 2048 --swap 512 \
  --rootfs local-lvm:24 \
  --net0 name=eth0,bridge=vmbr0,firewall=1,ip=dhcp \
  --start 0
```

Mount your Synology/NAS shares **once on the Proxmox host** (e.g. `/mnt/pve/nas_hot`,
`/mnt/pve/tape_staging`, `/mnt/pve/nas_artifacts`), then bind-mount them directly into the LXC
(see `pve-data-lxc.conf.example`):

```bash
pct set 201 -mp0 /mnt/pve/nas_hot,mp=/mnt/nas_hot,ro=1
pct set 201 -mp1 /mnt/pve/tape_staging,mp=/mnt/tape_staging
pct set 201 -mp2 /mnt/pve/nas_artifacts,mp=/mnt/nas_artifacts
pct start 201
```

Inside `CT-Data`:

```bash
git clone https://github.com/hexiaoxiao-cs/amberindex.git /tmp/amberindex
sudo bash /tmp/amberindex/deploy/lxc/install-data-lxc.sh
```

Then:
1. Create PostgreSQL role, UTF-8 database `amberindex`, and pre-enable extensions (`vector` requires superuser):
   ```bash
   sudo -u postgres psql -c "CREATE USER amberindex WITH PASSWORD 'strong-password';"
   sudo -u postgres psql -c "CREATE DATABASE amberindex OWNER amberindex ENCODING 'UTF8' TEMPLATE template0 LC_COLLATE 'C.UTF-8' LC_CTYPE 'C.UTF-8';"
   sudo -u postgres psql -d amberindex -c "CREATE EXTENSION IF NOT EXISTS vector; CREATE EXTENSION IF NOT EXISTS pg_trgm;"
   ```
2. Update `/etc/amberindex/amberindex.yaml` with the PostgreSQL DSN, Meilisearch key (from
   `/etc/amberindex/meilisearch.env`), and your local Qwen 4 LAN endpoint.
3. Run migrations and enable services:
   ```bash
   sudo -u amberindex AMBERINDEX_CONFIG=/etc/amberindex/amberindex.yaml \
     /opt/amberindex/.venv/bin/amberctl migrate
   systemctl enable --now meilisearch apache-tika ntfy \
     amberindex-worker-stage1 amberindex-worker-stage2-ai \
     amberindex-projector amberindex-web amberindex-pg-backup.timer
   ```

4. *(Optional)* Enable **Microsoft Presidio** NER desensitization (for `locality: remote` endpoints):
   ```bash
   sudo -u amberindex bash -c 'cd /opt/amberindex && uv sync --no-dev --extra presidio \
     && uv pip install --python .venv/bin/python \
       https://github.com/explosion/spacy-models/releases/download/en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl \
       https://github.com/explosion/spacy-models/releases/download/zh_core_web_sm-3.8.0/zh_core_web_sm-3.8.0-py3-none-any.whl'
   systemctl restart amberindex-worker-stage1 amberindex-projector amberindex-web
   ```

> **Zero-Egress AI Lockdown:** `amberindex-worker-stage2-ai.service` already enforces
> `IPAddressDeny=any` (allowing only `localhost` and RFC1918 LAN/VLANs). You can also add a
> Proxmox LXC Firewall outbound DROP rule on `CT-Data` for extra defense-in-depth.

---

## 2. Create `CT-Tape` (Lightweight LTO-9 + Bareos SD LXC)

> **Why privileged + `fuse=1`?** LTFS mounts via FUSE (`fuse=1`), and `stenc`/`sg_turs`/`ltfs`
> issue SCSI `SG_IO` ioctls against `/dev/sg2` and `/dev/nst0`.

On the **Proxmox Host**, first check your HPE LTO-9 device nodes:

```bash
lsscsi -g
# Example: [6:0:0:0] tape HPE Ultrium 9-SCSI /dev/st0 /dev/sg2
```

Create `CT-Tape` (example CTID 202) and pass through `/dev/nst0` + `/dev/sg2`
(see `pve-tape-lxc.conf.example`):

```bash
pct create 202 local:vztmpl/ubuntu-24.04-standard_24.04-2_amd64.tar.zst \
  --hostname amberindex-tape \
  --unprivileged 0 \
  --features fuse=1 \
  --cores 2 --memory 512 --swap 256 \
  --rootfs local-lvm:8 \
  --net0 name=eth0,bridge=vmbr0,firewall=1,ip=dhcp \
  --start 0

# Proxmox VE 8.1+ native device passthrough:
pct set 202 -dev0 /dev/nst0,mode=0660 -dev1 /dev/sg2,mode=0660
pct set 202 -mp0 /mnt/pve/tape_staging,mp=/mnt/tape_staging
pct start 202
```

Inside `CT-Tape`:

```bash
git clone https://github.com/hexiaoxiao-cs/amberindex.git /tmp/amberindex
sudo bash /tmp/amberindex/deploy/lxc/install-tape-lxc.sh
```

### Handling Tape Insertion Events in LXC (Two Options)

Because LXC containers share the Proxmox host kernel, container `systemd-udevd` does not reliably
receive SCSI `DISK_MEDIA_CHANGE` uevents. Choose either:

1. **Option A — Built-in `amberindex-tape-watcher.service` (Zero host config, recommended):**
   Runs `amberctl tape watch --interval 5.0` inside `CT-Tape`—an edge-triggered `sg_turs` daemon
   that fires once on tape insertion (`absent → ready`), respects `/var/lock/lto9.lock`, and waits
   for ejection/removal before re-arming.
   ```bash
   systemctl enable --now amberindex-tape-watcher.service amberindex-watermark.timer
   ```
2. **Option B — Host `udev` → `pct exec` (Zero polling):**
   Install `deploy/lxc/99-lto9-pve-host-lxc.rules` on the **Proxmox Host** (updating CTID `202`),
   then reload host udev (`udevadm control --reload-rules`).

---

## 3. Single-LXC All-in-One Shortcut

If you prefer running **everything inside a single lightweight LXC**, create one privileged LXC
with `features: fuse=1`, `memory: 2560`, SCSI passthrough (`dev0`/`dev1`), and NAS bind mounts
(`mp0..mp2`), then run **both** scripts inside that container:

```bash
sudo bash deploy/lxc/install-data-lxc.sh
sudo bash deploy/lxc/install-tape-lxc.sh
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
