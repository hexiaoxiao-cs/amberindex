#!/usr/bin/env bash
# Native Proxmox LXC installer for AmberIndex Tape Control Plane (LTO-9 + Bareos SD).
# Run as root inside a privileged LXC with `features: fuse=1` and `/dev/nst0` + `/dev/sg2` passthrough:
#   sudo bash deploy/lxc/install-tape-lxc.sh

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
APP_DIR="/opt/amberindex"
CFG_DIR="/etc/amberindex"

echo "==> [1/4] Installing SCSI / tape encryption / FUSE utilities..."
apt-get update
apt-get install -y --no-install-recommends \
  ca-certificates curl rsync \
  python3.12 python3.12-venv \
  sg3-utils mt-st stenc fuse3 zstd

echo "==> [2/4] Installing uv and AmberIndex into ${APP_DIR}..."
if ! command -v uv >/dev/null 2>&1; then
  curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh
fi
mkdir -p "${APP_DIR}" "${CFG_DIR}" /etc/stenc /mnt/ltfs /mnt/tape_staging /run/amberindex
rsync -a --delete --exclude='.git' --exclude='.venv' "${REPO_DIR}/" "${APP_DIR}/"
cd "${APP_DIR}"
# Install core + cold media archiver executors (LTO-9 LTFS, Blu-ray WORM, Cold HDD, Remote NAS)
uv sync --no-dev --package amberindex-archiver

echo "==> [3/4] Installing config templates & Bareos notification wrapper..."
[ -f "${CFG_DIR}/amberindex.yaml" ] || cp "${APP_DIR}/deploy/config/amberindex.example.yaml" "${CFG_DIR}/amberindex.yaml"
[ -f "${CFG_DIR}/policy.yaml" ] || cp "${APP_DIR}/deploy/config/policy.example.yaml" "${CFG_DIR}/policy.yaml"
chmod 0640 "${CFG_DIR}/amberindex.yaml" "${CFG_DIR}/policy.yaml"
install -m 0755 "${APP_DIR}/deploy/bacula/tape-notify.sh" /usr/local/bin/tape-notify.sh

echo "==> [4/4] Installing LXC tape-watcher daemon & hourly watermark timer..."
cp "${APP_DIR}/deploy/systemd/amberindex-tape-watcher.service" /etc/systemd/system/
cp "${APP_DIR}/deploy/systemd/amberindex-watermark.service" /etc/systemd/system/
cp "${APP_DIR}/deploy/systemd/amberindex-watermark.timer" /etc/systemd/system/
systemctl daemon-reload

echo ""
echo "Tape LXC install complete! Next steps:"
echo "  1. Install HPE StoreOpen LTFS ('ltfs', 'mkltfs') and verify /dev/sg2 & /dev/nst0 visibility."
echo "  2. Generate & offline-backup /etc/stenc/lto9.key: stenc -g 256 -k /etc/stenc/lto9.key -kd 'AMBERINDEX-LTO9'"
echo "  3. Edit ${CFG_DIR}/amberindex.yaml (point database.dsn & ntfy.url to CT-Data LXC IP)."
echo "  4. Verify Bareos safeguards:"
echo "     ${APP_DIR}/.venv/bin/amberctl tape check-bareos /etc/bareos/bareos-sd.d --dir-conf /etc/bareos/bareos-dir.d"
echo "  5. Enable automation:"
echo "     systemctl enable --now amberindex-tape-watcher.service amberindex-watermark.timer"
