#!/usr/bin/env bash
# Generalized Proxmox LXC / Linux installer for distributed AmberIndex Archiver Nodes.
# Supports heterogeneous hardware roles communicating with the Core Control Plane via mTLS:
#   sudo bash deploy/lxc/install-archiver-lxc.sh --role tape      # LTO-9 LTFS + Bareos
#   sudo bash deploy/lxc/install-archiver-lxc.sh --role optical   # Blu-ray / M-DISC WORM (par2 + xorriso)
#   sudo bash deploy/lxc/install-archiver-lxc.sh --role remote    # Offsite / China rclone_push
#   sudo bash deploy/lxc/install-archiver-lxc.sh --role all       # All archiver capabilities

set -euo pipefail

ROLE="all"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --role)
      ROLE="${2:-all}"
      shift 2
      ;;
    *)
      echo "Unknown argument: $1 (expected --role tape|optical|remote|all)" >&2
      exit 1
      ;;
  esac
done

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
APP_DIR="/opt/amberindex"
CFG_DIR="/etc/amberindex"

BASE_PKGS=(ca-certificates curl rsync python3.12 python3.12-venv zstd)
ROLE_PKGS=()
case "${ROLE}" in
  tape)    ROLE_PKGS=(sg3-utils mt-st stenc fuse3) ;;
  optical) ROLE_PKGS=(par2 xorriso dvd+rw-tools) ;;
  remote)  ROLE_PKGS=(rclone) ;;
  all)     ROLE_PKGS=(sg3-utils mt-st stenc fuse3 par2 xorriso rclone) ;;
  *)
    echo "Unsupported --role '${ROLE}' (expected tape|optical|remote|all)" >&2
    exit 1
    ;;
esac

echo "==> [1/4] Installing system packages for Archiver role '${ROLE}'..."
apt-get update
apt-get install -y --no-install-recommends "${BASE_PKGS[@]}" "${ROLE_PKGS[@]}"

echo "==> [2/4] Installing uv and amberindex-archiver into ${APP_DIR}..."
if ! command -v uv >/dev/null 2>&1; then
  curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh
fi
mkdir -p "${APP_DIR}" "${CFG_DIR}/pki/nodes" /mnt/tape_staging /run/amberindex
chmod 0750 "${CFG_DIR}/pki"
rsync -a --delete --exclude='.git' --exclude='.venv' "${REPO_DIR}/" "${APP_DIR}/"
cd "${APP_DIR}"
uv sync --no-dev --package amberindex-archiver

echo "==> [3/4] Installing config template..."
[ -f "${CFG_DIR}/amberindex.yaml" ] || cp "${APP_DIR}/deploy/config/amberindex.example.yaml" "${CFG_DIR}/amberindex.yaml"
[ -f "${CFG_DIR}/policy.yaml" ] || cp "${APP_DIR}/deploy/config/policy.example.yaml" "${CFG_DIR}/policy.yaml"
chmod 0640 "${CFG_DIR}/amberindex.yaml" "${CFG_DIR}/policy.yaml"

echo "==> [4/4] Installing distributed mTLS Archiver Agent systemd unit..."
cp "${APP_DIR}/deploy/systemd/amberindex-archiver-agent.service" /etc/systemd/system/
if [[ "${ROLE}" == "tape" || "${ROLE}" == "all" ]]; then
  cp "${APP_DIR}/deploy/systemd/amberindex-tape-watcher.service" /etc/systemd/system/
  cp "${APP_DIR}/deploy/systemd/amberindex-watermark.service" /etc/systemd/system/
  cp "${APP_DIR}/deploy/systemd/amberindex-watermark.timer" /etc/systemd/system/
fi
systemctl daemon-reload

echo ""
echo "Archiver Node (role=${ROLE}) install complete! Next steps:"
echo "  1. On Core LXC, issue a node mTLS certificate:"
echo "       amberctl pki issue-node archiver-${ROLE}-01 --role archiver"
echo "  2. Copy ca.crt, archiver-${ROLE}-01.crt, and archiver-${ROLE}-01.key (chmod 0600) into ${CFG_DIR}/pki/"
echo "  3. Configure mtls.ca_cert, mtls.client_cert, mtls.client_key & node_agent.* in ${CFG_DIR}/amberindex.yaml"
echo "  4. Verify zero-trust mTLS handshake:"
echo "       AMBERINDEX_CONFIG=${CFG_DIR}/amberindex.yaml ${APP_DIR}/.venv/bin/amberctl node ping"
echo "  5. Start the daemon:"
echo "       systemctl enable --now amberindex-archiver-agent.service"
