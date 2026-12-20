#!/usr/bin/env bash
# Native Proxmox LXC installer for AmberIndex Data & Compute Plane (Zero Docker).
# Tested on Debian 12 (Bookworm) and Ubuntu 24.04 (Noble) LXC containers.
# Run as root from the cloned amberindex repository directory:
#   sudo bash deploy/lxc/install-data-lxc.sh

set -euo pipefail
export LANG=C.UTF-8
export LC_ALL=C.UTF-8

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
APP_DIR="/opt/amberindex"
CFG_DIR="/etc/amberindex"
TIKA_VERSION="${TIKA_VERSION:-3.1.0}"
MEILI_VERSION="${MEILI_VERSION:-v1.13.3}"
NTFY_VERSION="${NTFY_VERSION:-2.38.4}"

echo "==> [1/7] Installing system packages (PG17 + pgvector, Java JRE for Tika, media tools)..."
apt-get update
apt-get install -y --no-install-recommends \
  ca-certificates curl gnupg lsb-release openssl rsync \
  python3.12 python3.12-venv \
  exiftool ffmpeg libvips42 poppler-utils zstd \
  openjdk-21-jre-headless

# PostgreSQL PGDG repository for PostgreSQL 17 + pgvector
if ! dpkg -s postgresql-17 >/dev/null 2>&1; then
  install -d /usr/share/postgresql-common/pgdg
  curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc \
    -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc
  CODENAME="$(lsb_release -cs)"
  echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt ${CODENAME}-pgdg main" \
    > /etc/apt/sources.list.d/pgdg.list
  apt-get update
  apt-get install -y postgresql-17 postgresql-17-pgvector
fi

echo "==> [2/7] Creating system users and directories..."
id -u amberindex >/dev/null 2>&1 || useradd --system --home "${APP_DIR}" --shell /usr/sbin/nologin amberindex
id -u meilisearch >/dev/null 2>&1 || useradd --system --home /var/lib/meilisearch --shell /usr/sbin/nologin meilisearch
id -u ntfy >/dev/null 2>&1 || useradd --system --home /var/cache/ntfy --shell /usr/sbin/nologin ntfy

mkdir -p "${APP_DIR}" "${CFG_DIR}" /opt/tika /var/backups/amberindex /run/amberindex \
  /mnt/nas_hot /mnt/immich /mnt/bacula_backup /mnt/nas_artifacts /mnt/tape_staging /mnt/ltfs
chown postgres:postgres /var/backups/amberindex
# Primary storage backend mountpoints MUST stay read-only to the `amberindex` user
chown root:amberindex /mnt/nas_hot /mnt/immich /mnt/bacula_backup
chmod 0550 /mnt/nas_hot /mnt/immich /mnt/bacula_backup
chown amberindex:amberindex /mnt/nas_artifacts /run/amberindex
chmod 0750 /mnt/nas_artifacts /run/amberindex

echo "==> [3/7] Installing uv and AmberIndex Python environment..."
if ! command -v uv >/dev/null 2>&1; then
  curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh
fi
rsync -a --delete --exclude='.git' --exclude='.venv' "${REPO_DIR}/" "${APP_DIR}/"
cd "${APP_DIR}"
# Install strictly read-only core + connectors (NEVER install cold-media writers on Search LXC)
uv sync --no-dev --package amberindex-connectors
chown -R amberindex:amberindex "${APP_DIR}"

echo "==> [4/7] Installing Meilisearch (${MEILI_VERSION}) native binary..."
if [ ! -x /usr/local/bin/meilisearch ]; then
  ARCH="$(dpkg --print-architecture)"
  case "${ARCH}" in
    amd64) MEILI_ARCH="meilisearch-linux-amd64" ;;
    arm64) MEILI_ARCH="meilisearch-linux-aarch64" ;;
    *) echo "Unsupported arch: ${ARCH}" >&2; exit 1 ;;
  esac
  curl -fsSL "https://github.com/meilisearch/meilisearch/releases/download/${MEILI_VERSION}/${MEILI_ARCH}" \
    -o /usr/local/bin/meilisearch
  chmod 0755 /usr/local/bin/meilisearch
fi

echo "==> [5/7] Installing Apache Tika Server (${TIKA_VERSION}, skipOcr=true)..."
if [ ! -f /opt/tika/tika-server-standard.jar ]; then
  curl -fsSL "https://archive.apache.org/dist/tika/${TIKA_VERSION}/tika-server-standard-${TIKA_VERSION}.jar" \
    -o /opt/tika/tika-server-standard.jar
fi
cp "${APP_DIR}/deploy/tika/tika-config.xml" "${CFG_DIR}/tika-config.xml"

echo "==> [6/7] Installing ntfy (${NTFY_VERSION}) native binary from GitHub Releases..."
if [ ! -x /usr/local/bin/ntfy ]; then
  ARCH="$(dpkg --print-architecture)"
  case "${ARCH}" in
    amd64) NTFY_ARCH="linux_amd64" ;;
    arm64) NTFY_ARCH="linux_arm64" ;;
    *) echo "Unsupported arch: ${ARCH}" >&2; exit 1 ;;
  esac
  TMP_NTFY="$(mktemp -d)"
  curl -fsSL "https://github.com/binwiederhier/ntfy/releases/download/v${NTFY_VERSION}/ntfy_${NTFY_VERSION}_${NTFY_ARCH}.tar.gz" \
    -o "${TMP_NTFY}/ntfy.tar.gz"
  tar -xzf "${TMP_NTFY}/ntfy.tar.gz" -C "${TMP_NTFY}" --strip-components=1
  install -m 0755 "${TMP_NTFY}/ntfy" /usr/local/bin/ntfy
  rm -rf "${TMP_NTFY}"
fi

echo "==> [7/7] Installing configs and systemd units..."
[ -f "${CFG_DIR}/amberindex.yaml" ] || cp "${APP_DIR}/deploy/config/amberindex.example.yaml" "${CFG_DIR}/amberindex.yaml"
[ -f "${CFG_DIR}/policy.yaml" ] || cp "${APP_DIR}/deploy/config/policy.example.yaml" "${CFG_DIR}/policy.yaml"
if [ ! -f "${CFG_DIR}/meilisearch.env" ]; then
  printf 'MEILI_MASTER_KEY=%s\n' "$(openssl rand -hex 24)" > "${CFG_DIR}/meilisearch.env"
  chmod 0640 "${CFG_DIR}/meilisearch.env"
  chown root:meilisearch "${CFG_DIR}/meilisearch.env"
fi
chown -R root:amberindex "${CFG_DIR}/amberindex.yaml" "${CFG_DIR}/policy.yaml" "${CFG_DIR}/tika-config.xml"
chmod 0640 "${CFG_DIR}/amberindex.yaml" "${CFG_DIR}/policy.yaml"

cp "${APP_DIR}/deploy/lxc/systemd/meilisearch.service" /etc/systemd/system/
cp "${APP_DIR}/deploy/lxc/systemd/apache-tika.service" /etc/systemd/system/
cp "${APP_DIR}/deploy/lxc/systemd/ntfy.service" /etc/systemd/system/
cp "${APP_DIR}/deploy/systemd/amberindex-worker-stage1.service" /etc/systemd/system/
cp "${APP_DIR}/deploy/systemd/amberindex-worker-stage2-ai.service" /etc/systemd/system/
cp "${APP_DIR}/deploy/systemd/amberindex-projector.service" /etc/systemd/system/
cp "${APP_DIR}/deploy/systemd/amberindex-web.service" /etc/systemd/system/
cp "${APP_DIR}/deploy/systemd/amberindex-node-api.service" /etc/systemd/system/
cp "${APP_DIR}/deploy/systemd/amberindex-pg-backup.service" /etc/systemd/system/
cp "${APP_DIR}/deploy/systemd/amberindex-pg-backup.timer" /etc/systemd/system/

systemctl daemon-reload
echo ""
echo "Install complete! Next steps:"
echo "  1. Create PostgreSQL role/db 'amberindex' and set password in ${CFG_DIR}/amberindex.yaml"
echo "  2. Copy MEILI_MASTER_KEY from ${CFG_DIR}/meilisearch.env into ${CFG_DIR}/amberindex.yaml"
echo "  3. Run: sudo -u amberindex AMBERINDEX_CONFIG=${CFG_DIR}/amberindex.yaml ${APP_DIR}/.venv/bin/amberctl migrate"
echo "  4. Enable services:"
echo "     systemctl enable --now meilisearch apache-tika ntfy \\"
echo "       amberindex-worker-stage1 amberindex-worker-stage2-ai \\"
echo "       amberindex-projector amberindex-web amberindex-pg-backup.timer"
