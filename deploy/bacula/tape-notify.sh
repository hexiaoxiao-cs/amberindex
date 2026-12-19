#!/usr/bin/env bash
# Unified Bacula -> ntfy notification wrapper
# Install to: /usr/local/bin/tape-notify.sh (chmod +x)
# Usage: echo "body" | tape-notify.sh <priority: default|high|urgent> <title>

set -euo pipefail

PRIORITY="${1:-default}"
TITLE="${2:-Bacula Tape Notification}"
NTFY_URL="${AMBERINDEX_NTFY_URL:-http://127.0.0.1:8090}"
NTFY_TOPIC="${AMBERINDEX_NTFY_TOPIC:-amberindex-tape}"
BODY="$(cat || true)"

if [ -z "${BODY}" ]; then
  BODY="${TITLE}"
fi

TAGS="floppy_disk"
if [ "${PRIORITY}" = "urgent" ]; then
  TAGS="rotating_light,floppy_disk"
fi

CURL_ARGS=(
  -fsS
  -X POST
  -H "Title: ${TITLE}"
  -H "Priority: ${PRIORITY}"
  -H "Tags: ${TAGS}"
  --data-binary "${BODY}"
)

if [ -n "${AMBERINDEX_NTFY_TOKEN:-}" ]; then
  CURL_ARGS+=(-H "Authorization: Bearer ${AMBERINDEX_NTFY_TOKEN}")
fi

curl "${CURL_ARGS[@]}" "${NTFY_URL%/}/${NTFY_TOPIC#/}" >/dev/null
