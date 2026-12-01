#!/usr/bin/env bash
# Write ~/.config/saas-alerts/credentials.json without the API key ever touching the
# shell history, a command line, an environment variable or a session log.
#
# Run this in a normal terminal, not through Claude Code: it needs a TTY so the
# key prompt can turn echo off.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

CRED_DIR="${HOME}/.config/saas-alerts"
CRED_FILE="${CRED_DIR}/credentials.json"

if [ ! -t 0 ]; then
  echo "This script needs an interactive terminal (it reads the key with echo off)." >&2
  echo "Open a terminal and run: ./set-credentials.sh" >&2
  exit 1
fi

echo "Kaseya SaaS Alerts partner API key"
echo "  Create one in Kaseya SIEM under Settings -> API (or the SaaS Alerts portal, Settings -> API Keys)"
echo

read -rs -p "API Key : " API_KEY; echo

if [ -z "${API_KEY}" ]; then
  echo "Aborted: API key was empty. Nothing written." >&2
  exit 1
fi

mkdir -p "$CRED_DIR"
chmod 700 "$CRED_DIR"

# Write through a 600 temp file in the same directory so the real file is never
# briefly world-readable, and a crash mid-write cannot leave a half file.
TMP="$(mktemp "${CRED_DIR}/.credentials.XXXXXX")"
chmod 600 "$TMP"
API_KEY="$API_KEY" \
  python3 -c 'import json,os,sys
json.dump({"apiKey":os.environ["API_KEY"]}, open(sys.argv[1],"w"), indent=2)
open(sys.argv[1],"a").write("\n")' "$TMP"
mv "$TMP" "$CRED_FILE"
chmod 600 "$CRED_FILE"

unset API_KEY

echo
echo "Wrote $CRED_FILE (mode 600)."
echo "Verifying against the live API..."
echo
exec node "${HERE}/server.mjs" --check
