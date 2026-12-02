#!/usr/bin/env bash
# PassGuard SSH wrapper — runs `sudo unshadow` on kali-server and saves the result locally.
#
# Usage:
#   ./scripts/pull_unshadow.sh <server_ip> <ssh_user> <ssh_key> <unshadow_bin> <output_file>

set -euo pipefail

if [[ "$#" -lt 5 ]]; then
  echo "Usage: $0 <server_ip> <ssh_user> <ssh_key> <unshadow_bin> <output_file>" >&2
  exit 2
fi

SERVER_IP="$1"
SSH_USER="$2"
SSH_KEY="$3"
UNSHADOW_BIN="$4"
OUTPUT_FILE="$5"

ssh \
  -i "$SSH_KEY" \
  -o BatchMode=yes \
  -o StrictHostKeyChecking=accept-new \
  -o ConnectTimeout=10 \
  "${SSH_USER}@${SERVER_IP}" \
  "sudo ${UNSHADOW_BIN} /etc/passwd /etc/shadow" > "$OUTPUT_FILE"
