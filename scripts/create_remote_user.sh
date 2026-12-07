#!/usr/bin/env bash
# PassGuard SSH wrapper — invokes /usr/local/sbin/passguard-create-user on kali-server.
# Reads username (line 1) and password (line 2) from stdin so no password ever appears in argv.
#
# Usage:
#   printf '%s\n%s\n' "$USERNAME" "$PASSWORD" | ./scripts/create_remote_user.sh <server_ip> <ssh_user> <ssh_key>

set -euo pipefail

if [[ "$#" -lt 3 ]]; then
  echo "Usage: $0 <server_ip> <ssh_user> <ssh_key>" >&2
  exit 2
fi

SERVER_IP="$1"
SSH_USER="$2"
SSH_KEY="$3"

ssh \
  -i "$SSH_KEY" \
  -o BatchMode=yes \
  -o StrictHostKeyChecking=accept-new \
  -o ConnectTimeout=10 \
  "${SSH_USER}@${SERVER_IP}" \
  "sudo /usr/local/sbin/passguard-create-user"
