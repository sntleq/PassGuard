#!/usr/bin/env bash
# PassGuard — kali-server automated setup script
# Run on VM 1 (kali-server) with sudo:
#   sudo bash setup_server.sh <ssh_user> [auditor_ip]
#
# Example:
#   sudo bash setup_server.sh kali 192.168.56.20
#
# Note: If [auditor_ip] is provided AND ~/.ssh/authorized_keys exists for <ssh_user>,
#       this script also locks down OpenSSH to key-only auth from that IP.
#       Otherwise it leaves SSH password auth on so you can run `ssh-copy-id` first.

set -euo pipefail

SSH_USER="${1:-kali}"
AUDITOR_IP="${2:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CREATE_HELPER_DST="/usr/local/sbin/passguard-create-user"

if [[ "$EUID" -ne 0 ]]; then
  echo "[!] Please run with sudo: sudo bash $0 <ssh_user> [auditor_ip]"
  exit 1
fi

if ! id "$SSH_USER" &>/dev/null; then
  echo "[!] SSH user '$SSH_USER' does not exist on this system."
  exit 1
fi

echo "[1/7] Installing required packages (libpam-pwquality, libpwquality-tools, openssh-server, john)..."
apt-get update -qq
apt-get install -y libpam-pwquality libpwquality-tools openssh-server john

UNSHADOW_BIN="$(command -v unshadow || true)"
if [[ -z "$UNSHADOW_BIN" ]]; then
  echo "[!] Could not find 'unshadow' binary after installing john."
  exit 1
fi
echo "    Found unshadow at: $UNSHADOW_BIN"

echo "[2/7] Creating 6 test accounts (weak, medium, strong) with SHA-512 hashes..."
# Created BEFORE enforcing strict PAM rules so weak legacy test passwords are set cleanly.
# Using `chpasswd -c SHA512` creates $6$ hashes compatible with Hashcat (-m 1800).
declare -A TEST_USERS=(
  ["pg_weak1"]="password123"
  ["pg_weak2"]="qwerty123"
  ["pg_weak3"]="letmein2024"
  ["pg_med1"]="Summer2024!"
  ["pg_med2"]="Welcome@2025"
  ["pg_strong1"]="V9!mK2#xP7\$qL4&rT8"
)

for user in pg_weak1 pg_weak2 pg_weak3 pg_med1 pg_med2 pg_strong1; do
  if ! id "$user" &>/dev/null; then
    useradd -m -s /bin/bash "$user"
    echo "    Created user: $user"
  else
    echo "    User exists: $user (updating password)"
  fi
  printf '%s:%s\n' "$user" "${TEST_USERS[$user]}" | chpasswd -c SHA512
done

echo "[3/7] Configuring password aging (chage) on test accounts..."
chage -m 1 -M 30 -W 7 pg_weak1
chage -m 1 -M 90 -W 14 pg_strong1
echo "    Applied password aging:"
echo "      - pg_weak1:   min 1d, max 30d, warn 7d"
echo "      - pg_strong1: min 1d, max 90d, warn 14d"

echo "[4/7] Applying PAM password policy (/etc/security/pwquality.conf & common-password)..."
cp "$SCRIPT_DIR/pwquality.conf" /etc/security/pwquality.conf
chmod 644 /etc/security/pwquality.conf

# Ensure pam_unix in /etc/pam.d/common-password uses sha512 instead of yescrypt
if [[ -f /etc/pam.d/common-password ]]; then
  cp /etc/pam.d/common-password /etc/pam.d/common-password.passguard.bak
  if grep -q "pam_unix.so" /etc/pam.d/common-password; then
    sed -i 's/\byescrypt\b/sha512/g' /etc/pam.d/common-password
  fi
  if ! grep -q "pam_pwquality.so" /etc/pam.d/common-password; then
    sed -i '0,/pam_unix.so/s//pam_pwquality.so retry=3\npassword\t[success=1 default=ignore]\tpam_unix.so/' /etc/pam.d/common-password
  fi
fi
echo "    PAM policy applied (minlen=12, upper/lower/digit/symbol, dictcheck=1)."

echo "[5/7] Installing restricted account-creation helper (${CREATE_HELPER_DST})..."
cp "$SCRIPT_DIR/passguard-create-user" "$CREATE_HELPER_DST"
chown root:root "$CREATE_HELPER_DST"
chmod 755 "$CREATE_HELPER_DST"
echo "    Installed ${CREATE_HELPER_DST} (enforces pg_* prefix + pwquality + SHA-512 + chage)."

echo "[6/7] Installing restricted sudoers rule (/etc/sudoers.d/passguard)..."
cat > /etc/sudoers.d/passguard <<EOF
# PassGuard — allow SSH auditor user to run unshadow and passguard-create-user only
${SSH_USER} ALL=(root) NOPASSWD: ${UNSHADOW_BIN} /etc/passwd /etc/shadow, ${CREATE_HELPER_DST}
EOF
chmod 440 /etc/sudoers.d/passguard
visudo -c -f /etc/sudoers.d/passguard
echo "    Sudoers rule installed and verified for user '${SSH_USER}'."

echo "[7/7] Enabling OpenSSH server..."
systemctl enable --now ssh

USER_HOME="$(getent passwd "$SSH_USER" | cut -d: -f6)"
AUTH_KEYS="${USER_HOME}/.ssh/authorized_keys"

if [[ -n "$AUDITOR_IP" ]]; then
  if [[ -s "$AUTH_KEYS" ]]; then
    mkdir -p /etc/ssh/sshd_config.d
    cat > /etc/ssh/sshd_config.d/passguard.conf <<EOF
# PassGuard — key-only SSH restricted to kali-auditor IP
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers ${SSH_USER}@${AUDITOR_IP}
EOF
    chmod 644 /etc/ssh/sshd_config.d/passguard.conf
    sshd -t
    systemctl reload ssh
    echo "    OpenSSH locked down: key-only auth, AllowUsers ${SSH_USER}@${AUDITOR_IP}."
  else
    echo "    [!] Skipping SSH lockdown because ${AUTH_KEYS} is empty or missing."
    echo "    Run this on kali-auditor FIRST:"
    echo "      ssh-copy-id -i ~/.ssh/id_ed25519.pub ${SSH_USER}@<this-vm-ip>"
    echo "    Then re-run:"
    echo "      sudo bash $0 ${SSH_USER} ${AUDITOR_IP}"
  fi
else
  echo "    OpenSSH is running. Once you copy kali-auditor's SSH key with ssh-copy-id,"
  echo "    lock down SSH by re-running:"
  echo "      sudo bash $0 ${SSH_USER} <kali-auditor-ip>"
fi

echo ""
echo "=== kali-server setup complete ==="
echo "Verify password aging:  sudo chage -l pg_weak1"
echo "Verify PAM rejection:   su - pg_weak1 -c passwd"
echo "Verify sudoers scope:   sudo -l -U ${SSH_USER}"
echo "This VM's IP addresses: $(hostname -I)"
