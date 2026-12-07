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
PAM_ZXCVBN_DST="/usr/local/sbin/passguard-zxcvbn-pam"
CREATE_HELPER_DST="/usr/local/sbin/passguard-create-user"
PAM_FILE="/etc/pam.d/common-password"

if [[ "$EUID" -ne 0 ]]; then
  echo "[!] Please run with sudo: sudo bash $0 <ssh_user> [auditor_ip]"
  exit 1
fi

if ! id "$SSH_USER" &>/dev/null; then
  echo "[!] SSH user '$SSH_USER' does not exist on this system."
  exit 1
fi

echo "[1/8] Installing required packages (libpam-pwquality, libpwquality-tools, openssh-server, john, python3)..."
apt-get update -qq
apt-get install -y libpam-pwquality libpwquality-tools openssh-server john python3 python3-venv

# Install zxcvbn for the PAM hook (prefer apt python3-zxcvbn, fallback to isolated venv)
if ! python3 -c "import zxcvbn" &>/dev/null; then
  if apt-cache show python3-zxcvbn &>/dev/null; then
    apt-get install -y python3-zxcvbn
  fi
fi

if ! python3 -c "import zxcvbn" &>/dev/null; then
  echo "    Installing zxcvbn into /opt/passguard-pam-venv..."
  python3 -m venv /opt/passguard-pam-venv
  /opt/passguard-pam-venv/bin/pip install --quiet zxcvbn
fi

UNSHADOW_BIN="$(command -v unshadow || true)"
if [[ -z "$UNSHADOW_BIN" ]]; then
  echo "[!] Could not find 'unshadow' binary after installing john."
  exit 1
fi
echo "    Found unshadow at: $UNSHADOW_BIN"

echo "[2/8] Creating 6 legacy test accounts (weak, medium, strong) with SHA-512 hashes..."
# Temporarily strip our PAM zxcvbn hook if re-running setup_server.sh so chpasswd sets weak legacy users cleanly
if [[ -f "$PAM_FILE" ]]; then
  sed -i '/passguard-zxcvbn-pam/d' "$PAM_FILE"
fi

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

echo "[3/8] Configuring password aging (chage) on test accounts..."
chage -m 1 -M 30 -W 7 pg_weak1
chage -m 1 -M 90 -W 14 pg_strong1
echo "    Applied password aging:"
echo "      - pg_weak1:   min 1d, max 30d, warn 7d"
echo "      - pg_strong1: min 1d, max 90d, warn 14d"

echo "[4/8] Installing proactive PAM zxcvbn hook (${PAM_ZXCVBN_DST})..."
cp "$SCRIPT_DIR/passguard-zxcvbn-pam" "$PAM_ZXCVBN_DST"
chown root:root "$PAM_ZXCVBN_DST"
chmod 755 "$PAM_ZXCVBN_DST"
if printf 'password123\0' | "$PAM_ZXCVBN_DST" >/dev/null 2>&1; then
  echo "[!] Unexpected: passguard-zxcvbn-pam accepted 'password123'!"
  exit 1
fi
echo "    Verified ${PAM_ZXCVBN_DST} (blocks score < 3/4 and prints crack times)."

echo "[5/8] Applying PAM policy (pwquality + zxcvbn + sha512)..."
cp "$SCRIPT_DIR/pwquality.conf" /etc/security/pwquality.conf
chmod 644 /etc/security/pwquality.conf

if [[ -f "$PAM_FILE" ]]; then
  if [[ ! -f "${PAM_FILE}.passguard.bak" ]]; then
    cp "$PAM_FILE" "${PAM_FILE}.passguard.bak"
  fi
  if grep -q "pam_unix.so" "$PAM_FILE"; then
    sed -i 's/\byescrypt\b/sha512/g' "$PAM_FILE"
  fi
  if ! grep -q "pam_pwquality.so" "$PAM_FILE"; then
    sed -i '0,/pam_unix.so/s//pam_pwquality.so retry=3\npassword\t[success=1 default=ignore]\tpam_unix.so/' "$PAM_FILE"
  fi
  sed -i '/passguard-zxcvbn-pam/d' "$PAM_FILE"
  sed -i '/pam_unix\.so/i password\trequisite\tpam_exec.so expose_authtok stdout /usr/local/sbin/passguard-zxcvbn-pam' "$PAM_FILE"
fi
echo "    PAM policy active: pwquality (minlen=12, 4 classes, dictcheck) + zxcvbn (>=3/4) + sha512."

echo "[6/8] Installing restricted remote account-creation helper (${CREATE_HELPER_DST})..."
cp "$SCRIPT_DIR/passguard-create-user" "$CREATE_HELPER_DST"
chown root:root "$CREATE_HELPER_DST"
chmod 755 "$CREATE_HELPER_DST"
echo "    Installed ${CREATE_HELPER_DST} (enforces pg_* prefix + pwquality + zxcvbn + SHA-512 + chage)."

echo "[7/8] Installing restricted sudoers rule (/etc/sudoers.d/passguard)..."
cat > /etc/sudoers.d/passguard <<EOF
# PassGuard — allow SSH auditor user to run unshadow and passguard-create-user only
${SSH_USER} ALL=(root) NOPASSWD: ${UNSHADOW_BIN} /etc/passwd /etc/shadow, ${CREATE_HELPER_DST}
EOF
chmod 440 /etc/sudoers.d/passguard
visudo -c -f /etc/sudoers.d/passguard
echo "    Sudoers rule installed and verified for user '${SSH_USER}'."

echo "[8/8] Enabling OpenSSH server..."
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
echo "Test CLI proactive zxcvbn + PAM:  sudo adduser pg_test"
echo "Test password change rejection:   su - pg_weak1 -c passwd"
echo "Verify password aging:            sudo chage -l pg_weak1"
echo "Verify sudoers scope:             sudo -l -U ${SSH_USER}"
echo "This VM's IP addresses:           $(hostname -I)"
