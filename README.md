# PassGuard

A configuration-first password policy enforcement and account auditing lab built on two Kali Linux VMs.

- **VM 1 (`kali-server`) — Proactive OS-Level Enforcement:**
  - Enforces password complexity via `libpam-pwquality` (`minlen=12`, upper/lower/digit/symbol, `dictcheck=1`).
  - Hooks **`zxcvbn`** directly into Linux PAM via `pam_exec.so expose_authtok stdout` (`/usr/local/sbin/passguard-zxcvbn-pam`): running `sudo adduser <user>` or `passwd` on `kali-server` prints the `zxcvbn` score, crack times, warnings, and suggestions in the terminal and **blocks** passwords below `3/4`.
  - Holds 6 legacy test accounts (`pg_weak1`..`pg_strong1`) with SHA-512 (`$6$`) hashes and `chage` aging.
  - Locks OpenSSH to key-only auth from `kali-auditor`'s static IP and restricts `sudoers` strictly to `unshadow` and `/usr/local/sbin/passguard-create-user`.
- **VM 2 (`kali-auditor`) — Single-Page Account Audit & Provisioning Dashboard:**
  - **Stored Account Audit (Reactive):** Pulls hashes over SSH (`sudo unshadow`), cracks weak SHA-512 hashes with `Hashcat (-m 1800)`, and scores every recovered password with `zxcvbn` for crack-time estimates and weakness feedback.
  - **Register Account (Proactive):** Uses a prefixed `pg_` input group to evaluate new accounts with `zxcvbn` first, blocks weak passwords before they reach `kali-server`, and creates passing accounts over SSH (double-checked against `kali-server`'s `pwquality` + `zxcvbn` rules + `chage` aging).

---

## Project Structure

```text
PassGuard/
├── app.py                        # Single-page Flask dashboard (Audit + Proactive Registration)
├── audit_pipeline.py             # SSH -> Hashcat -> zxcvbn audit & remote registration logic
├── scripts/
│   ├── pull_unshadow.sh          # SSH wrapper calling `sudo unshadow /etc/passwd /etc/shadow`
│   └── create_remote_user.sh     # SSH wrapper calling `sudo /usr/local/sbin/passguard-create-user`
├── templates/
│   ├── base.html
│   └── dashboard.html            # Unified dashboard (no tabs)
├── static/
│   └── style.css
├── demo_wordlist.txt             # Small fast wordlist for VM CPU demo (or swap to rockyou.txt)
├── requirements.txt
├── .env.example
└── kali-server/                  # Files for VM 1 (kali-server)
    ├── pwquality.conf            # minlen=12, u/l/d/o classes, dictcheck=1
    ├── passguard-zxcvbn-pam      # PAM pam_exec hook running zxcvbn on adduser/passwd
    ├── passguard-create-user     # Restricted root helper (pg_* only, pwscore + zxcvbn, SHA-512, chage)
    ├── common-password.snippet   # PAM stack reference
    ├── sudoers-passguard         # NOPASSWD for unshadow + passguard-create-user only
    ├── sshd-passguard.conf       # Key-only SSH restricted to kali-auditor IP
    └── setup_server.sh           # Automated setup script for kali-server
```

---

## 1. Two-VM Same-Laptop Network Setup (NAT + Host-Only)

Configure **both** VMs with two adapters:
- **Adapter 1:** **NAT** (internet access for `apt`, `git`, `pip`)
- **Adapter 2:** **Host-Only Adapter** (private static VM-to-VM network)

Assign static Host-Only IPs (replace `"Wired connection 2"` if `nmcli device status` shows another name):

**On `kali-server` (`192.168.56.10`):**
```bash
sudo nmcli con mod "Wired connection 2" ipv4.addresses 192.168.56.10/24 ipv4.method manual ipv4.never-default yes
sudo nmcli con up "Wired connection 2"
```

**On `kali-auditor` (`192.168.56.20`):**
```bash
sudo nmcli con mod "Wired connection 2" ipv4.addresses 192.168.56.20/24 ipv4.method manual ipv4.never-default yes
sudo nmcli con up "Wired connection 2"
```

---

## 2. Set Up VM 1 — `kali-server`

```bash
git clone <your-github-repo-url>
cd PassGuard/kali-server
sudo bash setup_server.sh kali
```

*(Re-run with `192.168.56.20` after copying the SSH key in Step 3.)*

---

## 3. Exchange SSH Keys & Lock Down SSH

**On `kali-auditor`:**
```bash
ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519
ssh-copy-id -i ~/.ssh/id_ed25519.pub kali@192.168.56.10
```

**Back on `kali-server`:**
```bash
cd ~/PassGuard/kali-server
sudo bash setup_server.sh kali 192.168.56.20
```

---

## 4. Set Up & Run VM 2 — `kali-auditor`

```bash
sudo apt update && sudo apt install -y pocl-opencl-icd hashcat python3-venv
git clone <your-github-repo-url>
cd PassGuard
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
chmod +x scripts/pull_unshadow.sh scripts/create_remote_user.sh
cp .env.example .env
python app.py
```

Open `http://127.0.0.1:5000` inside `kali-auditor` (or `http://192.168.56.20:5000` from your host browser).

---

## 5. Demo Walkthrough

1. **Proactive OS Enforcement on `kali-server` (`sudo adduser pg_cli`):**
   - Try `Qwerty12345!` (12 chars, upper/lower/digit/symbol—passes basic `pwquality`!) → intercepted by **`passguard-zxcvbn-pam`**, prints score, crack times, and keyboard-pattern warning in the terminal, and **REJECTS** it.
   - Try `V9!mK2#xP7$qL4&rT8` → prints `4/4 (Very Strong)` / `centuries`, **ACCEPTED**, and saves as SHA-512.
2. **Proactive Dashboard Registration (`http://127.0.0.1:5000/#register`):**
   - Type `alice` into the `pg_` input group with `password123` → **BLOCKED** by `zxcvbn` with full crack-time estimates and Feedback.
   - Try `K9!rT4#mW8$vP2&q` → passes `zxcvbn` + `kali-server` PAM `pwquality` and creates `pg_alice`.
3. **Reactive Account Audit (`http://127.0.0.1:5000`):**
   - Click **Run Account Audit** → cracks legacy weak/medium accounts with Hashcat and scores them with `zxcvbn`, while `pg_strong1`, `pg_cli`, and `pg_alice` show **`RESISTED`**.
