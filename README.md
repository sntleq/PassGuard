# PassGuard

A configuration-first password policy enforcement and account auditing lab built on two Kali Linux VMs.

- **VM 1 (`kali-server`):** Enforces OS-level password rules via `libpam-pwquality`, holds 6 legacy test accounts (`pg_weak1`..`pg_strong1`) with password aging (`chage`), locks down OpenSSH to key-only auth from `kali-auditor`'s static IP, and allows passwordless `sudo` strictly for `unshadow` and `/usr/local/sbin/passguard-create-user`.
- **VM 2 (`kali-auditor`):** Runs a unified single-page Flask dashboard combining:
  - **Stored Account Audit (Reactive):** Pulls SHA-512 hashes over SSH via `scripts/pull_unshadow.sh`, cracks weak/medium hashes with `Hashcat (-m 1800)`, and automatically scores every cracked password with `zxcvbn` to show crack-time estimates and weakness patterns.
  - **Account Registration Gate (Proactive):** Evaluates candidate `pg_*` accounts with `zxcvbn` first, blocks weak passwords before they ever reach `kali-server`, and provisions passing accounts over SSH via `passguard-create-user` (which double-checks `kali-server`'s PAM `pwquality` policy via `pwscore`, hashes with SHA-512, and applies `chage` aging).

---

## Project Structure

```text
PassGuard/
├── app.py                        # Single-page Flask dashboard (Audit + Proactive Registration)
├── audit_pipeline.py             # SSH -> Hashcat -> zxcvbn audit & proactive registration logic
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
    ├── common-password.snippet
    ├── passguard-create-user     # Restricted root helper (pg_* only, pwscore, SHA-512, chage)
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

1. **Reactive Account Audit:** Click **Run Account Audit** — pulls the 6 legacy `pg_*` accounts over SSH, cracks 5/6 with Hashcat, and displays each cracked account's `zxcvbn` score, estimated crack time, and detected weakness patterns while `pg_strong1` resists.
2. **Proactive Registration (Blocked):** Try registering `pg_alice` with `password123` — blocked immediately by `zxcvbn` with full crack-time estimates and feedback; account is never created on `kali-server`.
3. **Proactive Registration (Allowed):** Register `pg_alice` with a strong password (e.g., `K9!rT4#mW8$vP2&q`) — passes `zxcvbn` + `kali-server` PAM `pwquality` (`pwscore`), creates the real Linux account with SHA-512 + 90-day `chage` aging, and appears as **`RESISTED`** when you re-run **Run Account Audit**.
