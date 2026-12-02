# PassGuard

A configuration-first password policy enforcement and auditing lab built on two Kali Linux VMs.

- **VM 1 (`kali-server`):** Enforces OS-level password rules via `libpam-pwquality`, holds 6 test accounts (`pg_weak1`..`pg_strong1`) with password aging (`chage`), locks down OpenSSH to key-only auth from `kali-auditor`'s IP, and allows passwordless `sudo` for `unshadow` only.
- **VM 2 (`kali-auditor`):** Runs the Flask dashboard combining:
  - **Live Audit (`/`):** Instant candidate password scoring with `zxcvbn` (no external wordlist needed).
  - **Account Audit (`/audit`):** Pulls hashes over SSH via `scripts/pull_unshadow.sh`, cracks SHA-512 hashes with `Hashcat (-m 1800)`, and generates a statistics report with `pipal`.

---

## Project Structure

```text
PassGuard/
├── app.py                        # Flask dashboard (Live Audit + Account Audit)
├── audit_pipeline.py             # Wires SSH wrapper -> Hashcat -> pipal
├── scripts/
│   └── pull_unshadow.sh          # SSH wrapper calling `sudo unshadow /etc/passwd /etc/shadow`
├── templates/
│   ├── base.html
│   ├── live_audit.html           # zxcvbn password form & crack-time display
│   └── account_audit.html        # Run Audit trigger, account table, pipal report
├── static/
│   └── style.css
├── demo_wordlist.txt             # Small fast wordlist for VM CPU demo (swap to rockyou.txt if desired)
├── requirements.txt
├── .env.example
└── kali-server/                  # Files for VM 1 (Teammate 1)
    ├── pwquality.conf            # minlen=12, u/l/d/o classes, dictcheck=1
    ├── common-password.snippet
    ├── sudoers-passguard         # NOPASSWD for unshadow only
    ├── sshd-passguard.conf       # Key-only SSH restricted to kali-auditor IP
    └── setup_server.sh           # Automated setup script for kali-server
```

---

## 1. Two-Laptop Wi-Fi Network Setup (Both VMs)

Because `kali-server` and `kali-auditor` run on **two separate laptops**:

1. In VirtualBox / VMware, set **both** Kali VMs' network adapter to **Bridged Adapter** (bridged to your laptop's Wi-Fi interface) — not Host-Only.
2. Connect both laptops to the same Wi-Fi network.
   - **Tip:** Campus/public Wi-Fi often enables *Client Isolation* (blocking laptop-to-laptop traffic). If `ping` fails, connect both laptops to a **phone mobile hotspot**.
3. On both VMs, check their IPs:
   ```bash
   ip a
   ```
4. From `kali-auditor`, confirm connectivity:
   ```bash
   ping -c 3 <kali-server-ip>
   ```

---

## 2. Set Up VM 1 — `kali-server` (Teammate 1)

Clone this repo onto `kali-server`, then run the setup script (replace `kali` if your username differs):

```bash
cd PassGuard/kali-server
sudo bash setup_server.sh kali
```

This automatically:
- Installs `libpam-pwquality`, `openssh-server`, and `john` (provides `unshadow`)
- Creates 6 test accounts (`pg_weak1`, `pg_weak2`, `pg_weak3`, `pg_med1`, `pg_med2`, `pg_strong1`) using **SHA-512 (`$6$`)** hashes so Hashcat (`-m 1800`) can crack them cleanly
- Configures password aging with `chage` on `pg_weak1` (30-day max) and `pg_strong1` (90-day max)
- Applies `/etc/security/pwquality.conf` (`minlen=12`, upper/lower/digit/symbol, `dictcheck=1`) and switches `common-password` from `yescrypt` to `sha512`
- Installs `/etc/sudoers.d/passguard` allowing `NOPASSWD` for `unshadow` only and verifies it with `visudo -c`
- Enables and starts `ssh`

> **Wait to lock down SSH until Step 3 below**, after `kali-auditor` copies its SSH public key.

---

## 3. Exchange SSH Keys & Lock Down SSH

### On `kali-auditor` (VM 2):
```bash
ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519
ssh-copy-id -i ~/.ssh/id_ed25519.pub kali@<kali-server-ip>
```

Test that passwordless `sudo unshadow` works (and that other `sudo` commands are denied):
```bash
ssh -i ~/.ssh/id_ed25519 kali@<kali-server-ip> "sudo /usr/sbin/unshadow /etc/passwd /etc/shadow | grep ^pg_"
```

### Back on `kali-server` (VM 1):
Now lock down OpenSSH to **key-only auth** restricted to `kali-auditor`'s IP:
```bash
cd PassGuard/kali-server
sudo bash setup_server.sh kali <kali-auditor-ip>
```

*(If your IP changes on demo day, just re-run that single command with the new `<kali-auditor-ip>`.)*

---

## 4. Set Up VM 2 — `kali-auditor` (Teammate 2)

1. Install CPU OpenCL so Hashcat runs smoothly inside a VM without a GPU:
   ```bash
   sudo apt update && sudo apt install -y pocl-opencl-icd hashcat pipal python3-venv
   ```
2. Clone the repo and create a Python virtual environment:
   ```bash
   cd PassGuard
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   chmod +x scripts/pull_unshadow.sh
   ```
3. Configure `.env`:
   ```bash
   cp .env.example .env
   nano .env
   ```
   Set `PASSGUARD_SERVER_IP` to `kali-server`'s current IP (and verify `PASSGUARD_SSH_USER`, `PASSGUARD_SSH_KEY`, and `PASSGUARD_UNSHADOW_BIN`).
4. Run the Flask dashboard:
   ```bash
   python app.py
   ```
   Open `http://127.0.0.1:5000` in the browser.

---

## 5. Demo-Day Walkthrough

1. **Show PAM policy enforcement on `kali-server`:**
   ```bash
   cat /etc/security/pwquality.conf
   su - pg_weak1 -c passwd   # Try setting "password123" -> rejected by pwquality
   ```
2. **Show password aging on `kali-server`:**
   ```bash
   sudo chage -l pg_weak1
   ```
3. **Show least-privilege sudoers & SSH lockdown on `kali-server`:**
   ```bash
   sudo cat /etc/sudoers.d/passguard
   sudo cat /etc/ssh/sshd_config.d/passguard.conf
   ```
4. **Show Live Audit (`http://127.0.0.1:5000/`):**
   - Test a weak password (`password123`) -> Score `0/4`, **FAIL**, instant crack time.
   - Test a strong passphrase (`correct-horse-92!battery-staple`) -> Score `4/4`, **PASS**.
5. **Show Account Audit (`http://127.0.0.1:5000/audit`):**
   - Click **Run Account Audit**.
   - With `demo_wordlist.txt`, 5 of 6 accounts (`pg_weak1`–`pg_weak3`, `pg_med1`–`pg_med2`) crack in a few seconds while `pg_strong1` resists, and the full `pipal` report renders below the table.
