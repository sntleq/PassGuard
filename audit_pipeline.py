"""
PassGuard Account Audit Pipeline (kali-auditor)

End-to-end reactive audit flow using existing security tools:
  1. SSH wrapper (scripts/pull_unshadow.sh) -> pulls `sudo unshadow /etc/passwd /etc/shadow`
  2. Hashcat (-m 1800, SHA-512 crypt)       -> cracks stored account hashes against a wordlist
  3. zxcvbn                                 -> scores each cracked password for crack-time & weakness analysis
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from zxcvbn import zxcvbn


BASE_DIR = Path(__file__).resolve().parent
PULL_SCRIPT = BASE_DIR / "scripts" / "pull_unshadow.sh"
CREATE_USER_SCRIPT = BASE_DIR / "scripts" / "create_remote_user.sh"

SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9._:-]+$")
SAFE_USER_RE = re.compile(r"^[A-Za-z0-9._-]+$")
SAFE_BIN_RE = re.compile(r"^/[A-Za-z0-9._/-]+$")
SAFE_NEW_ACCOUNT_RE = re.compile(r"^pg[_-][a-z0-9_-]{1,28}$")

SCORE_META = {
    0: {"label": "Very Weak", "css": "score-0"},
    1: {"label": "Weak", "css": "score-1"},
    2: {"label": "Fair", "css": "score-2"},
    3: {"label": "Strong", "css": "score-3"},
    4: {"label": "Very Strong", "css": "score-4"},
}


@dataclass
class PasswordEvaluation:
    score: int
    label: str
    css_class: str
    passed: bool
    threshold: int
    length: int
    guesses: str
    crack_online_throttled: str
    crack_online_fast: str
    crack_offline_slow: str
    crack_offline_fast: str
    warning: str
    suggestions: List[str] = field(default_factory=list)
    patterns: List[dict] = field(default_factory=list)


@dataclass
class AccountResult:
    username: str
    hash_type: str
    cracked: bool
    plaintext: Optional[str] = None
    evaluation: Optional[PasswordEvaluation] = None
    note: Optional[str] = None


@dataclass
class AuditReport:
    ok: bool
    error: Optional[str] = None
    ran_at: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    server_ip: str = ""
    wordlist: str = ""
    accounts: List[AccountResult] = field(default_factory=list)
    logs: List[str] = field(default_factory=list)

    @property
    def total_count(self) -> int:
        return len(self.accounts)

    @property
    def cracked_count(self) -> int:
        return sum(1 for a in self.accounts if a.cracked)

    @property
    def uncracked_count(self) -> int:
        return self.total_count - self.cracked_count

    @property
    def crack_rate(self) -> float:
        if self.total_count == 0:
            return 0.0
        return round((self.cracked_count / self.total_count) * 100, 1)


@dataclass
class RegistrationResult:
    username: str
    status: str  # "created" | "blocked_zxcvbn" | "blocked_pam" | "error"
    message: str
    evaluation: Optional[PasswordEvaluation] = None


def evaluate_password(
    candidate: str,
    threshold: int = 3,
    user_inputs: Optional[List[str]] = None,
) -> PasswordEvaluation:
    """Score a plaintext password with zxcvbn and return structured crack-time analysis."""
    raw = zxcvbn(candidate, user_inputs=user_inputs or [])
    score = int(raw["score"])
    meta = SCORE_META.get(score, SCORE_META[0])
    crack_times = raw["crack_times_display"]
    feedback = raw["feedback"]

    patterns = []
    for match in raw.get("sequence", []):
        patterns.append(
            {
                "pattern": match.get("pattern", "unknown"),
                "dictionary": match.get("dictionary_name"),
                "length": len(match.get("token", "")),
            }
        )

    return PasswordEvaluation(
        score=score,
        label=meta["label"],
        css_class=meta["css"],
        passed=score >= threshold,
        threshold=threshold,
        length=len(candidate),
        guesses=f"{int(raw['guesses']):,}",
        crack_online_throttled=crack_times["online_throttling_100_per_hour"],
        crack_online_fast=crack_times["online_no_throttling_10_per_second"],
        crack_offline_slow=crack_times["offline_slow_hashing_1e4_per_second"],
        crack_offline_fast=crack_times["offline_fast_hashing_1e10_per_second"],
        warning=feedback.get("warning") or "",
        suggestions=feedback.get("suggestions") or [],
        patterns=patterns,
    )


def _detect_hash_type(hash_str: str) -> str:
    if hash_str.startswith("$6$"):
        return "SHA-512 ($6$)"
    if hash_str.startswith("$y$"):
        return "yescrypt ($y$)"
    if hash_str.startswith("$5$"):
        return "SHA-256 ($5$)"
    if hash_str.startswith("$1$"):
        return "MD5 ($1$)"
    return "Other"


def _resolve_path(path_setting: str) -> Path:
    expanded = os.path.expanduser(path_setting)
    p = Path(expanded)
    if not p.is_absolute():
        p = (BASE_DIR / p).resolve()
    return p


def _parse_unshadow_file(
    unshadow_path: Path, user_prefix: str
) -> List[tuple[str, str]]:
    """Return list of (username, hash_string) for accounts with real password hashes."""
    entries: List[tuple[str, str]] = []
    with unshadow_path.open("r", encoding="utf-8", errors="replace") as fh:
        for raw_line in fh:
            line = raw_line.strip()
            if not line or ":" not in line:
                continue
            parts = line.split(":")
            if len(parts) < 2:
                continue
            username, hash_str = parts[0], parts[1]
            # Skip locked, disabled, or passwordless system accounts
            if not hash_str or not hash_str.startswith("$"):
                continue
            if user_prefix and not username.startswith(user_prefix):
                continue
            entries.append((username, hash_str))
    return entries


def _parse_cracked_pairs(file_path: Path) -> Dict[str, str]:
    """Parse Hashcat `hash:plaintext` lines into a {hash: plaintext} dict."""
    cracked: Dict[str, str] = {}
    if not file_path.exists():
        return cracked
    with file_path.open("r", encoding="utf-8", errors="replace") as fh:
        for raw_line in fh:
            line = raw_line.rstrip("\r\n")
            if ":" not in line:
                continue
            hash_str, plaintext = line.split(":", 1)
            if hash_str:
                cracked[hash_str] = plaintext
    return cracked


def run_account_audit(
    server_ip: str,
    ssh_user: str,
    ssh_key: str,
    unshadow_bin: str,
    wordlist: str,
    user_prefix: str = "pg_",
    score_threshold: int = 3,
) -> AuditReport:
    report = AuditReport(ok=False, server_ip=server_ip, wordlist=wordlist)

    # Validate inputs before invoking external tools
    if not server_ip or not SAFE_HOST_RE.match(server_ip):
        report.error = f"Invalid server IP/hostname: {server_ip!r}"
        return report
    if not ssh_user or not SAFE_USER_RE.match(ssh_user):
        report.error = f"Invalid SSH username: {ssh_user!r}"
        return report
    if not unshadow_bin or not SAFE_BIN_RE.match(unshadow_bin):
        report.error = f"Invalid unshadow binary path: {unshadow_bin!r}"
        return report

    # Verify required tools exist on kali-auditor
    bash_bin = shutil.which("bash")
    ssh_bin = shutil.which("ssh")
    hashcat_bin = shutil.which("hashcat")

    missing = []
    if not bash_bin:
        missing.append("bash")
    if not ssh_bin:
        missing.append("ssh")
    if not hashcat_bin:
        missing.append("hashcat")

    if missing:
        report.error = (
            f"Missing required Kali tool(s): {', '.join(missing)}. "
            "Run the Account Audit from your kali-auditor VM where ssh and hashcat are installed."
        )
        return report

    if not PULL_SCRIPT.exists():
        report.error = f"SSH wrapper script not found at {PULL_SCRIPT}."
        return report

    ssh_key_path = _resolve_path(ssh_key)
    if not ssh_key_path.exists():
        report.error = (
            f"SSH private key not found at {ssh_key_path}. "
            "Generate one with `ssh-keygen -t ed25519` and copy it to kali-server with `ssh-copy-id`."
        )
        return report

    wordlist_path = _resolve_path(wordlist)
    if not wordlist_path.exists():
        report.error = f"Wordlist file not found at {wordlist_path}."
        return report

    with tempfile.TemporaryDirectory(prefix="passguard_") as tmp_dir:
        tmp = Path(tmp_dir)
        unshadow_file = tmp / "unshadow.txt"
        hashes_file = tmp / "sha512_hashes.txt"
        cracked_file = tmp / "cracked.txt"
        pot_file = tmp / "passguard.pot"

        # Step 1: Pull unshadow output over SSH
        report.logs.append(
            f"[1/3] Pulling account hashes from {ssh_user}@{server_ip} via {PULL_SCRIPT.name}..."
        )
        pull_cmd = [
            bash_bin,
            str(PULL_SCRIPT),
            server_ip,
            ssh_user,
            str(ssh_key_path),
            unshadow_bin,
            str(unshadow_file),
        ]
        try:
            pull_proc = subprocess.run(
                pull_cmd,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except subprocess.TimeoutExpired:
            report.error = (
                f"SSH connection to {server_ip} timed out after 30s. "
                "Verify both VMs are reachable on the Host-Only network."
            )
            return report

        if pull_proc.returncode != 0:
            stderr_msg = (pull_proc.stderr or pull_proc.stdout).strip()
            report.error = (
                f"SSH pull failed (exit {pull_proc.returncode}): "
                f"{stderr_msg or 'Unknown SSH error'}"
            )
            report.logs.append(f"    STDERR: {stderr_msg}")
            return report

        entries = _parse_unshadow_file(unshadow_file, user_prefix=user_prefix)
        if not entries:
            prefix_hint = (
                f" matching prefix '{user_prefix}'" if user_prefix else ""
            )
            report.error = (
                f"No hashed user accounts found{prefix_hint} in unshadow output. "
                "Confirm setup_server.sh was run on kali-server and check PASSGUARD_USER_PREFIX."
            )
            return report

        report.logs.append(
            f"    Pulled {len(entries)} target account(s)"
            + (f" (prefix='{user_prefix}')" if user_prefix else "")
            + "."
        )

        # Separate SHA-512 ($6$) hashes for Hashcat -m 1800
        sha512_hashes: List[str] = []
        seen_hashes: set[str] = set()
        non_sha512_count = 0

        for _, hash_str in entries:
            if hash_str.startswith("$6$"):
                if hash_str not in seen_hashes:
                    seen_hashes.add(hash_str)
                    sha512_hashes.append(hash_str)
            else:
                non_sha512_count += 1

        if non_sha512_count:
            report.logs.append(
                f"    Note: {non_sha512_count} account(s) use a non-SHA-512 hash (e.g. yescrypt) "
                "and cannot be cracked with Hashcat -m 1800."
            )

        cracked_map: Dict[str, str] = {}

        # Step 2: Run Hashcat (-m 1800) against SHA-512 hashes
        if sha512_hashes:
            hashes_file.write_text("\n".join(sha512_hashes) + "\n", encoding="utf-8")
            report.logs.append(
                f"[2/3] Running Hashcat (-m 1800) on {len(sha512_hashes)} SHA-512 hash(es) "
                f"with wordlist '{wordlist_path.name}'..."
            )
            hashcat_cmd = [
                hashcat_bin,
                "-m",
                "1800",
                "-a",
                "0",
                "--force",
                "--quiet",
                f"--potfile-path={pot_file}",
                f"--outfile={cracked_file}",
                "--outfile-format=1,2",
                str(hashes_file),
                str(wordlist_path),
            ]
            try:
                hc_proc = subprocess.run(
                    hashcat_cmd,
                    capture_output=True,
                    text=True,
                    timeout=300,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                report.error = (
                    "Hashcat timed out after 5 minutes. "
                    "Use a smaller demo wordlist (like demo_wordlist.txt) when running on VM CPU."
                )
                return report

            # Hashcat returns 0 when all hashes are cracked, 1 when wordlist is exhausted
            if hc_proc.returncode not in (0, 1):
                err_detail = (hc_proc.stderr or hc_proc.stdout).strip()
                tip = ""
                if "No devices found" in err_detail or "OpenCL" in err_detail:
                    tip = " Tip: Install CPU OpenCL on Kali with `sudo apt install -y pocl-opencl-icd`."
                report.error = (
                    f"Hashcat failed (exit {hc_proc.returncode}): {err_detail}.{tip}"
                )
                report.logs.append(f"    Hashcat error: {err_detail}")
                return report

            cracked_map.update(_parse_cracked_pairs(pot_file))
            cracked_map.update(_parse_cracked_pairs(cracked_file))
            report.logs.append(
                f"    Hashcat finished (exit {hc_proc.returncode}): "
                f"cracked {len(cracked_map)} unique hash(es)."
            )
        else:
            report.logs.append(
                "[2/3] Skipped Hashcat — no SHA-512 ($6$) hashes found in target accounts."
            )

        # Step 3: Enrich every cracked account with zxcvbn crack-time & weakness analysis
        cracked_scored = 0
        for username, hash_str in entries:
            hash_type = _detect_hash_type(hash_str)
            if hash_str in cracked_map:
                pt = cracked_map[hash_str]
                ev = evaluate_password(
                    pt, threshold=score_threshold, user_inputs=[username]
                )
                cracked_scored += 1
                report.accounts.append(
                    AccountResult(
                        username=username,
                        hash_type=hash_type,
                        cracked=True,
                        plaintext=pt,
                        evaluation=ev,
                    )
                )
            else:
                note = None
                if not hash_str.startswith("$6$"):
                    note = "Skipped by Hashcat -m 1800 (non-SHA-512 hash)"
                report.accounts.append(
                    AccountResult(
                        username=username,
                        hash_type=hash_type,
                        cracked=False,
                        note=note,
                    )
                )

        report.logs.append(
            f"[3/3] Scored {cracked_scored} cracked password(s) with zxcvbn for crack-time & weakness analysis."
        )

    report.ok = True
    return report


def register_remote_account(
    username_suffix: str,
    password: str,
    server_ip: str,
    ssh_user: str,
    ssh_key: str,
    user_prefix: str = "pg_",
    score_threshold: int = 3,
) -> RegistrationResult:
    """
    Proactively evaluate a new account's password with zxcvbn.
    - Joins user_prefix (e.g. 'pg_') + username_suffix (e.g. 'alice' -> 'pg_alice').
    - Blocks immediately if zxcvbn score < score_threshold.
    - Otherwise invokes the restricted SSH helper on kali-server, which also checks
      PAM pwquality (pwscore) + zxcvbn and provisions the Linux account with SHA-512 + chage.
    """
    prefix = user_prefix if user_prefix in ("pg_", "pg-") else "pg_"
    raw_suffix = username_suffix.strip().lower()
    if raw_suffix.startswith(prefix):
        raw_suffix = raw_suffix[len(prefix):]
    username = f"{prefix}{raw_suffix}"

    if not raw_suffix or not SAFE_NEW_ACCOUNT_RE.match(username):
        return RegistrationResult(
            username=username,
            status="error",
            message=(
                "Account name must contain only lowercase letters, digits, underscores, "
                f"or hyphens (resulting in e.g. {prefix}alice)."
            ),
        )

    if not password:
        return RegistrationResult(
            username=username,
            status="error",
            message="Password cannot be empty.",
        )

    if "\n" in password or "\r" in password:
        return RegistrationResult(
            username=username,
            status="error",
            message="Password cannot contain newline characters.",
        )

    evaluation = evaluate_password(
        password, threshold=score_threshold, user_inputs=[username, raw_suffix]
    )

    if not evaluation.passed:
        return RegistrationResult(
            username=username,
            status="blocked_zxcvbn",
            message=(
                f"Blocked before reaching kali-server: zxcvbn scored {evaluation.score}/4 "
                f"({evaluation.label}), below the required {score_threshold}/4 threshold."
            ),
            evaluation=evaluation,
        )

    if not server_ip or not SAFE_HOST_RE.match(server_ip):
        return RegistrationResult(
            username=username,
            status="error",
            message=f"Invalid server IP/hostname: {server_ip!r}",
            evaluation=evaluation,
        )
    if not ssh_user or not SAFE_USER_RE.match(ssh_user):
        return RegistrationResult(
            username=username,
            status="error",
            message=f"Invalid SSH username: {ssh_user!r}",
            evaluation=evaluation,
        )

    bash_bin = shutil.which("bash")
    ssh_bin = shutil.which("ssh")
    if not bash_bin or not ssh_bin:
        return RegistrationResult(
            username=username,
            status="error",
            message=(
                "Password passed zxcvbn, but ssh/bash is not available here. "
                "Run PassGuard from kali-auditor to create accounts on kali-server."
            ),
            evaluation=evaluation,
        )

    ssh_key_path = _resolve_path(ssh_key)
    if not ssh_key_path.exists():
        return RegistrationResult(
            username=username,
            status="error",
            message=f"Password passed zxcvbn, but SSH private key was not found at {ssh_key_path}.",
            evaluation=evaluation,
        )

    if not CREATE_USER_SCRIPT.exists():
        return RegistrationResult(
            username=username,
            status="error",
            message=f"SSH registration wrapper not found at {CREATE_USER_SCRIPT}.",
            evaluation=evaluation,
        )

    cmd = [
        bash_bin,
        str(CREATE_USER_SCRIPT),
        server_ip,
        ssh_user,
        str(ssh_key_path),
    ]
    try:
        proc = subprocess.run(
            cmd,
            input=f"{username}\n{password}\n",
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return RegistrationResult(
            username=username,
            status="error",
            message=f"SSH connection to {server_ip} timed out while creating '{username}'.",
            evaluation=evaluation,
        )

    if proc.returncode == 0:
        out_msg = (proc.stdout or "").strip() or (
            f"Account '{username}' created on kali-server."
        )
        return RegistrationResult(
            username=username,
            status="created",
            message=out_msg,
            evaluation=evaluation,
        )

    err_msg = (proc.stderr or proc.stdout or "Unknown SSH error").strip()
    if proc.returncode == 6 or "PAM" in err_msg:
        return RegistrationResult(
            username=username,
            status="blocked_pam",
            message=err_msg,
            evaluation=evaluation,
        )

    return RegistrationResult(
        username=username,
        status="error",
        message=f"Failed to create '{username}' on kali-server (exit {proc.returncode}): {err_msg}",
        evaluation=evaluation,
    )
