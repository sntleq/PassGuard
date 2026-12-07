"""
PassGuard — Unified Password Policy & Account Audit Dashboard (kali-auditor)

Single-page dashboard combining:
  - Reactive Account Audit (POST /audit):
      SSH (sudo unshadow) -> Hashcat (-m 1800) -> zxcvbn crack-time & weakness analysis
  - Proactive Account Registration (POST /register):
      zxcvbn policy gate -> SSH (sudo passguard-create-user) -> PAM pwquality + useradd + chage
"""

from __future__ import annotations

import os
from typing import Optional

from dotenv import load_dotenv
from flask import Flask, redirect, render_template, request, url_for

from audit_pipeline import (
    AuditReport,
    RegistrationResult,
    register_remote_account,
    run_account_audit,
)

load_dotenv()

app = Flask(__name__)

# Keeps the latest audit report visible when registering a new user on the same page
_last_report: Optional[AuditReport] = None


def get_config() -> dict:
    try:
        threshold = int(os.getenv("PASSGUARD_SCORE_THRESHOLD", "3"))
    except ValueError:
        threshold = 3
    threshold = max(0, min(4, threshold))

    return {
        "server_ip": os.getenv("PASSGUARD_SERVER_IP", "192.168.56.10"),
        "ssh_user": os.getenv("PASSGUARD_SSH_USER", "kali"),
        "ssh_key": os.getenv("PASSGUARD_SSH_KEY", "/home/kali/.ssh/id_ed25519"),
        "unshadow_bin": os.getenv("PASSGUARD_UNSHADOW_BIN", "/usr/sbin/unshadow"),
        "wordlist": os.getenv("PASSGUARD_WORDLIST", "./demo_wordlist.txt"),
        "user_prefix": os.getenv("PASSGUARD_USER_PREFIX", "pg_"),
        "score_threshold": threshold,
    }


def _render_dashboard(
    cfg: dict,
    server_ip: Optional[str] = None,
    wordlist: Optional[str] = None,
    report: Optional[AuditReport] = None,
    reg_result: Optional[RegistrationResult] = None,
    reg_username: str = "",
    scroll_to: str = "",
):
    return render_template(
        "dashboard.html",
        cfg=cfg,
        server_ip=server_ip or cfg["server_ip"],
        wordlist=wordlist or cfg["wordlist"],
        report=report,
        reg_result=reg_result,
        reg_username=reg_username,
        scroll_to=scroll_to,
    )


@app.route("/", methods=["GET"])
def dashboard():
    cfg = get_config()
    return _render_dashboard(cfg=cfg, report=_last_report)


@app.route("/audit", methods=["GET", "POST"])
def account_audit():
    global _last_report
    if request.method == "GET":
        return redirect(url_for("dashboard"))

    cfg = get_config()
    server_ip = (request.form.get("server_ip") or cfg["server_ip"]).strip()
    wordlist = (request.form.get("wordlist") or cfg["wordlist"]).strip()

    report = run_account_audit(
        server_ip=server_ip,
        ssh_user=cfg["ssh_user"],
        ssh_key=cfg["ssh_key"],
        unshadow_bin=cfg["unshadow_bin"],
        wordlist=wordlist,
        user_prefix=cfg["user_prefix"],
        score_threshold=cfg["score_threshold"],
    )
    _last_report = report

    return _render_dashboard(
        cfg=cfg,
        server_ip=server_ip,
        wordlist=wordlist,
        report=report,
    )


@app.route("/register", methods=["POST"])
def register_account():
    cfg = get_config()
    server_ip = (request.form.get("server_ip") or cfg["server_ip"]).strip()
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    reg_result = register_remote_account(
        username=username,
        password=password,
        server_ip=server_ip,
        ssh_user=cfg["ssh_user"],
        ssh_key=cfg["ssh_key"],
        score_threshold=cfg["score_threshold"],
    )

    return _render_dashboard(
        cfg=cfg,
        server_ip=server_ip,
        report=_last_report,
        reg_result=reg_result,
        reg_username="" if reg_result.status == "created" else username,
        scroll_to="register",
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
