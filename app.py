"""
PassGuard — Unified Password Policy & Account Audit Dashboard (kali-auditor)

Single-page dashboard (no tabs) combining:
  - Reactive Account Audit (POST /):
      SSH (sudo unshadow) -> Hashcat (-m 1800) -> zxcvbn crack-time & weakness analysis
  - Proactive Account Registration (POST /register):
      zxcvbn gate -> SSH (sudo passguard-create-user) -> PAM pwquality + zxcvbn + SHA-512 + chage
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

_last_report: Optional[AuditReport] = None


def get_config() -> dict:
    try:
        threshold = int(os.getenv("PASSGUARD_SCORE_THRESHOLD", "3"))
    except ValueError:
        threshold = 3
    threshold = max(0, min(4, threshold))

    user_prefix = os.getenv("PASSGUARD_USER_PREFIX", "pg_")
    reg_prefix = user_prefix if user_prefix in ("pg_", "pg-") else "pg_"

    return {
        "server_ip": os.getenv("PASSGUARD_SERVER_IP", "192.168.56.10"),
        "ssh_user": os.getenv("PASSGUARD_SSH_USER", "kali"),
        "ssh_key": os.getenv("PASSGUARD_SSH_KEY", "/home/kali/.ssh/id_ed25519"),
        "unshadow_bin": os.getenv("PASSGUARD_UNSHADOW_BIN", "/usr/sbin/unshadow"),
        "wordlist": os.getenv("PASSGUARD_WORDLIST", "./demo_wordlist.txt"),
        "user_prefix": user_prefix,
        "reg_prefix": reg_prefix,
        "score_threshold": threshold,
    }


def _render_dashboard(
    cfg: dict,
    server_ip: Optional[str] = None,
    wordlist: Optional[str] = None,
    report: Optional[AuditReport] = None,
    reg_result: Optional[RegistrationResult] = None,
    reg_suffix: str = "",
    scroll_to: str = "",
):
    return render_template(
        "dashboard.html",
        cfg=cfg,
        server_ip=server_ip or cfg["server_ip"],
        wordlist=wordlist or cfg["wordlist"],
        report=report,
        reg_result=reg_result,
        reg_suffix=reg_suffix,
        scroll_to=scroll_to,
    )


@app.route("/", methods=["GET", "POST"])
def dashboard():
    global _last_report
    cfg = get_config()
    server_ip = cfg["server_ip"]
    wordlist = cfg["wordlist"]

    if request.method == "POST":
        server_ip = (request.form.get("server_ip") or cfg["server_ip"]).strip()
        wordlist = (request.form.get("wordlist") or cfg["wordlist"]).strip()
        _last_report = run_account_audit(
            server_ip=server_ip,
            ssh_user=cfg["ssh_user"],
            ssh_key=cfg["ssh_key"],
            unshadow_bin=cfg["unshadow_bin"],
            wordlist=wordlist,
            user_prefix=cfg["user_prefix"],
            score_threshold=cfg["score_threshold"],
        )

    return _render_dashboard(
        cfg=cfg,
        server_ip=server_ip,
        wordlist=wordlist,
        report=_last_report,
    )


@app.route("/register", methods=["POST"])
def register_account():
    cfg = get_config()
    server_ip = (request.form.get("server_ip") or cfg["server_ip"]).strip()
    username_suffix = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""

    reg_result = register_remote_account(
        username_suffix=username_suffix,
        password=password,
        server_ip=server_ip,
        ssh_user=cfg["ssh_user"],
        ssh_key=cfg["ssh_key"],
        user_prefix=cfg["reg_prefix"],
        score_threshold=cfg["score_threshold"],
    )

    return _render_dashboard(
        cfg=cfg,
        server_ip=server_ip,
        report=_last_report,
        reg_result=reg_result,
        reg_suffix="" if reg_result.status == "created" else username_suffix,
        scroll_to="register",
    )


@app.route("/audit", methods=["GET", "POST"])
def legacy_audit_redirect():
    if request.method == "POST":
        return dashboard()
    return redirect(url_for("dashboard"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
