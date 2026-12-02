"""
PassGuard — Flask Web Dashboard (kali-auditor)

Two audit paths wired to existing security tools:
  1. Live Audit (/)         — Scores any candidate password instantly with zxcvbn.
  2. Account Audit (/audit) — Pulls hashes over SSH (unshadow), cracks with Hashcat,
                              and analyzes cracked passwords with pipal.
"""

from __future__ import annotations

import os
from dotenv import load_dotenv
from flask import Flask, render_template, request
from zxcvbn import zxcvbn

from audit_pipeline import AuditReport, run_account_audit

load_dotenv()

app = Flask(__name__)

SCORE_META = {
    0: {"label": "Very Weak", "css": "score-0"},
    1: {"label": "Weak", "css": "score-1"},
    2: {"label": "Fair", "css": "score-2"},
    3: {"label": "Strong", "css": "score-3"},
    4: {"label": "Very Strong", "css": "score-4"},
}


def get_config() -> dict:
    try:
        threshold = int(os.getenv("PASSGUARD_SCORE_THRESHOLD", "3"))
    except ValueError:
        threshold = 3
    threshold = max(0, min(4, threshold))

    return {
        "server_ip": os.getenv("PASSGUARD_SERVER_IP", "192.168.1.40"),
        "ssh_user": os.getenv("PASSGUARD_SSH_USER", "kali"),
        "ssh_key": os.getenv("PASSGUARD_SSH_KEY", "/home/kali/.ssh/id_ed25519"),
        "unshadow_bin": os.getenv("PASSGUARD_UNSHADOW_BIN", "/usr/sbin/unshadow"),
        "wordlist": os.getenv("PASSGUARD_WORDLIST", "./demo_wordlist.txt"),
        "user_prefix": os.getenv("PASSGUARD_USER_PREFIX", "pg_"),
        "score_threshold": threshold,
    }


@app.route("/", methods=["GET", "POST"])
def live_audit():
    cfg = get_config()
    threshold = cfg["score_threshold"]
    result = None

    if request.method == "POST":
        candidate = request.form.get("password", "")
        if candidate:
            # zxcvbn uses its own built-in dictionaries and pattern matchers (no external wordlist needed)
            raw = zxcvbn(candidate)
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

            result = {
                "score": score,
                "label": meta["label"],
                "css_class": meta["css"],
                "passed": score >= threshold,
                "threshold": threshold,
                "length": len(candidate),
                "guesses": f"{int(raw['guesses']):,}",
                "crack_online_throttled": crack_times["online_throttling_100_per_hour"],
                "crack_online_fast": crack_times["online_no_throttling_10_per_second"],
                "crack_offline_slow": crack_times["offline_slow_hashing_1e4_per_second"],
                "crack_offline_fast": crack_times["offline_fast_hashing_1e10_per_second"],
                "warning": feedback.get("warning") or "",
                "suggestions": feedback.get("suggestions") or [],
                "patterns": patterns,
            }

    return render_template(
        "live_audit.html",
        active_page="live",
        threshold=threshold,
        result=result,
    )


@app.route("/audit", methods=["GET", "POST"])
def account_audit():
    cfg = get_config()
    report: AuditReport | None = None

    # Allow quick demo-day override of server IP or wordlist from the dashboard form
    server_ip = cfg["server_ip"]
    wordlist = cfg["wordlist"]

    if request.method == "POST":
        server_ip = (request.form.get("server_ip") or cfg["server_ip"]).strip()
        wordlist = (request.form.get("wordlist") or cfg["wordlist"]).strip()
        report = run_account_audit(
            server_ip=server_ip,
            ssh_user=cfg["ssh_user"],
            ssh_key=cfg["ssh_key"],
            unshadow_bin=cfg["unshadow_bin"],
            wordlist=wordlist,
            user_prefix=cfg["user_prefix"],
        )

    return render_template(
        "account_audit.html",
        active_page="audit",
        cfg=cfg,
        server_ip=server_ip,
        wordlist=wordlist,
        report=report,
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
