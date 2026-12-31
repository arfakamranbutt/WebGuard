"""WebGuard Flask entrypoint (auto-detected by Vercel)."""
import os
import re
import socket

from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request
import requests

import db
from scanner import BlockedAddress, scan_target

load_dotenv()

app = Flask(__name__)

_SLUG_RE = re.compile(r"^[A-Za-z0-9_-]{6,32}$")
_DISCORD_WEBHOOK_RE = re.compile(
    r"^https://(discord\.com|discordapp\.com)/api/webhooks/\d+/[A-Za-z0-9_-]+$"
)

RATE_LIMIT_MAX = 10
RATE_LIMIT_WINDOW = 60


@app.after_request
def add_security_headers(resp):
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; base-uri 'self'; frame-ancestors 'none'"
    )
    return resp


def _client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",", 1)[0].strip()
    return request.remote_addr or "unknown"


def _apply_rate_limit(resp, remaining: int, reset_at: int):
    resp.headers["X-RateLimit-Limit"] = str(RATE_LIMIT_MAX)
    resp.headers["X-RateLimit-Remaining"] = str(remaining)
    resp.headers["X-RateLimit-Reset"] = str(reset_at)
    return resp


def _run_public_scan(raw_url: str):
    """Shared scan runner with DB rate limiting, saving, and clean HTTP errors."""
    rate_meta = None
    if db.is_db_configured():
        try:
            allowed, remaining, reset_at = db.check_rate_limit(
                _client_ip(), limit=RATE_LIMIT_MAX, window_seconds=RATE_LIMIT_WINDOW
            )
            rate_meta = (remaining, reset_at)
            if not allowed:
                resp = jsonify({"error": "Rate limit reached. Please wait a minute and try again."})
                return _apply_rate_limit(resp, 0, reset_at), 429
        except Exception:
            app.logger.exception("Rate limit check failed; continuing without block")

    try:
        result = scan_target(raw_url)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except BlockedAddress as exc:
        msg = str(exc) or "For safety, WebGuard only scans public websites."
        return jsonify({"error": msg}), 400
    except requests.exceptions.TooManyRedirects:
        return jsonify({"error": "The website redirected too many times and could not be scanned."}), 502
    except requests.exceptions.Timeout:
        return jsonify({"error": "The website took too long to respond. Please try again."}), 504
    except (requests.exceptions.ConnectionError, socket.gaierror, UnicodeError):
        return jsonify({"error": "Could not reach that website. Check the spelling and availability."}), 502
    except (requests.exceptions.RequestException, OSError):
        return jsonify({"error": "The website could not be scanned."}), 502

    result["db_saved"] = False
    if db.is_db_configured():
        try:
            meta = db.save_scan(result)
            result.update(meta)
            result["share_url"] = f"/report/{meta['share_slug']}"
            result["db_saved"] = True
        except Exception:
            app.logger.exception("Failed to save scan for %s", result.get("final_url"))

    resp = jsonify(result)
    if rate_meta:
        _apply_rate_limit(resp, rate_meta[0], rate_meta[1])
    return resp, 200


def _send_discord_alert(webhook_url: str, domain: str, prev_score: int | None,
                        new_score: int, new_grade: str, tls_days_left: int | None,
                        share_slug: str | None) -> bool:
    """Post a clean alert embed to Discord when a score drops or SSL expires soon."""
    reasons = []
    if prev_score is not None and new_score < prev_score:
        reasons.append(f"Score dropped from **{prev_score}** → **{new_score}** ({new_grade})")
    if tls_days_left is not None and tls_days_left < 14:
        reasons.append(f"SSL certificate expires in **{tls_days_left} day(s)**")
    if not reasons:
        return False

    base_url = request.host_url.rstrip("/")
    report_link = f"{base_url}/report/{share_slug}" if share_slug else base_url
    payload = {
        "embeds": [{
            "title": f"WebGuard Alert: {domain}",
            "description": "\n".join(reasons),
            "color": 15158332,
            "url": report_link,
            "footer": {"text": "WebGuard Daily Monitor"},
        }]
    }
    try:
        r = requests.post(webhook_url, json=payload, timeout=5)
        return r.status_code < 300
    except requests.exceptions.RequestException:
        app.logger.exception("Failed to send Discord alert for %s", domain)
        return False


@app.route("/")
def index():
    return render_template("index.html", initial_report=None)


@app.route("/report/<slug>")
def view_report(slug):
    if not _SLUG_RE.fullmatch(slug) or not db.is_db_configured():
        return render_template("index.html", initial_report=None), 404
    try:
        report = db.get_report_by_slug(slug)
    except Exception:
        app.logger.exception("Failed to load report %s", slug)
        return render_template("index.html", initial_report=None), 500
    if not report:
        return render_template("index.html", initial_report=None), 404
    return render_template("index.html", initial_report=report)


@app.route("/api/health")
def health():
    configured = db.is_db_configured()
    payload = {"status": "ok", "db_configured": configured}
    if configured and request.args.get("ping") == "1":
        try:
            payload["db_connected"] = db.ping_db()
        except Exception as exc:
            app.logger.exception("Database ping failed")
            payload["db_connected"] = False
            payload["db_error"] = str(exc)[:200]
            return jsonify(payload), 500
    return jsonify(payload)


@app.route("/api/history/<domain>")
def domain_history(domain):
    if not db.is_db_configured():
        return jsonify({"domain": domain, "history": []})
    try:
        history = db.get_domain_history(domain)
        return jsonify({"domain": domain, "history": history})
    except Exception:
        app.logger.exception("Failed to load history for %s", domain)
        return jsonify({"error": "Could not load scan history."}), 500


@app.route("/api/scan", methods=["POST"])
def scan():
    data = request.get_json(silent=True)
    raw = data.get("url") if isinstance(data, dict) else None
    if not isinstance(raw, str):
        return jsonify({"error": "Please enter a website address."}), 400
    return _run_public_scan(raw)


@app.route("/api/v1/scan", methods=["GET"])
def api_v1_scan():
    raw = request.args.get("url", "")
    if not raw.strip():
        return jsonify({"error": "Missing query parameter: ?url=example.com"}), 400
    return _run_public_scan(raw)


@app.route("/api/watch", methods=["POST"])
def watch_domain():
    if not db.is_db_configured():
        return jsonify({"error": "Database is not configured."}), 503

    data = request.get_json(silent=True) or {}
    domain = (data.get("domain") or "").strip()
    webhook = (data.get("webhook_url") or "").strip() or None
    last_score = data.get("last_score")

    if not domain or "." not in domain:
        return jsonify({"error": "Please provide a valid domain name."}), 400
    if webhook and not _DISCORD_WEBHOOK_RE.fullmatch(webhook):
        return jsonify({"error": "Webhook URL must be a valid Discord webhook URL (https://discord.com/api/webhooks/...)."}), 400

    try:
        row = db.upsert_watch(domain, webhook, int(last_score) if isinstance(last_score, int) else None)
        return jsonify({
            "ok": True,
            "domain": row["domain"],
            "alerts_enabled": bool(row["webhook_url"]),
        })
    except Exception:
        app.logger.exception("Failed to save watch for %s", domain)
        return jsonify({"error": "Could not save monitoring settings."}), 500


@app.route("/api/cron/rescan", methods=["GET"])
def cron_rescan():
    secret = (os.environ.get("CRON_SECRET") or "").strip()
    auth = request.headers.get("Authorization", "")
    if not secret or auth != f"Bearer {secret}":
        return jsonify({"error": "Unauthorized"}), 401

    if not db.is_db_configured():
        return jsonify({"error": "Database is not configured."}), 503

    checked = []
    alerts_sent = 0
    for item in db.get_watched_domains(limit=20):
        domain = item["domain"]
        prev_score = item["last_score"]
        try:
            result = scan_target(f"https://{domain}")
            meta = db.save_scan(result)
            db.update_watch_result(domain, result["score"])
            sent = False
            if item["webhook_url"]:
                sent = _send_discord_alert(
                    item["webhook_url"],
                    domain,
                    prev_score,
                    result["score"],
                    result["grade"],
                    result.get("tls_days_left"),
                    meta.get("share_slug"),
                )
                if sent:
                    alerts_sent += 1
            checked.append({"domain": domain, "score": result["score"], "grade": result["grade"], "alerted": sent})
        except Exception as exc:
            app.logger.exception("Cron rescan failed for %s", domain)
            checked.append({"domain": domain, "error": str(exc)[:120]})

    return jsonify({"checked": len(checked), "alerts_sent": alerts_sent, "results": checked})


if __name__ == "__main__":
    app.run(debug=True)