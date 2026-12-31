"""WebGuard Flask entrypoint (auto-detected by Vercel)."""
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
    # Visit /api/health?ping=1 to test the live Neon connection & create tables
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

    try:
        result = scan_target(raw)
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

    # Save to Neon Postgres if configured (never crash a scan over a DB hiccup)
    result["db_saved"] = False
    if db.is_db_configured():
        try:
            meta = db.save_scan(result)
            result.update(meta)
            result["share_url"] = f"/report/{meta['share_slug']}"
            result["db_saved"] = True
        except Exception:
            app.logger.exception("Failed to save scan for %s", result.get("final_url"))
            result["db_saved"] = False

    return jsonify(result)


if __name__ == "__main__":
    app.run(debug=True)