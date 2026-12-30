"""WebGuard Flask entrypoint (auto-detected by Vercel)."""
import socket

from flask import Flask, jsonify, render_template, request
import requests

from scanner import BlockedAddress, scan_target

app = Flask(__name__)


@app.after_request
def add_security_headers(resp):
    # Dogfooding: harden WebGuard itself so scanning its own URL scores high.
    # ('unsafe-inline' can be removed once CSS/JS move to /static/ in Hour 6-8.)
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "base-uri 'self'; frame-ancestors 'none'"
    )
    return resp


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/scan", methods=["POST"])
def scan():
    data = request.get_json(silent=True)
    raw = data.get("url") if isinstance(data, dict) else None
    if not isinstance(raw, str):
        return jsonify({"error": "Please enter a website address."}), 400

    try:
        return jsonify(scan_target(raw))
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


if __name__ == "__main__":
    app.run(debug=True)