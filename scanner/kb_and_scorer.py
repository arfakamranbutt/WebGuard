"""Stack fingerprinting, copy-paste config snippets, and weighted A+–F grading."""

WEIGHTS = {
    "https": 20,
    "tls": 15,
    "csp": 15,
    "hsts": 12,
    "clickjacking": 10,
    "cookies": 10,
    "spf": 5,
    "dmarc": 5,
    "referrer": 4,
    "xcto": 2,
    "permissions": 2,
}

STATUS_FACTOR = {"Pass": 1.0, "Warning": 0.5, "Missing": 0.0}

SNIPPETS = {
    "hsts": {
        "nginx": 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
        "apache": 'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"',
        "vercel": '{"key": "Strict-Transport-Security", "value": "max-age=31536000; includeSubDomains"}',
        "nextjs": '{ key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" },',
    },
    "csp": {
        "nginx": "add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'\" always;",
        "apache": "Header always set Content-Security-Policy \"default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'\"",
        "vercel": "{\"key\": \"Content-Security-Policy\", \"value\": \"default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'\"}",
        "nextjs": "{ key: \"Content-Security-Policy\", value: \"default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'\" },",
    },
    "clickjacking": {
        "nginx": 'add_header X-Frame-Options "SAMEORIGIN" always;',
        "apache": 'Header always set X-Frame-Options "SAMEORIGIN"',
        "vercel": '{"key": "X-Frame-Options", "value": "SAMEORIGIN"}',
        "nextjs": '{ key: "X-Frame-Options", value: "SAMEORIGIN" },',
    },
    "xcto": {
        "nginx": 'add_header X-Content-Type-Options "nosniff" always;',
        "apache": 'Header always set X-Content-Type-Options "nosniff"',
        "vercel": '{"key": "X-Content-Type-Options", "value": "nosniff"}',
        "nextjs": '{ key: "X-Content-Type-Options", value: "nosniff" },',
    },
    "referrer": {
        "nginx": 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
        "apache": 'Header always set Referrer-Policy "strict-origin-when-cross-origin"',
        "vercel": '{"key": "Referrer-Policy", "value": "strict-origin-when-cross-origin"}',
        "nextjs": '{ key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },',
    },
    "permissions": {
        "nginx": 'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;',
        "apache": 'Header always set Permissions-Policy "camera=(), microphone=(), geolocation=()"',
        "vercel": '{"key": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=()"}',
        "nextjs": '{ key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },',
    },
}


def detect_stack(headers: dict[str, list[str]]) -> str:
    server = " ".join(headers.get("server", [])).lower()
    powered = " ".join(headers.get("x-powered-by", [])).lower()
    if "x-vercel-id" in headers or "vercel" in server:
        return "vercel"
    if "next.js" in powered:
        return "nextjs"
    if "nginx" in server:
        return "nginx"
    if "apache" in server:
        return "apache"
    if "cf-ray" in headers:
        return "cloudflare"
    return "unknown"


def attach_snippets(findings: list[dict]) -> list[dict]:
    for f in findings:
        f["snippets"] = SNIPPETS.get(f["check_key"], {}) if f["status"] != "Pass" else {}
    return findings


def calculate_grade(findings: list[dict]) -> tuple[int, str]:
    earned = 0.0
    possible = 0.0
    critical_fail = False
    has_serious_gap = False

    for f in findings:
        factor = STATUS_FACTOR.get(f["status"])
        if factor is None:  # N/A or Inconclusive excluded from denominator
            continue
        weight = WEIGHTS.get(f["check_key"], 0)
        possible += weight
        earned += weight * factor
        if f["check_key"] in ("https", "tls") and f["status"] == "Missing":
            critical_fail = True
        if f["status"] == "Missing" and f["severity"] in ("High", "Medium"):
            has_serious_gap = True

    score = round((earned / possible) * 100) if possible else 0
    if critical_fail:
        return min(score, 49), "F"
    if score >= 95 and not has_serious_gap:
        return score, "A+"
    if score >= 88:
        return score, "A"
    if score >= 78:
        return score, "B"
    if score >= 65:
        return score, "C"
    if score >= 50:
        return score, "D"
    return score, "F"