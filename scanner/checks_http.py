"""Quality-graded HTTP header, redirect, and cookie checks."""
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import re

MAX_AGE_RE = re.compile(r"(?:^|;)\s*max-age\s*=\s*(-?\d+)", re.IGNORECASE)
AUTH_COOKIE_RE = re.compile(r"(sess|auth|token|jwt|\bsid\b|login)", re.IGNORECASE)
JS_OK_COOKIE_RE = re.compile(r"(csrf|xsrf|theme|lang|locale|pref|consent)", re.IGNORECASE)

SAFE_REFERRER_POLICIES = {
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "no-referrer-when-downgrade",
}


def make_finding(check_key, check_name, status, severity, explanation,
                 why_it_matters, recommended_fix, evidence=""):
    return {
        "check_key": check_key,
        "check_name": check_name,
        "status": status,            # Pass | Warning | Missing | Inconclusive | N/A
        "severity": severity,        # Low | Medium | High
        "explanation": explanation,
        "why_it_matters": why_it_matters,
        "recommended_fix": recommended_fix,
        "evidence": evidence,
    }


def _parse_csp(csp_value: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for raw_part in csp_value.split(";"):
        tokens = raw_part.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        directives[name] = [t.lower() for t in tokens[1:]]
    return directives


def _cookie_is_expired(parts: list[str]) -> bool:
    for part in parts:
        m = MAX_AGE_RE.match(part)
        if m and int(m.group(1)) <= 0:
            return True
        if part.lower().startswith("expires="):
            raw_date = part.split("=", 1)[1].strip()
            try:
                dt = parsedate_to_datetime(raw_date)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                if dt <= datetime.now(timezone.utc):
                    return True
            except (TypeError, ValueError):
                pass
    return False


def check_https(final_url: str, http_probe: dict) -> dict:
    why = "On public Wi-Fi, unencrypted traffic lets attackers read or tamper with logins, messages, or orders."
    if not final_url.startswith("https://"):
        return make_finding(
            "https", "HTTPS & HTTP Redirect", "Missing", "High",
            "Your site loads without encryption, so data travels in plain text.",
            why,
            "Enable HTTPS (free via Let's Encrypt or your host) and redirect all HTTP traffic to HTTPS.",
            evidence=f"Final URL: {final_url}",
        )

    state = http_probe.get("state")
    if state == "serves_http":
        return make_finding(
            "https", "HTTPS & HTTP Redirect", "Warning", "Medium",
            "HTTPS works, but the plain HTTP version also loads without redirecting visitors to HTTPS.",
            why,
            "Add a permanent 301 redirect from http:// to https:// in your web server or hosting dashboard.",
            evidence=f"HTTP returned {http_probe.get('status_code')} without redirecting to HTTPS",
        )

    ev = (f"HTTPS active; HTTP -> {http_probe.get('location')}"
          if state == "redirects_https" else "HTTPS active (port 80 did not respond)")
    return make_finding(
        "https", "HTTPS & HTTP Redirect", "Pass", "High",
        "Your website uses an encrypted HTTPS connection and does not expose plain HTTP pages.",
        why, "No action needed. Keep automatic certificate renewal active.", evidence=ev,
    )


def check_hsts(final_url: str, headers: dict[str, list[str]]) -> dict:
    why = "Without HSTS, a network attacker can downgrade a visitor's first request from HTTPS to unsafe HTTP."
    fix = "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' once all subdomains use HTTPS."
    values = headers.get("strict-transport-security", [])
    raw = " | ".join(values)

    if not values or not final_url.startswith("https://"):
        return make_finding(
            "hsts", "Always-Use-HTTPS Rule (HSTS)", "Missing", "Medium",
            "Your site does not instruct browsers to strictly enforce HTTPS on future visits.",
            why, fix, evidence=raw or "Header absent (or page served over HTTP)",
        )

    match = MAX_AGE_RE.search(values[0])
    if not match:
        return make_finding(
            "hsts", "Always-Use-HTTPS Rule (HSTS)", "Warning", "Medium",
            "An HSTS header is present, but it is missing a valid max-age directive so browsers ignore it.",
            why, fix, evidence=raw,
        )

    max_age = int(match.group(1))
    if max_age == 0:
        return make_finding(
            "hsts", "Always-Use-HTTPS Rule (HSTS)", "Warning", "Medium",
            "HSTS is explicitly switched off because max-age is set to 0.",
            why, fix, evidence=raw,
        )
    if max_age < 31536000:
        days = max_age // 86400
        return make_finding(
            "hsts", "Always-Use-HTTPS Rule (HSTS)", "Warning", "Medium",
            f"HSTS is enabled, but only lasts {days} day(s); recommended minimum is 1 year (31536000 seconds).",
            why, fix, evidence=raw,
        )

    has_sub = "includesubdomains" in values[0].lower()
    note = ("Strong HSTS policy (1+ year"
            + (", includes subdomains)." if has_sub else "; consider adding includeSubDomains)."))
    return make_finding("hsts", "Always-Use-HTTPS Rule (HSTS)", "Pass", "Medium",
                        note, why, "No action needed.", evidence=raw)


def check_csp(headers: dict[str, list[str]]) -> dict:
    why = "A strict CSP stops injected malicious scripts (XSS) from running inside your visitors' browsers."
    fix = "Deploy a tested Content-Security-Policy restricting script-src and default-src without 'unsafe-inline'."
    values = headers.get("content-security-policy", [])
    report_only = headers.get("content-security-policy-report-only", [])

    if not values:
        if report_only:
            return make_finding(
                "csp", "Content Security Policy (CSP)", "Warning", "Medium",
                "CSP is only in Report-Only mode—it logs violations without blocking malicious scripts.",
                why, fix, evidence=report_only[0][:240],
            )
        return make_finding(
            "csp", "Content Security Policy (CSP)", "Missing", "Medium",
            "Your site sends no Content-Security-Policy telling browsers which scripts are trusted.",
            why, fix, evidence="Header absent",
        )

    # Intersecting multiple CSP headers is valid; inspect combined policy conservatively
    directives = _parse_csp("; ".join(values))
    effective = directives.get("script-src") or directives.get("default-src")
    evidence = values[0][:240]

    if not effective:
        return make_finding(
            "csp", "Content Security Policy (CSP)", "Warning", "Medium",
            "A CSP header exists, but defines neither script-src nor default-src (for example, only frame-ancestors), so XSS is not mitigated.",
            why, fix, evidence=evidence,
        )

    weak = []
    if "'unsafe-inline'" in effective and not any(t.startswith(("'nonce-", "'sha")) for t in effective):
        weak.append("'unsafe-inline'")
    if "'unsafe-eval'" in effective:
        weak.append("'unsafe-eval'")
    if "*" in effective or "https:" in effective or "http:" in effective:
        weak.append("wildcard/broad scheme")
    if "data:" in effective:
        weak.append("data:")

    if weak:
        return make_finding(
            "csp", "Content Security Policy (CSP)", "Warning", "Medium",
            f"CSP is present, but its script policy is weakened by: {', '.join(weak)}.",
            why, "Replace broad rules with explicit trusted origins, nonces, or hashes and test before enforcing.",
            evidence=evidence,
        )

    return make_finding(
        "csp", "Content Security Policy (CSP)", "Pass", "Medium",
        "Your site enforces a Content-Security-Policy restricting script sources without obvious weak keywords.",
        why, "No action needed. Re-test whenever adding new third-party scripts.", evidence=evidence,
    )


def check_frame_options(headers: dict[str, list[str]]) -> dict:
    why = "Clickjacking hides your site under invisible frames so visitors accidentally click malicious buttons."
    fix = "Add 'X-Frame-Options: SAMEORIGIN' and/or CSP \"frame-ancestors 'self'\"."

    # 1. Modern CSP frame-ancestors takes precedence
    csp_vals = headers.get("content-security-policy", [])
    if csp_vals:
        fa = _parse_csp("; ".join(csp_vals)).get("frame-ancestors")
        if fa is not None:
            if not fa or any(t in ("*", "http:", "https:") for t in fa):
                return make_finding(
                    "clickjacking", "Clickjacking Protection", "Warning", "Medium",
                    "CSP frame-ancestors is too broad (wildcard or open scheme), allowing any site to embed yours.",
                    why, fix, evidence=f"frame-ancestors {' '.join(fa)}",
                )
            return make_finding(
                "clickjacking", "Clickjacking Protection", "Pass", "Medium",
                "CSP frame-ancestors restricts which sites can embed your pages.",
                why, "No action needed.", evidence=f"frame-ancestors {' '.join(fa)}",
            )

    # 2. Classic X-Frame-Options fallback (handles duplicate headers cleanly)
    xfo_vals = headers.get("x-frame-options", [])
    if not xfo_vals:
        return make_finding(
            "clickjacking", "Clickjacking Protection", "Missing", "Medium",
            "No header prevents other websites from embedding your pages inside hidden frames.",
            why, fix, evidence="Neither X-Frame-Options nor CSP frame-ancestors present",
        )

    tokens = {tok.strip().upper() for v in xfo_vals for tok in v.split(",") if tok.strip()}
    ev = " | ".join(xfo_vals)
    if tokens and tokens.issubset({"DENY", "SAMEORIGIN"}):
        return make_finding(
            "clickjacking", "Clickjacking Protection", "Pass", "Medium",
            "Your site blocks unauthorized framing using X-Frame-Options.",
            why, "No action needed.", evidence=ev,
        )

    return make_finding(
        "clickjacking", "Clickjacking Protection", "Warning", "Medium",
        "X-Frame-Options is present, but contains an obsolete or conflicting value (e.g., ALLOW-FROM).",
        why, fix, evidence=ev,
    )


def check_xcto(headers: dict[str, list[str]]) -> dict:
    why = "Without nosniff, a browser may guess a file's type and execute an uploaded file as a script."
    fix = "Add 'X-Content-Type-Options: nosniff'."
    vals = headers.get("x-content-type-options", [])
    if not vals:
        return make_finding("xcto", "MIME-Sniffing Protection (X-Content-Type-Options)",
                            "Missing", "Low", "Your site does not prevent browsers from guessing file types.",
                            why, fix, evidence="Header absent")
    ev = " | ".join(vals)
    if all(v.strip().lower() == "nosniff" for v in vals):
        return make_finding("xcto", "MIME-Sniffing Protection (X-Content-Type-Options)",
                            "Pass", "Low", "Browsers are instructed to strictly trust declared file types.",
                            why, "No action needed.", evidence=ev)
    return make_finding("xcto", "MIME-Sniffing Protection (X-Content-Type-Options)",
                        "Warning", "Low", "Header is present but not strictly set to 'nosniff'.",
                        why, fix, evidence=ev)


def check_referrer_policy(headers: dict[str, list[str]]) -> dict:
    why = "Full page URLs in Referer headers can leak private IDs, tokens, or search terms to third-party sites."
    fix = "Add 'Referrer-Policy: strict-origin-when-cross-origin'."
    vals = headers.get("referrer-policy", [])
    if not vals:
        return make_finding("referrer", "Referrer Policy", "Missing", "Low",
                            "No Referrer-Policy is set, so your site relies on browser defaults.",
                            why, fix, evidence="Header absent")
    # Per spec, browsers apply the last recognized token in a comma-separated list
    tokens = [t.strip().lower() for v in vals for t in v.split(",") if t.strip()]
    effective = next((t for t in reversed(tokens) if t), "")
    ev = " | ".join(vals)
    if effective in SAFE_REFERRER_POLICIES:
        return make_finding("referrer", "Referrer Policy", "Pass", "Low",
                            f"Referrer-Policy is set safely to '{effective}'.",
                            why, "No action needed.", evidence=ev)
    return make_finding("referrer", "Referrer Policy", "Warning", "Low",
                        f"Referrer-Policy '{effective}' can leak full URL paths to other websites.",
                        why, fix, evidence=ev)


def check_permissions_policy(headers: dict[str, list[str]]) -> dict:
    why = "Permissions-Policy restricts powerful browser features (camera, microphone, location) if a third-party script is compromised."
    fix = "Add 'Permissions-Policy: camera=(), microphone=(), geolocation=()'."
    vals = headers.get("permissions-policy", [])
    if vals and vals[0].strip():
        return make_finding("permissions", "Permissions Policy", "Pass", "Low",
                            "Your site explicitly controls access to browser hardware/API features.",
                            why, "No action needed.", evidence=vals[0][:200])
    return make_finding("permissions", "Permissions Policy", "Missing", "Low",
                        "Your site does not restrict optional browser features like camera or geolocation.",
                        why, fix, evidence="Header absent")


def check_cookies(raw_cookies: list[str]) -> dict:
    why = "Insecure cookies can be intercepted over HTTP or stolen by injected JavaScript to hijack accounts."
    fix = "Add 'Secure', 'HttpOnly' (unless JS must read the cookie), and 'SameSite=Lax' or 'Strict'."

    if not raw_cookies:
        return make_finding(
            "cookies", "Cookie Safety Flags", "N/A", "Medium",
            "No active cookies were set on this page visit (excluded from score).",
            why, "No action needed unless login/session pages set cookies separately.",
            evidence="No Set-Cookie headers observed",
        )

    issues = []
    highest = "Low"
    active_count = 0

    for cookie in raw_cookies:
        segments = cookie.split(";")
        name = segments[0].split("=", 1)[0].strip()
        attrs = [s.strip() for s in segments[1:] if s.strip()]
        if _cookie_is_expired(attrs):
            continue  # ignore deletion/clearing cookies
        active_count += 1

        lower_flags = {a.lower() for a in attrs}
        samesite = next((a.split("=", 1)[1].strip().lower()
                         for a in attrs if a.lower().startswith("samesite=")), None)
        missing = []
        if "secure" not in lower_flags:
            missing.append("Secure")
        if "httponly" not in lower_flags and not JS_OK_COOKIE_RE.search(name):
            missing.append("HttpOnly")
        if not samesite:
            missing.append("SameSite")
        elif samesite == "none" and "secure" not in lower_flags:
            missing.append("Secure (required for SameSite=None)")

        if missing:
            is_auth = bool(AUTH_COOKIE_RE.search(name))
            if is_auth:
                highest = "High"
            elif highest != "High" and "Secure" in missing:
                highest = "Medium"
            issues.append(f"'{name}' lacks {', '.join(missing)}")

    if active_count == 0:
        return make_finding(
            "cookies", "Cookie Safety Flags", "N/A", "Medium",
            "Only expired/deletion cookies were sent on this visit (excluded from score).",
            why, "No action needed.", evidence=f"{len(raw_cookies)} deletion cookie(s) skipped",
        )
    if not issues:
        return make_finding(
            "cookies", "Cookie Safety Flags", "Pass", "Medium",
            f"All {active_count} active cookie(s) use Secure, SameSite, and HttpOnly where expected.",
            why, "No action needed.", evidence=f"{active_count} active cookie(s) inspected",
        )

    shown = "; ".join(issues[:3]) + (f"; +{len(issues) - 3} more" if len(issues) > 3 else "")
    return make_finding(
        "cookies", "Cookie Safety Flags", "Warning", highest,
        f"Some active cookies are missing safety flags: {shown}.",
        why, fix, evidence=shown,
    )