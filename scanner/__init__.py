"""Orchestrates SSRF-safe fetching plus parallel HTTP, TLS, and DNS checks."""
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse
from .plain_guide import CATEGORIES, build_verdict, enrich_findings

import requests

from .checks_dns import check_dns_email
from .checks_http import (
    check_cookies,
    check_csp,
    check_frame_options,
    check_hsts,
    check_https,
    check_permissions_policy,
    check_referrer_policy,
    check_xcto,
    make_finding,
)
from .checks_tls import check_tls
from .kb_and_scorer import attach_snippets, calculate_grade, detect_stack
from .ssrf import BlockedAddress, normalize_url, probe_http_redirect, resolve_public_ips, safe_fetch

__all__ = ["BlockedAddress", "scan_target"]


def scan_target(raw_url: str) -> dict:
    url = normalize_url(raw_url)
    host = urlparse(url).hostname
    port = urlparse(url).port or (443 if url.startswith("https://") else 80)
    verified_ips = resolve_public_ips(host, port)

    fetch_result = None
    fetch_error = None
    try:
        fetch_result = safe_fetch(url)
    except requests.exceptions.SSLError as exc:
        fetch_error = str(exc)

    final_url = fetch_result.final_url if fetch_result else url
    final_host = urlparse(final_url).hostname or host
    tls_ip = (verified_ips[0] if final_host == host
              else resolve_public_ips(final_host, 443)[0])

    # Run independent passive checks in parallel to stay snappy on Vercel
    with ThreadPoolExecutor(max_workers=3) as pool:
        http_fut = pool.submit(probe_http_redirect, final_host)
        tls_fut = pool.submit(check_tls, final_host, tls_ip)
        dns_fut = pool.submit(check_dns_email, final_host)
        http_probe = http_fut.result()
        tls_finding, tls_days_left = tls_fut.result()
        dns_findings = dns_fut.result()

    if fetch_result is None:
        # Certificate/TLS failure: still return a structured report card instead of crashing
        findings = [
            make_finding("https", "HTTPS & HTTP Redirect", "Missing", "High",
                         "A trusted HTTPS connection could not be completed.",
                         "Visitors see scary browser warnings and cannot safely exchange data.",
                         "Check certificate validity, expiry, and full chain on your host.",
                         evidence=(fetch_error or "")[:160]),
            tls_finding,
            *dns_findings,
        ]
        stack = "unknown"
        chain = []
    else:
        hdrs = fetch_result.headers
        header_checks = [
            check_hsts(final_url, hdrs),
            check_csp(hdrs),
            check_frame_options(hdrs),
            check_xcto(hdrs),
            check_referrer_policy(hdrs),
            check_permissions_policy(hdrs),
            check_cookies(fetch_result.cookies),
        ]
        # Downgrade only Missing/Warning on 4xx/5xx error pages so real Pass headers stay visible
        if fetch_result.status_code >= 400:
            for item in header_checks:
                if item["status"] in ("Missing", "Warning"):
                    item.update(
                        status="Inconclusive",
                        explanation=f"Site returned HTTP {fetch_result.status_code}, so this check could not be judged reliably.",
                    )
        findings = [check_https(final_url, http_probe), tls_finding, *header_checks, *dns_findings]
        stack = detect_stack(hdrs)
        chain = fetch_result.redirect_chain

    
    attach_snippets(findings)
    enrich_findings(findings)
    score, grade = calculate_grade(findings)
    verdict = build_verdict(score, grade, findings)
    count = lambda *statuses: sum(f["status"] in statuses for f in findings)

    return {
        "scanned_url": url,
        "final_url": final_url,
        "score": score,
        "grade": grade,
        "verdict": verdict,
        "categories": CATEGORIES,
        "detected_stack": stack,
        "tls_days_left": tls_days_left,
        "redirect_chain": chain,
        "summary": {
            "total": len(findings),
            "passed": count("Pass"),
            "needs_attention": count("Warning", "Missing"),
            "inconclusive": count("Inconclusive"),
            "not_applicable": count("N/A"),
        },
        "findings": findings,
    }
    count = lambda *statuses: sum(f["status"] in statuses for f in findings)

    return {
        "scanned_url": url,
        "final_url": final_url,
        "score": score,
        "grade": grade,
        "detected_stack": stack,
        "tls_days_left": tls_days_left,
        "redirect_chain": chain,
        "summary": {
            "total": len(findings),
            "passed": count("Pass"),
            "needs_attention": count("Warning", "Missing"),
            "inconclusive": count("Inconclusive"),
            "not_applicable": count("N/A"),
        },
        "findings": findings,
    }