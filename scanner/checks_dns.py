"""Passive DNS TXT checks for SPF and DMARC email spoofing protection."""
import ipaddress

import dns.exception
import dns.resolver

from .checks_http import make_finding


def _candidate_domains(host: str) -> list[str]:
    try:
        ipaddress.ip_address(host)
        return []  # raw IPs have no DNS email records
    except ValueError:
        pass
    labels = host.rstrip(".").lower().split(".")
    # Check exact host, then one parent level (e.g., www.example.com -> example.com)
    # Note: multi-part TLDs like .com.pk can later use tldextract if needed.
    candidates = [".".join(labels)]
    if len(labels) >= 3:
        candidates.append(".".join(labels[1:]))
    return candidates


def _query_txt(name: str) -> tuple[list[str] | None, str]:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 2.0
    resolver.lifetime = 3.0
    try:
        answers = resolver.resolve(name, "TXT")
        records = [b"".join(r.strings).decode("utf-8", errors="ignore") for r in answers]
        return records, "ok"
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return None, "missing"
    except dns.exception.DNSException as exc:
        return None, str(exc)


def check_dns_email(host: str) -> list[dict]:
    domains = _candidate_domains(host)
    if not domains:
        na_ev = "IP address scanned (no DNS domain)"
        return [
            make_finding("spf", "Email Spoofing Protection (SPF)", "N/A", "Low",
                         "SPF cannot be checked on a raw IP address.", "", "", na_ev),
            make_finding("dmarc", "Email Policy (DMARC)", "N/A", "Low",
                         "DMARC cannot be checked on a raw IP address.", "", "", na_ev),
        ]

    return [_check_spf(domains), _check_dmarc(domains)]


def _check_spf(domains: list[str]) -> dict:
    why = "Without SPF, scammers can send fake emails claiming to come from your business domain."
    fix = "Add a DNS TXT record on your domain such as 'v=spf1 include:_spf.your-mail-provider ~all' (or -all)."
    saw_error = None
    for domain in domains:
        records, state = _query_txt(domain)
        if state == "ok" and records:
            spf = next((r for r in records if r.lower().startswith("v=spf1")), None)
            if spf:
                low = spf.lower()
                if " +all" in low or low.endswith("+all"):
                    return make_finding("spf", "Email Spoofing Protection (SPF)", "Warning", "High",
                                        "SPF allows ANY server (+all) to send email as your domain.",
                                        why, fix, evidence=spf)
                if " ?all" in low:
                    return make_finding("spf", "Email Spoofing Protection (SPF)", "Warning", "Medium",
                                        "SPF uses neutral '?all', which offers very weak spoofing protection.",
                                        why, fix, evidence=spf)
                return make_finding("spf", "Email Spoofing Protection (SPF)", "Pass", "Low",
                                    "Your domain publishes an SPF record specifying authorized mail senders.",
                                    why, "No action needed.", evidence=f"{domain}: {spf}")
        elif state != "missing":
            saw_error = state

    if saw_error:
        return make_finding("spf", "Email Spoofing Protection (SPF)", "Inconclusive", "Low",
                            "DNS lookup timed out while checking SPF.", why, fix, evidence=saw_error[:120])
    return make_finding("spf", "Email Spoofing Protection (SPF)", "Missing", "Low",
                        "No SPF TXT record was found for your domain.", why, fix, evidence="No v=spf1 record")


def _check_dmarc(domains: list[str]) -> dict:
    why = "DMARC tells Gmail/Outlook what to do when an email fails SPF/DKIM—stopping phishing under your name."
    fix = "Publish a TXT record at _dmarc.yourdomain.com starting with 'v=DMARC1; p=quarantine; rua=mailto:you@domain'."
    saw_error = None
    for domain in domains:
        records, state = _query_txt(f"_dmarc.{domain}")
        if state == "ok" and records:
            dmarc = next((r for r in records if r.lower().startswith("v=dmarc1")), None)
            if dmarc:
                policy = next((p.strip().split("=", 1)[1].lower()
                               for p in dmarc.split(";") if p.strip().lower().startswith("p=")), "")
                if policy in ("quarantine", "reject"):
                    return make_finding("dmarc", "Email Policy (DMARC)", "Pass", "Low",
                                        f"DMARC is enforced with policy 'p={policy}'.",
                                        why, "No action needed.", evidence=f"_dmarc.{domain}: {dmarc}")
                return make_finding("dmarc", "Email Policy (DMARC)", "Warning", "Low",
                                    f"DMARC exists in monitoring mode ('p={policy or 'none'}'), so spoofed mail is not blocked yet.",
                                    why, "Once reports confirm real emails pass, tighten p=none to p=quarantine or p=reject.",
                                    evidence=f"_dmarc.{domain}: {dmarc}")
        elif state != "missing":
            saw_error = state

    if saw_error:
        return make_finding("dmarc", "Email Policy (DMARC)", "Inconclusive", "Low",
                            "DNS lookup timed out while checking DMARC.", why, fix, evidence=saw_error[:120])
    return make_finding("dmarc", "Email Policy (DMARC)", "Missing", "Low",
                        "No DMARC policy record was found.", why, fix, evidence="No _dmarc TXT record")