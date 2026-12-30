"""TLS protocol version and certificate expiry inspection via stdlib ssl."""
import ipaddress
import socket
import ssl
import time

from .checks_http import make_finding


def check_tls(host: str, ip_addr: str) -> tuple[dict, int | None]:
    """Connect directly to the SSRF-verified IP using SNI for host."""
    why = "An expired certificate or outdated TLS version breaks visitor trust and enables eavesdropping."
    fix = "Renew your TLS certificate automatically (e.g., Let's Encrypt) and enforce TLS 1.2 or TLS 1.3."

    family = socket.AF_INET6 if isinstance(ipaddress.ip_address(ip_addr), ipaddress.IPv6Address) else socket.AF_INET
    ctx = ssl.create_default_context()

    try:
        with socket.socket(family, socket.SOCK_STREAM) as raw_sock:
            raw_sock.settimeout(5.0)
            raw_sock.connect((ip_addr, 443))
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                version = tls_sock.version() or "Unknown"
                cert = tls_sock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        msg = getattr(exc, "verify_message", str(exc))
        return make_finding(
            "tls", "TLS Certificate & Protocol", "Missing", "High",
            f"The site's TLS certificate failed trust verification ({msg}).",
            why, fix, evidence=msg,
        ), None
    except (OSError, ssl.SSLError) as exc:
        return make_finding(
            "tls", "TLS Certificate & Protocol", "Inconclusive", "High",
            "Could not complete a TLS handshake on port 443 to inspect the certificate.",
            why, "Confirm HTTPS is enabled on port 443 and reachable.", evidence=str(exc)[:160],
        ), None

    expiry_ts = ssl.cert_time_to_seconds(cert["notAfter"])
    days_left = int((expiry_ts - time.time()) // 86400)
    issuer_parts = dict(x[0] for x in cert.get("issuer", ()))
    issuer = issuer_parts.get("organizationName") or issuer_parts.get("commonName") or "Unknown CA"
    ev = f"{version} | Issuer: {issuer} | Expires in {days_left} day(s)"

    if version in ("TLSv1", "TLSv1.1", "SSLv3"):
        return make_finding(
            "tls", "TLS Certificate & Protocol", "Warning", "High",
            f"Server negotiated outdated {version}. Modern sites should allow only TLS 1.2 and TLS 1.3.",
            why, fix, evidence=ev,
        ), days_left
    if days_left <= 0:
        return make_finding(
            "tls", "TLS Certificate & Protocol", "Missing", "High",
            "The TLS certificate has expired.", why, fix, evidence=ev,
        ), days_left
    if days_left < 21:
        return make_finding(
            "tls", "TLS Certificate & Protocol", "Warning", "Medium",
            f"The TLS certificate expires soon ({days_left} day(s) left). Renew before it breaks HTTPS.",
            why, fix, evidence=ev,
        ), days_left

    return make_finding(
        "tls", "TLS Certificate & Protocol", "Pass", "High",
        f"Valid certificate using {version} with {days_left} day(s) remaining.",
        why, "No action needed. Keep automated renewal monitored (short cert lifetimes mean frequent renewals).",
        evidence=ev,
    ), days_left