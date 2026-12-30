"""URL normalization, SSRF guarding, and redirect-safe HTTP fetching."""
from dataclasses import dataclass, field
import ipaddress
import socket
import time
from urllib.parse import urljoin, urlparse

import requests

ALLOWED_PORTS = {80, 443}
MAX_REDIRECTS = 5
TOTAL_BUDGET_SECONDS = 12
USER_AGENT = "WebGuard/2.0 (non-intrusive security posture check)"


class BlockedAddress(Exception):
    """Raised when a URL points to a private, internal, or disallowed target."""


@dataclass
class FetchResult:
    final_url: str
    status_code: int
    headers: dict[str, list[str]]  # lowercased name -> all raw header values
    cookies: list[str]             # every Set-Cookie across the redirect chain
    redirect_chain: list[dict] = field(default_factory=list)


def normalize_url(raw: str) -> str:
    url = (raw or "").strip()
    if not url:
        raise ValueError("Please enter a website address.")
    if any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise ValueError("That does not look like a valid website address.")
    if "://" not in url:
        url = "https://" + url

    try:
        parts = urlparse(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise ValueError("That does not look like a valid website address.")

    if parts.scheme not in ("http", "https"):
        raise ValueError("Only http:// and https:// addresses can be scanned.")
    if "@" in parts.netloc or not host:
        raise ValueError("That does not look like a valid website address.")
    if port is not None and port not in ALLOWED_PORTS:
        raise BlockedAddress("Only standard web ports (80 and 443) are allowed.")

    host_l = host.lower()
    if host_l == "localhost" or host_l.endswith((".local", ".internal", ".localhost")):
        raise BlockedAddress()

    # Allow IP literals through so ensure_public returns BlockedAddress instead of syntax error
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if "." not in host:
            raise ValueError("That does not look like a valid website address.")

    return url


def _is_public_ip(raw_ip: str) -> bool:
    ip = ipaddress.ip_address(raw_ip.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return (
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def resolve_public_ips(host: str, port: int) -> list[str]:
    """Resolve host and verify EVERY returned IP is publicly routable."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips = []
    for info in infos:
        raw_ip = info[4][0]
        if not _is_public_ip(raw_ip):
            raise BlockedAddress()
        if raw_ip not in ips:
            ips.append(raw_ip)
    if not ips:
        raise BlockedAddress()
    return ips


def _extract_headers(resp: requests.Response) -> dict[str, list[str]]:
    raw = getattr(resp.raw, "headers", None)
    if raw is not None and hasattr(raw, "getlist"):
        return {k.lower(): raw.getlist(k) for k in set(raw.keys())}
    return {k.lower(): [v] for k, v in resp.headers.items()}


def safe_fetch(url: str) -> FetchResult:
    """Follow up to MAX_REDIRECTS manually, re-validating scheme, port, and IP per hop."""
    deadline = time.monotonic() + TOTAL_BUDGET_SECONDS
    current = normalize_url(url)
    chain: list[dict] = []
    cookies: list[str] = []

    for _ in range(MAX_REDIRECTS + 1):
        remaining = deadline - time.monotonic()
        if remaining <= 0.5:
            raise requests.exceptions.Timeout("Total scan time budget exceeded.")

        parts = urlparse(current)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        resolve_public_ips(parts.hostname, port)

        resp = requests.get(
            current,
            timeout=(min(4.0, remaining), min(5.0, remaining)),
            allow_redirects=False,
            stream=True,
            headers={"User-Agent": USER_AGENT},
        )
        try:
            headers = _extract_headers(resp)
            cookies.extend(headers.get("set-cookie", []))
            chain.append({"url": current, "status_code": resp.status_code})

            location = headers.get("location", [None])[0]
            if resp.status_code in (301, 302, 303, 307, 308) and location:
                current = normalize_url(urljoin(current, location))
                continue

            return FetchResult(
                final_url=current,
                status_code=resp.status_code,
                headers=headers,
                cookies=cookies,
                redirect_chain=chain,
            )
        finally:
            resp.close()

    raise requests.exceptions.TooManyRedirects("Exceeded maximum redirect limit.")


def probe_http_redirect(host: str) -> dict:
    """Check whether plain http://<host>/ redirects visitors to HTTPS."""
    try:
        resolve_public_ips(host, 80)
        resp = requests.get(
            f"http://{host}/",
            timeout=(3.0, 3.0),
            allow_redirects=False,
            stream=True,
            headers={"User-Agent": USER_AGENT},
        )
        try:
            loc = resp.headers.get("Location", "")
            resolved = urljoin(f"http://{host}/", loc) if loc else ""
            if resp.status_code in (301, 302, 307, 308) and resolved.startswith("https://"):
                return {"state": "redirects_https", "status_code": resp.status_code, "location": resolved}
            if 200 <= resp.status_code < 400:
                return {"state": "serves_http", "status_code": resp.status_code, "location": resolved}
            return {"state": "error", "status_code": resp.status_code}
        finally:
            resp.close()
    except (BlockedAddress, requests.exceptions.RequestException, OSError):
        return {"state": "unreachable"}