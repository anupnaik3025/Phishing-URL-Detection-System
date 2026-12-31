"""Optional SSRF-safe live DNS, SSL certificate, and HEAD-redirect inspection."""
from __future__ import annotations
from datetime import datetime, timezone
import http.client
import ipaddress
import socket
import ssl
from urllib.parse import urljoin

from feature_extractor import safe_urlsplit


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def _resolve_public_ips(host: str) -> tuple[list[str], str | None]:
    """Resolve DNS safely and reject private/loopback IPs to prevent SSRF."""
    if not host:
        return [], "Missing hostname."
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return [], "DNS_NXDOMAIN"
    ips = []
    for item in infos:
        addr = item[4][0]
        if not _is_public_ip(addr):
            return [], "PRIVATE_IP"
        if addr not in ips:
            ips.append(addr)
    return ips, None


def _inspect_ssl(host: str, port: int, timeout: float = 3.0) -> list[dict]:
    findings = []
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
    except ssl.SSLCertVerificationError as exc:
        findings.append({
            "severity": "high",
            "category": "Invalid or Untrusted SSL Certificate",
            "message": f"Live security check failed SSL verification ({exc.reason}). Fake or misconfigured sites often fail this check.",
        })
        return findings
    except (OSError, ssl.SSLError):
        findings.append({
            "severity": "medium",
            "category": "SSL Connection Failed",
            "message": "Could not complete a secure HTTPS handshake on this server within 3 seconds.",
        })
        return findings

    not_before = cert.get("notBefore")
    if not_before:
        try:
            issued = datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            age_days = (datetime.now(timezone.utc) - issued).days
            if age_days <= 14:
                findings.append({
                    "severity": "medium",
                    "category": "Brand-New SSL Certificate",
                    "message": f"The HTTPS security certificate was issued only {max(age_days, 0)} day(s) ago — newly spun-up scam sites often have fresh certificates.",
                })
        except ValueError:
            pass
    return findings


def _follow_head_redirects(start_url: str, max_hops: int = 3, timeout: float = 3.0) -> tuple[str | None, list[dict]]:
    """Follow HEAD redirects safely without downloading page bodies."""
    findings = []
    current = start_url
    start_host = safe_urlsplit(start_url)["host_no_www"]
    visited = []

    for _ in range(max_hops):
        info = safe_urlsplit(current)
        host = info["host"]
        scheme = info["scheme"]
        if scheme not in ("http", "https") or not host:
            break
        ips, err = _resolve_public_ips(host)
        if err:
            break
        port = info["port"] or (443 if scheme == "https" else 80)
        path_q = (info["path"] or "/") + (f"?{info['query']}" if info["query"] else "")
        try:
            if scheme == "https":
                conn = http.client.HTTPSConnection(host, port=port, timeout=timeout, context=ssl.create_default_context())
            else:
                conn = http.client.HTTPConnection(host, port=port, timeout=timeout)
            conn.request("HEAD", path_q, headers={"User-Agent": "PhishGuard-SafeInspector/1.0"})
            resp = conn.getresponse()
            loc = resp.getheader("Location")
            conn.close()
        except Exception:
            break

        if resp.status in (301, 302, 303, 307, 308) and loc:
            next_url = urljoin(current, loc)
            visited.append(next_url)
            current = next_url
        else:
            break

    final_host = safe_urlsplit(current)["host_no_www"]
    if visited and final_host and final_host != start_host:
        findings.append({
            "severity": "medium",
            "category": "Cross-Site Redirect Detected",
            "message": f"This link automatically redirects from '{start_host}' to a different website '{final_host}'.",
        })
        return current, findings
    return None, findings


def run_live_checks(normalized_url: str) -> tuple[list[dict], str | None]:
    """Perform safe DNS, SSL, and HEAD-redirect checks on a public URL."""
    info = safe_urlsplit(normalized_url)
    host = info["host"]
    scheme = info["scheme"]
    findings: list[dict] = []

    ips, dns_err = _resolve_public_ips(host)
    if dns_err == "PRIVATE_IP":
        findings.append({
            "severity": "info",
            "category": "Live Check Skipped (Local Address)",
            "message": "Live network checks are skipped for private or local IP addresses for safety.",
        })
        return findings, None
    if dns_err == "DNS_NXDOMAIN":
        findings.append({
            "severity": "high",
            "category": "Website Does Not Exist (DNS Error)",
            "message": f"The website '{host}' could not be found on the internet (DNS lookup failed). The link may be broken, expired, or fake.",
        })
        return findings, None

    findings.append({
        "severity": "info",
        "category": "Website Reachable (DNS Verified)",
        "message": f"Website '{host}' resolves on the internet ({ips[0]}).",
    })

    if scheme == "https":
        port = info["port"] or 443
        findings.extend(_inspect_ssl(host, port))

    redirected_url, redir_findings = _follow_head_redirects(normalized_url)
    findings.extend(redir_findings)
    return findings, redirected_url
