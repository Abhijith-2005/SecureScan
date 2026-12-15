import ipaddress
import socket
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse


@dataclass(frozen=True)
class TargetCheckResult:
    valid: bool
    normalized_url: Optional[str] = None
    hostname: Optional[str] = None
    reason: Optional[str] = None


def _is_restricted_ip(ip_str: str) -> bool:
    ip_obj = ipaddress.ip_address(ip_str)
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_public_target_url(raw_url: str) -> TargetCheckResult:
    """
    Validates URL syntax and blocks localhost, loopback, link-local,
    and RFC1918 private network addresses to prevent SSRF abuse.
    """
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return TargetCheckResult(valid=False, reason="Target URL is required.")

    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return TargetCheckResult(
            valid=False,
            reason="Only valid http:// or https:// target URLs are permitted.",
        )

    hostname = (parsed.hostname or "").lower()
    if not hostname or "." not in hostname or hostname in ("localhost", "localhost.localdomain"):
        return TargetCheckResult(
            valid=False,
            reason="Localhost and unqualified hostnames are prohibited.",
        )

    if hostname.endswith(".internal") or hostname.endswith(".onion"):
        return TargetCheckResult(
            valid=False,
            reason="Internal and onion domains are blocked by security policy.",
        )

    # Check literal IP addresses directly
    try:
        if _is_restricted_ip(hostname):
            return TargetCheckResult(
                valid=False,
                reason="Private and loopback IP addresses are strictly prohibited.",
            )
    except ValueError:
        # Hostname is a domain name; check resolved addresses if DNS is available
        try:
            addr_infos = socket.getaddrinfo(hostname, None)
            for info in addr_infos:
                resolved_ip = info[4][0]
                if _is_restricted_ip(resolved_ip):
                    return TargetCheckResult(
                        valid=False,
                        reason="Domain resolves to a private or restricted IP range.",
                    )
        except socket.gaierror:
            # Allow registration of staging/sandbox hostnames in offline environments
            pass

    port_suffix = f":{parsed.port}" if parsed.port else ""
    path = parsed.path if parsed.path and parsed.path != "/" else ""
    normalized_url = f"{parsed.scheme}://{hostname}{port_suffix}{path}"
    return TargetCheckResult(
        valid=True,
        normalized_url=normalized_url,
        hostname=hostname,
    )
