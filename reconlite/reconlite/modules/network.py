from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urljoin, urlsplit
from typing import Mapping

import httpx

REDIRECT_STATUSES = {301, 302, 303, 307, 308}
ALLOWED_PORTS = {80, 443}


def _is_public_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return False
    return address.is_global and not address.is_multicast and not address.is_unspecified


def resolve_public_ips(host: str) -> list[str]:
    host = host.strip().rstrip(".")
    if not host or "%" in host:
        raise ValueError("Invalid hostname or IPv6 zone ID.")

    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if not _is_public_address(str(literal_ip)):
            raise ValueError("Safe Mode blocks access to non-public IP addresses.")
        return [str(literal_ip)]

    try:
        records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve an IP address for {host}: {exc}") from exc

    addresses: list[str] = []
    for record in records:
        address = record[4][0].split("%", 1)[0]
        if not _is_public_address(address):
            raise ValueError(
                f"Host {host} resolved to a non-public or reserved IP address; the request was blocked."
            )
        normalized = str(ipaddress.ip_address(address))
        if normalized not in addresses:
            addresses.append(normalized)

    if not addresses:
        raise ValueError(f"No public IP address was found for {host}.")
    return addresses


def validate_public_url(url: str) -> str:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError("Only http:// and https:// URLs are allowed.")
    if not parsed.hostname:
        raise ValueError("No domain or IP address was found in the URL.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing a username or password are not supported.")

    try:
        explicit_port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid port in URL.") from exc

    effective_port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)
    if effective_port not in ALLOWED_PORTS:
        raise ValueError("Safe Mode allows only standard web ports 80 and 443.")

    resolve_public_ips(parsed.hostname)
    return url


def safe_get_response(
    url: str,
    *,
    timeout: float = 10.0,
    headers: Mapping[str, str] | None = None,
    max_bytes: int = 512_000,
    max_redirects: int = 3,
    allow_truncate: bool = False,
) -> httpx.Response:
    if max_bytes < 1:
        raise ValueError("max_bytes must be greater than zero.")

    current_url = url
    request_headers = {
        "User-Agent": "ReconLite/1.2 (passive public metadata lookup)",
        "Accept": "text/html,application/xhtml+xml,application/json,text/plain,*/*;q=0.2",
    }
    if headers:
        request_headers.update(dict(headers))

    with httpx.Client(
        timeout=httpx.Timeout(timeout, connect=min(timeout, 5.0)),
        headers=request_headers,
        follow_redirects=False,
        trust_env=False,
    ) as client:
        for redirect_count in range(max_redirects + 1):
            validate_public_url(current_url)
            with client.stream("GET", current_url) as response:
                if response.status_code in REDIRECT_STATUSES:
                    location = response.headers.get("location")
                    if not location:
                        raise ValueError("The server returned a redirect without a Location header.")
                    if redirect_count >= max_redirects:
                        raise ValueError("The redirect limit was exceeded.")
                    next_url = urljoin(current_url, location)
                    validate_public_url(next_url)
                    current_url = next_url
                    continue

                collected = bytearray()
                truncated = False
                for chunk in response.iter_bytes(chunk_size=64 * 1024):
                    remaining = max_bytes - len(collected)
                    if len(chunk) > remaining:
                        if remaining > 0:
                            collected.extend(chunk[:remaining])
                        truncated = True
                        break
                    collected.extend(chunk)
                    if len(collected) >= max_bytes:

                        continue

                if truncated and not allow_truncate:
                    raise ValueError(f"The response exceeds the {max_bytes:,}-byte limit.")

                safe_headers = dict(response.headers)
                request = httpx.Request("GET", current_url)
                safe_response = httpx.Response(
                    status_code=response.status_code,
                    headers=safe_headers,
                    content=bytes(collected),
                    request=request,
                )
                safe_response.extensions["reconlite_final_url"] = current_url
                safe_response.extensions["reconlite_truncated"] = truncated
                return safe_response

    raise ValueError("Could not retrieve a response from the website.")
