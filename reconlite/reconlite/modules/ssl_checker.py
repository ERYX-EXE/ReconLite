from __future__ import annotations

import socket
import ssl
import time
from typing import Any

from .network import resolve_public_ips


def _format_name(items: tuple) -> str:
    parts: list[str] = []
    for group in items:
        for key, value in group:
            parts.append(f"{key}={value}")
    return ", ".join(parts) if parts else "Unknown"


def check_ssl(host: str, port: int = 443) -> dict[str, Any]:
    result: dict[str, Any] = {
        "host": host,
        "port": port,
        "valid": False,
        "subject": None,
        "issuer": None,
        "not_before": None,
        "not_after": None,
        "days_remaining": None,
        "tls_version": None,
        "san": [],
        "error": None,
    }
    context = ssl.create_default_context()
    try:
        public_ips = resolve_public_ips(host)


        with socket.create_connection((public_ips[0], port), timeout=7.0) as raw_socket:
            with context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
                certificate = tls_socket.getpeercert()
                result["valid"] = True
                result["subject"] = _format_name(certificate.get("subject", ()))
                result["issuer"] = _format_name(certificate.get("issuer", ()))
                result["not_before"] = certificate.get("notBefore")
                result["not_after"] = certificate.get("notAfter")
                result["tls_version"] = tls_socket.version()
                result["san"] = [
                    value
                    for kind, value in certificate.get("subjectAltName", ())
                    if kind == "DNS"
                ][:30]
                if result["not_after"]:
                    expiry = ssl.cert_time_to_seconds(result["not_after"])
                    result["days_remaining"] = int((expiry - time.time()) // 86400)
    except (OSError, ssl.SSLError, ValueError) as exc:
        result["error"] = str(exc)
    return result
