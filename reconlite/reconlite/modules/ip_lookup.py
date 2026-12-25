from __future__ import annotations

from typing import Any

import httpx

from .network import safe_get_response


def lookup_ip(ip: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "ip": ip,
        "success": False,
        "type": None,
        "continent": None,
        "country": None,
        "region": None,
        "city": None,
        "isp": None,
        "organization": None,
        "asn": None,
        "source": "ipwho.is",
        "error": None,
    }
    try:
        response = safe_get_response(
            f"https://ipwho.is/{ip}",
            headers={"User-Agent": "ReconLite/1.2 (public IP metadata lookup)", "Accept": "application/json"},
            timeout=10.0,
            max_bytes=128_000,
            max_redirects=0,
        )
        response.raise_for_status()
        data = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        result["error"] = f"IP lookup unavailable: {exc}"
        return result

    if not data.get("success", False):
        result["error"] = str(data.get("message", "The service returned no result."))
        return result

    connection = data.get("connection") or {}
    result.update(
        {
            "success": True,
            "type": data.get("type"),
            "continent": data.get("continent"),
            "country": data.get("country"),
            "region": data.get("region"),
            "city": data.get("city"),
            "isp": connection.get("isp"),
            "organization": connection.get("org"),
            "asn": connection.get("asn"),
        }
    )
    return result
