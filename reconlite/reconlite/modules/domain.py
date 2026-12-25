from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import quote

import httpx
import tldextract

from .network import safe_get_response

_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


def get_registered_domain(host: str) -> str | None:
    host = host.strip().rstrip(".").lower()
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    result = _EXTRACTOR(host)
    return result.top_domain_under_public_suffix or host


def _vcard_org(entity: dict[str, Any]) -> str | None:
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return None
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] in {"org", "fn"}:
            value = item[3]
            if isinstance(value, list):
                return " ".join(str(part) for part in value)
            return str(value)
    return None


def lookup_domain_rdap(domain: str) -> dict[str, Any]:
    result: dict[str, Any] = {
        "domain": domain,
        "source": "RDAP (rdap.org)",
        "registrar": None,
        "registration_date": None,
        "last_changed": None,
        "expiration_date": None,
        "statuses": [],
        "nameservers": [],
        "rdap_url": f"https://rdap.org/domain/{quote(domain)}",
        "error": None,
    }

    try:
        response = safe_get_response(
            result["rdap_url"],
            headers={"User-Agent": "ReconLite/1.2 (public RDAP lookup)", "Accept": "application/rdap+json,application/json"},
            timeout=12.0,
            max_bytes=750_000,
            max_redirects=4,
        )
        response.raise_for_status()
        data = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        result["error"] = f"RDAP unavailable: {exc}"
        return result

    events = data.get("events", [])
    event_map = {
        "registration": "registration_date",
        "registered": "registration_date",
        "last changed": "last_changed",
        "last update of RDAP database": "last_changed",
        "expiration": "expiration_date",
        "expired": "expiration_date",
    }
    for event in events:
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction", "")).lower()
        date = event.get("eventDate")
        key = event_map.get(action)
        if key and date and not result[key]:
            result[key] = date

    for entity in data.get("entities", []):
        if not isinstance(entity, dict):
            continue
        roles = [str(role).lower() for role in entity.get("roles", [])]
        if "registrar" in roles:
            result["registrar"] = _vcard_org(entity) or entity.get("handle")
            if result["registrar"]:
                break

    result["statuses"] = data.get("status", []) if isinstance(data.get("status", []), list) else []
    nameservers = []
    for nameserver in data.get("nameservers", []):
        if isinstance(nameserver, dict) and nameserver.get("ldhName"):
            nameservers.append(nameserver["ldhName"].lower())
    result["nameservers"] = nameservers
    result["handle"] = data.get("handle")
    result["rdap_conformance"] = data.get("rdapConformance", [])
    return result
