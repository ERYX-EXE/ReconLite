from __future__ import annotations

from typing import Any

import dns.exception
import dns.resolver


def _query(name: str, record_type: str, resolver: dns.resolver.Resolver) -> list[str]:
    try:
        answer = resolver.resolve(name, record_type, lifetime=3.5, raise_on_no_answer=False)
        if answer.rrset is None:
            return []
        output: list[str] = []
        for record in answer:
            if record_type == "TXT":
                value = "".join(
                    part.decode("utf-8", errors="replace")
                    for part in getattr(record, "strings", [])
                )
            elif record_type == "MX":
                value = f"{record.preference} {record.exchange.to_text()}"
            else:
                value = record.to_text()
            output.append(value)
        return output
    except (dns.exception.DNSException, OSError, ValueError):
        return []


def lookup_dns(domain: str) -> dict[str, Any]:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 2.5
    resolver.lifetime = 4.0

    records: dict[str, list[str]] = {}
    for record_type in ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"):
        records[record_type] = _query(domain, record_type, resolver)

    dmarc = _query(f"_dmarc.{domain}", "TXT", resolver)
    dkim: dict[str, list[str]] = {}

    for selector in ("default", "selector1", "selector2"):
        values = _query(f"{selector}._domainkey.{domain}", "TXT", resolver)
        if values:
            dkim[selector] = values

    txt_values = records.get("TXT", [])
    spf = [value for value in txt_values if value.lower().startswith("v=spf1")]

    return {
        "domain": domain,
        "records": records,
        "spf": spf,
        "dmarc": dmarc,
        "dkim_known_selectors": dkim,
        "note": "No result does not prove that a record does not exist. DKIM is checked only for a few common selectors.",
    }
