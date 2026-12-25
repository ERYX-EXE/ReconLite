from __future__ import annotations

import argparse
import json
import re
import socket
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table
from rich.text import Text

from reconlite.modules.domain import get_registered_domain, lookup_domain_rdap
from reconlite.modules.dns_lookup import lookup_dns
from reconlite.modules.ip_lookup import lookup_ip
from reconlite.modules.network import resolve_public_ips, validate_public_url
from reconlite.modules.ssl_checker import check_ssl
from reconlite.modules.tech_detector import detect_technologies
from reconlite.modules.website_parser import parse_website
from reconlite.report import save_html_report, save_json_report

VERSION = "1.2.0"
console = Console()


def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        raise ValueError("URL cannot be empty.")
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlsplit(raw)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only http:// and https:// URLs are supported.")
    if not parsed.hostname:
        raise ValueError("Could not read a domain or IP address from the URL.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing a username or password are not supported.")
    host = parsed.hostname.encode("idna").decode("ascii")
    netloc_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    netloc = netloc_host
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid port in URL.") from exc
    if port is not None:
        netloc = f"{netloc_host}:{port}"
    path = parsed.path or "/"
    normalized = urlunsplit((parsed.scheme.lower(), netloc, path, parsed.query, ""))
    validate_public_url(normalized)
    return normalized


def reverse_dns(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return None


def _show_mapping(title: str, values: dict, max_value: int = 110) -> None:
    table = Table(title=title, box=box.SIMPLE, show_header=True, header_style="bold cyan")
    table.add_column("Field", style="bold", no_wrap=True)
    table.add_column("Value", overflow="fold")
    for key, value in values.items():
        if value is None or value == "" or value == [] or value == {}:
            value = "—"
        if isinstance(value, (list, dict)):
            value = json.dumps(value, ensure_ascii=False)
        text_value = str(value)
        text_value = re.sub(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])", "", text_value)
        text_value = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "�", text_value)
        if len(text_value) > max_value:
            text_value = text_value[:max_value] + "…"
        table.add_row(Text(str(key)), Text(text_value))
    console.print(table)


def scan(url: str) -> dict:
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    registered_domain = get_registered_domain(host)

    console.print(Panel.fit(
        Text(f"ReconLite v{VERSION} · Passive OSINT URL Parser · SAFE MODE\n{url}"),
        border_style="cyan",
    ))

    console.print("[bold cyan]1/7[/bold cyan] [bold]Website analysis[/bold]")
    website = parse_website(url)
    _show_mapping("Website", {
        "Final URL": website.get("final_url"),
        "HTTP status": website.get("status_code"),
        "Content-Type": website.get("content_type"),
        "Title": website.get("title"),
        "Description": website.get("description"),
        "Keywords": website.get("keywords"),
        "Canonical": website.get("canonical"),
        "Favicon": website.get("favicon"),
        "Internal links": len(website.get("internal_links", [])),
        "External links": len(website.get("external_links", [])),
        "Social links": len(website.get("social_links", [])),
        "Request error": website.get("error"),
    })

    console.print("[bold cyan]2/7[/bold cyan] [bold]Domain / RDAP[/bold]")
    domain_data = None
    if registered_domain:
        domain_data = lookup_domain_rdap(registered_domain)
        _show_mapping("Domain registration (RDAP)", {
            "Domain": domain_data.get("domain"),
            "Registrar": domain_data.get("registrar"),
            "Registered": domain_data.get("registration_date"),
            "Last changed": domain_data.get("last_changed"),
            "Expires": domain_data.get("expiration_date"),
            "Statuses": domain_data.get("statuses"),
            "Nameservers": domain_data.get("nameservers"),
            "RDAP error": domain_data.get("error"),
        })
    else:
        console.print("[yellow]An IP address was supplied; the domain RDAP lookup was skipped.[/yellow]")

    console.print("[bold cyan]3/7[/bold cyan] [bold]DNS records[/bold]")
    dns_data = lookup_dns(registered_domain) if registered_domain else {
        "records": {},
        "note": "Domain DNS lookup is not performed for an IP address.",
    }
    dns_summary = dict(dns_data.get("records", {}))
    dns_summary["SPF"] = dns_data.get("spf", [])
    dns_summary["DMARC"] = dns_data.get("dmarc", [])
    dns_summary["DKIM (common selectors)"] = dns_data.get("dkim_known_selectors", {})
    _show_mapping("DNS", dns_summary)

    console.print("[bold cyan]4/7[/bold cyan] [bold]IP intelligence[/bold]")
    ip_addresses = resolve_public_ips(host)
    ip_results = []
    for ip in ip_addresses[:5]:
        info = lookup_ip(ip)
        info["reverse_dns"] = reverse_dns(ip)
        ip_results.append(info)
        _show_mapping(f"IP: {ip}", {
            "Reverse DNS": info.get("reverse_dns"),
            "Country": info.get("country"),
            "Region": info.get("region"),
            "City (approx.)": info.get("city"),
            "ISP": info.get("isp"),
            "Organization": info.get("organization"),
            "ASN": info.get("asn"),
            "Error": info.get("error"),
        })
    if len(ip_addresses) > 5:
        console.print(f"[dim]Showing 5 of {len(ip_addresses)} IP addresses.[/dim]")

    console.print("[bold cyan]5/7[/bold cyan] [bold]TLS / SSL certificate[/bold]")
    ssl_data = None
    if parsed.scheme == "https":
        ssl_data = check_ssl(host)
        _show_mapping("TLS certificate", {
            "Valid (trusted)": ssl_data.get("valid"),
            "Subject": ssl_data.get("subject"),
            "Issuer": ssl_data.get("issuer"),
            "Not before": ssl_data.get("not_before"),
            "Not after": ssl_data.get("not_after"),
            "Days remaining": ssl_data.get("days_remaining"),
            "TLS version": ssl_data.get("tls_version"),
            "SAN": ssl_data.get("san"),
            "Error": ssl_data.get("error"),
        })
    else:
        console.print("[yellow]TLS check skipped for a non-HTTPS URL.[/yellow]")

    console.print("[bold cyan]6/7[/bold cyan] [bold]Technology hints[/bold]")
    html_for_detection = website.pop("_html_for_detection", "")
    technologies = detect_technologies(website.get("headers", {}), html_for_detection)
    _show_mapping("Technology hints", {
        "Detected": technologies.get("detected"),
        "Clues": technologies.get("clues"),
        "Note": technologies.get("note"),
    })

    console.print("[bold cyan]7/7[/bold cyan] [bold]Public legal / discovery hints[/bold]")
    legal = website.get("legal", {})
    _show_mapping("License / copyright hints", {
        "Legal links": legal.get("links", []),
        "Text mentions": legal.get("text_mentions", []),
        "Sitemap URLs (first 50)": website.get("sitemap_urls", []),
        "Robots.txt available": bool(website.get("robots_txt")),
    })

    return {
        "tool": "ReconLite",
        "version": VERSION,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "url": url,
        "host": host,
        "registered_domain": registered_domain,
        "website": website,
        "domain": domain_data,
        "dns": dns_data,
        "ips": ip_results,
        "ssl": ssl_data,
        "technologies": technologies,
        "safety": {
            "mode": "Safe Mode",
            "public_hosts_only": True,
            "standard_ports_only": [80, 443],
            "redirects_validated": True,
            "response_size_limited": True,
            "javascript_executed": False,
            "links_crawled": False,
            "downloaded_files_executed": False,
        },
        "disclaimer": "Application-level protections are enabled, but this is not a complete operating-system sandbox. Use Windows Sandbox for stronger isolation. Public metadata only; IP geolocation is approximate; technology detection is heuristic.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="ReconLite - terminal-based passive OSINT URL parser with Safe Mode"
    )
    parser.add_argument("url", nargs="?", help="URL or domain to analyze, for example https://example.com")
    parser.add_argument("--out", default="reports", help="Output directory for reports (default: reports)")
    parser.add_argument("--no-html", action="store_true", help="Do not create an HTML report")
    args = parser.parse_args()

    console.print(f"""
[bold cyan]
██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗██╗     ██╗████████╗███████╗
██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║██║     ██║╚══██╔══╝██╔════╝
██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║██║     ██║   ██║   █████╗
██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║██║     ██║   ██║   ██╔══╝
██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║███████╗██║   ██║   ███████╗
╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚══════╝╚═╝   ╚═╝  ╚══════╝
[/bold cyan]
[dim]Passive OSINT URL Parser · v{VERSION} · SAFE MODE[/dim]
""")
    console.print("[yellow]SAFE MODE: public IP addresses only, ports 80/443, validated redirects, and response-size limits. JavaScript is not executed; discovered links are not opened.[/yellow]")
    console.print("[dim]This is not full Windows isolation. Use Windows Sandbox when analyzing suspicious URLs.[/dim]\n")

    raw_url = args.url or Prompt.ask("[bold]Enter a URL or domain[/bold]")
    try:
        normalized = normalize_url(raw_url)
        report = scan(normalized)
        json_path = save_json_report(report, args.out)
        console.print(f"\n[green]JSON report saved:[/green] {json_path}")
        if not args.no_html:
            html_path = save_html_report(report, args.out)
            console.print(f"[green]HTML report saved:[/green] {html_path}")
        console.print(Panel.fit("[bold green]Analysis completed.[/bold green]", border_style="green"))
        return 0
    except KeyboardInterrupt:
        console.print("\n[yellow]Stopped by user.[/yellow]")
        return 130
    except Exception as exc:
        console.print(Panel(f"[bold red]Error:[/bold red] {exc}", border_style="red"))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
