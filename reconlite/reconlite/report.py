from __future__ import annotations

import html
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any


def _safe_filename(value: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", value).strip("._-")
    return cleaned[:60] or "scan"


def save_json_report(report: dict[str, Any], output_dir: str | Path = "reports") -> Path:
    folder = Path(output_dir)
    folder.mkdir(parents=True, exist_ok=True)
    host = str(report.get("host", "scan"))
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = folder / f"{_safe_filename(host)}_{stamp}.json"
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    return path


def save_html_report(report: dict[str, Any], output_dir: str | Path = "reports") -> Path:
    folder = Path(output_dir)
    folder.mkdir(parents=True, exist_ok=True)
    host = str(report.get("host", "scan"))
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = folder / f"{_safe_filename(host)}_{stamp}.html"

    def block(title: str, value: Any) -> str:
        content = html.escape(json.dumps(value, ensure_ascii=False, indent=2, default=str))
        return f"<section><h2>{html.escape(title)}</h2><pre>{content}</pre></section>"

    sections = []
    for key, title in (
        ("website", "Website"),
        ("domain", "Domain / RDAP"),
        ("dns", "DNS"),
        ("ips", "IP intelligence"),
        ("ssl", "TLS / SSL"),
        ("technologies", "Technology hints"),
        ("safety", "Safe Mode protections"),
    ):
        if key in report:
            sections.append(block(title, report[key]))

    document = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ReconLite — {html.escape(host)}</title>
<style>
body{{font-family:system-ui,Segoe UI,sans-serif;background:#10151d;color:#e8edf3;margin:0;padding:28px;line-height:1.5}}
main{{max-width:1050px;margin:auto}}h1{{margin-bottom:4px}}.muted{{color:#9aa8b8}}section{{background:#18212c;border:1px solid #2c3948;border-radius:12px;padding:18px;margin:18px 0}}
pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#0d1219;padding:14px;border-radius:8px;color:#cfe3ff}}
</style></head><body><main><h1>ReconLite</h1><div class="muted">OSINT report · {html.escape(str(report.get('scanned_at', '')))} · {html.escape(str(report.get('url', '')))}</div>
{''.join(sections)}<p class="muted">Data from public sources. IP geolocation is approximate; technology detection is heuristic.</p></main></body></html>"""
    path.write_text(document, encoding="utf-8")
    return path
