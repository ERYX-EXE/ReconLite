from __future__ import annotations

from typing import Any


def detect_technologies(headers: dict[str, str], html: str) -> dict[str, Any]:
    lower_html = html.lower()
    lower_headers = {key.lower(): value for key, value in headers.items()}
    found: list[str] = []
    clues: list[str] = []

    def add(name: str, clue: str) -> None:
        if name not in found:
            found.append(name)
            clues.append(f"{name}: {clue}")


    if "wp-content/" in lower_html or "wp-includes/" in lower_html:
        add("WordPress", "common wp-content/wp-includes paths found")
    if "cdn.shopify.com" in lower_html or "shopify.theme" in lower_html:
        add("Shopify", "Shopify resources found")
    if "wixstatic.com" in lower_html:
        add("Wix", "Wix resources found")
    if "static1.squarespace.com" in lower_html or "squarespace" in lower_html:
        add("Squarespace", "characteristic Squarespace resources found")
    if "__next_data__" in lower_html or "_next/static/" in lower_html:
        add("Next.js", "characteristic Next.js resources found")
    if "data-reactroot" in lower_html or "react-dom" in lower_html:
        add("React", "characteristic React markers found")
    if "ng-version=" in lower_html or "angular" in lower_html and "runtime" in lower_html:
        add("Angular", "characteristic Angular markers found")
    if "cdn.jsdelivr.net" in lower_html:
        add("jsDelivr", "jsDelivr CDN reference found")
    if "cdnjs.cloudflare.com" in lower_html:
        add("cdnjs", "cdnjs CDN reference found")

    server = lower_headers.get("server")
    powered_by = lower_headers.get("x-powered-by")
    if server:
        clues.append(f"HTTP Server header: {server}")
    if powered_by:
        clues.append(f"X-Powered-By: {powered_by}")
    if "cf-ray" in lower_headers or "cloudflare" in (server or "").lower():
        add("Cloudflare", "Cloudflare HTTP markers found")
    if "x-vercel-id" in lower_headers:
        add("Vercel", "X-Vercel-ID header found")
    if "x-amz-cf-id" in lower_headers or "x-amz-cf-pop" in lower_headers:
        add("Amazon CloudFront", "CloudFront headers found")

    return {
        "detected": found,
        "clues": clues,
        "note": "These are heuristic indicators, not a guaranteed or exhaustive technology list.",
    }
