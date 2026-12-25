from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
from bs4 import BeautifulSoup

from .network import safe_get_response

USER_AGENT = "ReconLite/1.2 (passive public website metadata lookup)"
MAX_PAGE_BYTES = 750_000
MAX_AUX_BYTES = 100_000
MAX_REDIRECTS = 3


def _fetch_limited(url: str, max_bytes: int = MAX_PAGE_BYTES) -> dict[str, Any]:
    response = safe_get_response(
        url,
        timeout=10.0,
        headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml;q=0.9"},
        max_bytes=max_bytes,
        max_redirects=MAX_REDIRECTS,
        allow_truncate=True,
    )
    content_type = response.headers.get("content-type", "")
    encoding = "utf-8"
    match = re.search(r"charset=([\w-]+)", content_type, flags=re.I)
    if match:
        encoding = match.group(1)
    body = response.content.decode(encoding, errors="replace")
    return {
        "requested_url": url,
        "final_url": response.extensions.get("reconlite_final_url", str(response.url)),
        "status_code": response.status_code,
        "headers": {
            key.lower(): value
            for key, value in response.headers.items()
            if key.lower() not in {"set-cookie", "set-cookie2", "authorization", "proxy-authenticate"}
        },
        "body": body,
        "bytes_read": len(response.content),
        "truncated": bool(response.extensions.get("reconlite_truncated", False)),
    }


def _meta_content(soup: BeautifulSoup, key: str, attr: str = "name") -> str | None:
    tag = soup.find("meta", attrs={attr: re.compile(rf"^{re.escape(key)}$", re.I)})
    if tag and tag.get("content"):
        return str(tag.get("content")).strip()
    return None


def _extract_legal_mentions(soup: BeautifulSoup) -> dict[str, Any]:
    legal_links: list[dict[str, str]] = []
    for anchor in soup.find_all("a", href=True):
        label = " ".join(anchor.get_text(" ", strip=True).split())
        href = str(anchor.get("href", "")).strip()
        combined = f"{label} {href}".lower()
        if any(term in combined for term in ("license", "licence", "copyright", "legal", "terms", "ліценз", "авторськ")):
            legal_links.append({"text": label[:120] or "(untitled)", "href": href[:500]})
        if len(legal_links) >= 25:
            break

    text = " ".join(soup.stripped_strings)
    patterns = [r"©\s?.{0,100}", r"copyright.{0,120}", r"licensed under.{0,120}", r"ліценз.{0,100}"]
    mentions: list[str] = []
    for pattern in patterns:
        for match in re.finditer(pattern, text, flags=re.I):
            snippet = " ".join(match.group(0).split())
            if snippet and snippet not in mentions:
                mentions.append(snippet[:180])
            if len(mentions) >= 12:
                break
    return {"links": legal_links, "text_mentions": mentions}


def parse_website(url: str) -> dict[str, Any]:
    try:
        fetched = _fetch_limited(url)
    except httpx.HTTPError as exc:
        return {
            "requested_url": url,
            "final_url": url,
            "status_code": None,
            "content_type": None,
            "headers": {},
            "bytes_read": 0,
            "body_truncated": False,
            "title": None,
            "description": None,
            "keywords": None,
            "canonical": None,
            "favicon": None,
            "internal_links": [],
            "external_links": [],
            "social_links": [],
            "robots_txt": None,
            "sitemap_urls": [],
            "legal": {"links": [], "text_mentions": []},
            "_html_for_detection": "",
            "error": f"Website request failed: {type(exc).__name__}: {exc}",
            "note": "Website content could not be retrieved. The remaining analysis modules will continue.",
            "ssl_verification_failed": "CERTIFICATE_VERIFY_FAILED" in str(exc).upper(),
        }
    content_type = fetched["headers"].get("content-type", "")
    is_html = "html" in content_type.lower() or "xhtml" in content_type.lower()
    result: dict[str, Any] = {
        "requested_url": url,
        "final_url": fetched["final_url"],
        "status_code": fetched["status_code"],
        "content_type": content_type,
        "headers": fetched["headers"],
        "bytes_read": fetched["bytes_read"],
        "body_truncated": fetched["truncated"],
        "title": None,
        "description": None,
        "keywords": None,
        "canonical": None,
        "favicon": None,
        "internal_links": [],
        "external_links": [],
        "social_links": [],
        "robots_txt": None,
        "sitemap_urls": [],
        "legal": {"links": [], "text_mentions": []},

        "_html_for_detection": fetched["body"] if is_html else "",
        "error": None,
    }

    if not is_html:
        result["note"] = "The response is not identified as HTML; content analysis was skipped. No files are executed."
        return result

    soup = BeautifulSoup(fetched["body"], "html.parser")
    result["title"] = soup.title.get_text(" ", strip=True) if soup.title else None
    result["description"] = _meta_content(soup, "description")
    result["keywords"] = _meta_content(soup, "keywords")

    canonical_tag = soup.find("link", rel=lambda value: value and "canonical" in str(value).lower())
    if canonical_tag and canonical_tag.get("href"):
        result["canonical"] = urljoin(fetched["final_url"], canonical_tag["href"])

    icon_tag = soup.find("link", rel=lambda value: value and "icon" in str(value).lower())
    if icon_tag and icon_tag.get("href"):
        result["favicon"] = urljoin(fetched["final_url"], icon_tag["href"])
    else:
        parsed_final = urlsplit(fetched["final_url"])
        result["favicon"] = f"{parsed_final.scheme}://{parsed_final.netloc}/favicon.ico"

    base_host = (urlsplit(fetched["final_url"]).hostname or "").lower()
    internal: list[str] = []
    external: list[str] = []
    social: list[str] = []
    seen: set[str] = set()
    social_domains = ("facebook.com", "instagram.com", "linkedin.com", "youtube.com", "x.com", "twitter.com", "t.me", "github.com")

    for anchor in soup.find_all("a", href=True):
        href = str(anchor.get("href", "")).strip()
        if not href or href.startswith(("mailto:", "tel:", "javascript:", "data:")):
            continue
        absolute = urljoin(fetched["final_url"], href)
        parsed = urlsplit(absolute)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            continue
        normalized = absolute.split("#", 1)[0]
        if normalized in seen:
            continue
        seen.add(normalized)
        target_host = parsed.hostname.lower()
        is_internal = target_host == base_host or target_host.endswith("." + base_host)
        if is_internal:
            if len(internal) < 100:
                internal.append(normalized)
        else:
            if len(external) < 100:
                external.append(normalized)
            if any(target_host == domain or target_host.endswith("." + domain) for domain in social_domains):
                if len(social) < 30:
                    social.append(normalized)

    result["internal_links"] = internal
    result["external_links"] = external
    result["social_links"] = social
    result["legal"] = _extract_legal_mentions(soup)


    parsed_final = urlsplit(fetched["final_url"])
    origin = f"{parsed_final.scheme}://{parsed_final.netloc}"
    for path in ("/robots.txt", "/sitemap.xml"):
        try:
            aux = _fetch_limited(urljoin(origin, path), max_bytes=MAX_AUX_BYTES)
            if path.endswith("robots.txt") and aux["status_code"] == 200:
                result["robots_txt"] = aux["body"][:6000]
            elif path.endswith("sitemap.xml") and aux["status_code"] == 200:
                sitemap_soup = BeautifulSoup(aux["body"], "html.parser")
                locs = [loc.get_text(strip=True) for loc in sitemap_soup.find_all("loc")]
                result["sitemap_urls"] = locs[:50]
        except Exception:

            pass

    return result
