"""Public feed fetch + RSS/Atom parsing. Stdlib only, no Tor, no scraping."""

from __future__ import annotations

import email.utils
import hashlib
import html
import re
import ssl
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

MAX_BYTES = 4 * 1024 * 1024
TIMEOUT = 30
UA = "Mozilla/5.0 (compatible; deepweb-free-radar/0.1; public-feeds-only)"


def _ssl_context() -> ssl.SSLContext:
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def fetch_feed(url: str) -> tuple[int, bytes, str]:
    """Fetch a public feed over HTTPS. Returns (status, body, detail)."""
    if not url.startswith(("https://", "http://")):
        return 0, b"", "bad scheme"
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml, */*"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=_ssl_context()) as resp:
            body = resp.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                return 0, b"", f"body exceeds {MAX_BYTES} bytes"
            return resp.status, body, ""
    except urllib.error.HTTPError as exc:
        return exc.code, b"", f"HTTP {exc.code}"
    except Exception as exc:
        return 0, b"", type(exc).__name__ + ": " + str(exc)[:120]


def _strip_tags(text: str) -> str:
    text = re.sub(r"<[^>]+>", " ", text or "")
    text = html.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def parse_feed(body: bytes, source: dict, retrieved: str) -> list[dict]:
    """Parse RSS 2.0 or Atom into normalized item dicts."""
    root = ET.fromstring(body)
    items: list[dict] = []
    nodes = [n for n in root.iter() if _local(n.tag) in ("item", "entry")]
    for node in nodes:
        fields: dict[str, str] = {}
        for child in node:
            key = _local(child.tag)
            if key not in fields:
                fields[key] = "".join(child.itertext()).strip()
        title = _strip_tags(fields.get("title", ""))
        link = fields.get("link", "").strip()
        if not link:
            for child in node:
                if _local(child.tag) == "link" and child.attrib.get("href"):
                    link = child.attrib["href"].strip()
                    break
        description = _strip_tags(fields.get("description") or fields.get("summary") or fields.get("content") or "")
        pub = fields.get("pubdate") or fields.get("published") or fields.get("updated") or ""
        published = ""
        if pub:
            try:
                dt = email.utils.parsedate_to_datetime(pub)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                published = dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            except Exception:
                published = pub[:40]
        ident = hashlib.sha256((source["id"] + "|" + (link or title)).encode("utf-8")).hexdigest()[:20]
        items.append({
            "id": ident,
            "source_id": source["id"],
            "source_name": source["name"],
            "source_url": source["url"],
            "country": source.get("country", ""),
            "lang": source.get("lang", "en"),
            "cost": "free",
            "role": source.get("role", ""),
            "title": title,
            "link": link,
            "published": published,
            "retrieved": retrieved,
            "summary": description,
        })
    return items
