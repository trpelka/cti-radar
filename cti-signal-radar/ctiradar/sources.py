"""
Public advisory/CERT RSS/Atom sources for multilingual CTI monitoring.

Probed mindset: only list sources we treat as fetchable via stdlib HTTP.
Mark uncertain ones in notes. No private/scraped content.
"""
from __future__ import annotations

import hashlib
import re
import unicodedata
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from html import unescape

SOURCES: list[dict] = [
    {
        "id": "cert-pl",
        "name": "CERT Polska (NASK)",
        "country": "PL",
        "lang": "pl",
        "url": "https://cert.pl/feed/",
        "role": "national CERT",
        "verified": True,
    },
    {
        "id": "cert-fr",
        "name": "CERT-FR (ANSSI)",
        "country": "FR",
        "lang": "fr",
        "url": "https://www.cert.ssi.gouv.fr/feed/",
        "role": "national CERT",
        "verified": True,
    },
    {
        "id": "ncsc-uk",
        "name": "NCSC UK",
        "country": "GB",
        "lang": "en",
        "url": "https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml",
        "role": "national CERT",
        "verified": True,
        "note": "relevance varies for non-GB suppliers",
    },
    {
        "id": "us-cert-cisa",
        "name": "CISA Cybersecurity Advisories",
        "country": "US",
        "lang": "en",
        "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
        "role": "national CERT/advisory",
        "verified": False,
        "note": "may block generic urllib UA; try with custom UA (fetch.py sets one)",
    },
    {
        "id": "enisa-news",
        "name": "ENISA News",
        "country": "EU",
        "lang": "en",
        "url": "https://www.enisa.europa.eu/rss/news.rss",
        "role": "EU agency",
        "verified": False,
        "note": "URL may change; verify before relying",
    },
]

TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")


def clean(text: str | None) -> str:
    if not text:
        return ""
    return WS_RE.sub(" ", unescape(TAG_RE.sub(" ", text))).strip()


def normalize(text: str) -> str:
    d = unicodedata.normalize("NFKD", (text or "").lower())
    return "".join(ch for ch in d if not unicodedata.combining(ch))


@dataclass
class Item:
    uid: str
    title: str
    url: str
    published: str
    summary: str
    source_id: str
    source_name: str
    country: str
    lang: str
    role: str


_UID_KEYS = ("utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "fbclid", "gclid")


def normalize_url(url: str) -> str:
    if not url:
        return ""
    base, _, frag = url.partition("#")
    if "?" in base:
        path, _, query = base.partition("?")
        kept = [p for p in query.split("&") if p and p.split("=")[0].lower() not in _UID_KEYS]
        base = path + (("?" + "&".join(kept)) if kept else "")
    else:
        path = base
    if "://" in base:
        scheme, _, rest = base.partition("://")
        host, _, tail = rest.partition("/")
        base = f"{scheme}://{host.lower()}" + (("/" + tail) if tail else "")
    return base.rstrip("/") or path.rstrip("/")


def make_uid(*cands: str) -> str:
    for c in cands:
        if c:
            basis = normalize_url(c) if c.startswith("http") else str(c).strip()
            return hashlib.sha1(basis.encode("utf-8")).hexdigest()[:20]
    return ""


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower()


def _first_text(node: ET.Element, *names: str) -> str:
    for ch in node:
        if _local(ch.tag) in names:
            if ch.text and ch.text.strip():
                return ch.text.strip()
            href = ch.get("href")
            if href:
                return href
    return ""


def parse_feed(source: dict, text: str) -> list[Item]:
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return []
    items: list[Item] = []
    for node in root.iter():
        if _local(node.tag) not in ("item", "entry"):
            continue
        title = clean(_first_text(node, "title"))
        if not title:
            continue
        url = _first_text(node, "link")
        if not url.startswith("http"):
            url = ""
        guid = _first_text(node, "guid", "id")
        published = clean(_first_text(node, "pubdate", "published", "updated", "date"))
        summary = clean(_first_text(node, "description", "summary", "content", "encoded"))
        uid = make_uid(guid, url, title)
        items.append(
            Item(
                uid=uid,
                title=title,
                url=normalize_url(url) if url else normalize_url(guid),
                published=published,
                summary=summary[:800],
                source_id=source["id"],
                source_name=source["name"],
                country=source["country"],
                lang=source["lang"],
                role=source["role"],
            )
        )
    return items
