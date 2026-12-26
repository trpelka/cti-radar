"""High-volume free public JSON APIs for real dark/deep-web *claim records*.

Policy:
- Public, keyless, documented JSON endpoints only. No Tor, no login, no scraping.
- `.onion` claim_url values are NEVER fetched; hosts are redacted to
  `[onion-not-fetched]` so the database holds a reference, not an access path.
- Records are CLAIMS by threat actors as mirrored by public trackers, not
  verified breaches and not attribution.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.request

from .classify import scrub_pii
from .fetch import MAX_BYTES, TIMEOUT, UA, _ssl_context

CLAIM_APIS: list[dict] = [
    {
        "id": "ransomware-live",
        "name": "ransomware.live v2 recentvictims",
        "url": "https://api.ransomware.live/v2/recentvictims",
        "doc": "https://www.ransomware.live/api",
        "role": "ransomware leak-site claim tracker",
        "verified": True,
        "cost": "free",
    },
    {
        "id": "ransomlook",
        "name": "RansomLook / api/last",
        "url": "https://www.ransomlook.io/api/last",
        "doc": "https://www.ransomlook.io/",
        "role": "ransomware leak-site claim tracker",
        "verified": True,
        "cost": "free",
    },
]

CLAIM_COLUMNS = [
    "id", "source_id", "source_name", "source_url", "source_kind", "victim", "group_name",
    "country", "activity", "discovered", "description", "onion_ref", "grade",
    "claim_only", "pii_scrubbed", "retrieved",
]


def fetch_json(url: str, max_bytes: int = MAX_BYTES) -> tuple[int, bytes, str]:
    if not url.startswith(("https://", "http://")):
        return 0, b"", "bad scheme"
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=_ssl_context()) as resp:
            body = resp.read(max_bytes + 1)
            if len(body) > max_bytes:
                return 0, b"", f"body exceeds {max_bytes} bytes"
            return resp.status, body, ""
    except Exception as exc:
        return 0, b"", type(exc).__name__ + ": " + str(exc)[:120]


def _redact_onion(url: str) -> str:
    """Keep a reference flag, never a usable .onion address."""
    if not url or not isinstance(url, str):
        return ""
    if ".onion" in url.lower():
        return "[onion-ref-not-fetched]"
    return url[:200]


def _norm_date(val: str) -> str:
    s = str(val or "").strip()
    return s[:25]


def _record(source: dict, victim: str, group: str, country: str, activity: str,
            discovered: str, description: str, onion: str, retrieved: str) -> dict:
    desc, scrubbed = scrub_pii(str(description or ""))
    if len(desc) > 500:
        desc = desc[:497].rstrip() + "..."
    ident = hashlib.sha256(
        (source["id"] + "|" + str(victim) + "|" + str(group) + "|" + _norm_date(discovered)).encode("utf-8")
    ).hexdigest()[:20]
    return {
        "id": ident,
        "source_id": source["id"],
        "source_name": source["name"],
        "source_url": source["url"],
        "source_kind": "ransomware_claim",
        "victim": str(victim or "").strip()[:200],
        "group_name": str(group or "").strip()[:120],
        "country": str(country or "").strip()[:10],
        "activity": str(activity or "").strip()[:120],
        "discovered": _norm_date(discovered),
        "description": desc,
        "onion_ref": _redact_onion(onion),
        "grade": "B2",  # actor claim mirrored by public tracker; not verified
        "claim_only": True,
        "pii_scrubbed": scrubbed,
        "retrieved": retrieved,
    }


def parse_ransomware_live(body: bytes, source: dict, retrieved: str) -> list[dict]:
    data = json.loads(body)
    if not isinstance(data, list):
        raise ValueError("unexpected ransomware.live payload")
    return [
        _record(source, x.get("victim") or x.get("post_title"), x.get("group"),
                x.get("country"), x.get("activity"), x.get("discovered"),
                x.get("description"), x.get("claim_url"), retrieved)
        for x in data if isinstance(x, dict)
    ]


def parse_ransomlook(body: bytes, source: dict, retrieved: str) -> list[dict]:
    data = json.loads(body)
    if not isinstance(data, list):
        raise ValueError("unexpected RansomLook payload")
    out = []
    for x in data:
        if not isinstance(x, dict):
            continue
        desc = str(x.get("description") or "")
        # RansomLook descriptions often begin with the victim's domain.
        m = re.match(r"^([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b", desc.strip())
        out.append(_record(
            source, x.get("post_title"), x.get("group_name"), "", "",
            x.get("discovered"), desc, x.get("link") if x.get("link") != "None" else "", retrieved,
        ))
    return out


PARSERS = {
    "ransomware-live": parse_ransomware_live,
    "ransomlook": parse_ransomlook,
}
