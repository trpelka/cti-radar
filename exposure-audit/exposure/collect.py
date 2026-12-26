"""Collect external exposure evidence and KEV x EPSS priority data.

Safety:
- Only public keyless JSON endpoints are fetched. No Tor, no login, no HTML scraping.
- Historical URLs from Wayback CDX are treated as *leads*, never fetched, and their
  query strings are stripped so tokens/credentials are never stored.
- TXT records and descriptions pass through conservative secret/email redaction.
"""

from __future__ import annotations

import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from .sources import ENDPOINTS, INTERESTING_PATH

UA = "Mozilla/5.0 (compatible; exposure-audit/0.1; free-public-endpoints-only)"
MAX_BYTES = 6 * 1024 * 1024


def _ctx() -> ssl.SSLContext:
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def fetch_json(url: str, *, accept: str = "application/json", timeout: float = 25.0,
               retries: int = 1) -> tuple[int, object, str]:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept})
    last = ""
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=_ctx()) as resp:
                body = resp.read(MAX_BYTES + 1)
                if len(body) > MAX_BYTES:
                    return 0, None, f"body exceeds {MAX_BYTES} bytes"
                return resp.status, json.loads(body), ""
        except urllib.error.HTTPError as exc:
            return exc.code, None, f"HTTP {exc.code}"
        except Exception as exc:
            last = type(exc).__name__ + ": " + str(exc)[:110]
    return 0, None, last


def redact_secret(text: str) -> tuple[str, bool]:
    """Conservative redaction before storage. Returns (clean, changed)."""
    out = str(text or "")
    changed = False
    patterns = [
        (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[email redacted]"),
        (re.compile(r"(?i)\b(?:token|key|secret|password|passwd|auth|apikey)\s*[=:]\s*[^\s,;\"]{4,}"), "[credential redacted]"),
        (re.compile(r"\b[A-Za-z0-9_-]{28,}\b"), "[long-token redacted]"),
        (re.compile(r"\b\d{8,}\b"), "[number redacted]"),
    ]
    for pat, repl in patterns:
        new, n = pat.subn(repl, out)
        if n:
            changed = True
            out = new
    return out.strip(), changed


def crtsh_subdomains(domain: str) -> tuple[list[str], dict]:
    domain = domain.lower().strip().rstrip(".")
    url = ENDPOINTS["crtsh"].format(domain=urllib.parse.quote(domain))
    status, data, detail = fetch_json(url, timeout=60.0, retries=1)
    if status != 200 or not isinstance(data, list):
        return [], {"source": "crt.sh", "url": url, "status": status, "detail": detail}
    hosts: set[str] = set()
    for row in data:
        if not isinstance(row, dict):
            continue
        for piece in str(row.get("name_value") or "").split("\n"):
            for name in piece.split(","):
                h = name.strip().lower().lstrip("*.")
                if h == domain or h.endswith("." + domain):
                    hosts.add(h)
    return sorted(hosts), {"source": "crt.sh", "url": url, "status": 200,
                           "detail": f"{len(data)} certificate records", "grade": "B2"}


def doh_records(domain: str, rtypes: tuple[str, ...] = ("A", "AAAA", "MX", "NS", "TXT")) -> tuple[list[dict], dict]:
    domain = domain.lower().strip().rstrip(".")
    answers: list[dict] = []
    details: list[str] = []
    for rtype in rtypes:
        url = ENDPOINTS["doh"].format(domain=urllib.parse.quote(domain), rtype=rtype)
        status, data, detail = fetch_json(url, accept="application/dns-json")
        if status != 200 or not isinstance(data, dict):
            details.append(f"{rtype}: {detail or status}")
            continue
        for a in data.get("Answer") or []:
            raw = json.dumps(a.get("data", "")) if rtype == "TXT" else str(a.get("data", ""))
            clean, scrubbed = redact_secret(raw.strip('"'))
            answers.append({
                "type": rtype, "name": str(a.get("name", "")),
                "ttl": a.get("TTL", ""), "data": clean[:300], "pii_scrubbed": scrubbed,
            })
    return answers, {"source": "Cloudflare DoH", "url": "https://cloudflare-dns.com/dns-query",
                     "status": 200 if answers else 0, "detail": "; ".join(details) or f"{len(answers)} records",
                     "grade": "A2"}


def wayback_leads(domain: str, limit: int = 200) -> tuple[list[dict], dict]:
    """Historical URL *leads* only. Query strings stripped; URLs never fetched."""
    domain = domain.lower().strip().rstrip(".")
    url = ENDPOINTS["wayback_cdx"].format(domain=urllib.parse.quote(domain), limit=limit)
    status, data, detail = fetch_json(url, timeout=45.0, retries=1)
    if status != 200 or not isinstance(data, list) or len(data) < 2:
        return [], {"source": "Wayback CDX", "url": url, "status": status, "detail": detail or "empty"}
    header, rows = data[0], data[1:]
    idx = {str(h): i for i, h in enumerate(header)}
    leads: list[dict] = []
    for row in rows:
        if not isinstance(row, list):
            continue
        original = str(row[idx.get("original", 0)]) if idx.get("original", 0) is not None and idx.get("original", 0) < len(row) else ""
        timestamp = str(row[idx.get("timestamp", 1)]) if idx.get("timestamp", 1) is not None and idx.get("timestamp", 1) < len(row) else ""
        path_only = original.split("?", 1)[0]
        low = path_only.lower()
        if not any(p in low for p in INTERESTING_PATH):
            continue
        leads.append({"timestamp": timestamp, "url": path_only[:300], "query_stripped": "?" in original})
    return leads[:50], {"source": "Wayback CDX", "url": url, "status": 200,
                        "detail": f"{len(rows)} archived URLs scanned, {len(leads)} leads (not fetched)",
                        "grade": "B3"}


def kev_epss_priority(top: int = 25) -> tuple[list[dict], dict]:
    """Join CISA KEV (known exploited) with FIRST EPSS (exploit probability)."""
    url = ENDPOINTS["cisa_kev"]
    status, data, detail = fetch_json(url, timeout=30.0)
    if status != 200 or not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        return [], {"source": "CISA KEV", "url": url, "status": status, "detail": detail}
    kevs = data["vulnerabilities"]
    cves = [str(k.get("cveID", "")) for k in kevs if k.get("cveID")]
    epss_map: dict[str, dict] = {}
    for i in range(0, len(cves), 100):
        batch = ",".join(cves[i:i + 100])
        s2, d2, det2 = fetch_json(ENDPOINTS["epss"].format(cves=urllib.parse.quote(batch)), timeout=30.0)
        if s2 == 200 and isinstance(d2, dict):
            for row in d2.get("data") or []:
                if isinstance(row, dict) and row.get("cve"):
                    epss_map[str(row["cve"])] = row
    out = []
    for k in kevs:
        cve = str(k.get("cveID", ""))
        e = epss_map.get(cve, {})
        desc, _ = redact_secret(str(k.get("vulnerabilityName") or ""))
        vendor, _ = redact_secret(str(k.get("vendorProject") or ""))
        product, _ = redact_secret(str(k.get("product") or ""))
        try:
            score = float(e.get("epss", 0) or 0)
        except (TypeError, ValueError):
            score = 0.0
        try:
            pct = float(e.get("percentile", 0) or 0)
        except (TypeError, ValueError):
            pct = 0.0
        out.append({
            "cve": cve, "vendor": vendor, "product": product, "name": desc,
            "date_added": str(k.get("dateAdded") or ""), "due_date": str(k.get("dueDate") or ""),
            "ransomware_use": str(k.get("knownRansomwareCampaignUse") or ""),
            "epss": score, "percentile": pct,
        })
    out.sort(key=lambda r: (r["epss"], r["due_date"]), reverse=True)
    return out[:top], {"source": "CISA KEV + FIRST EPSS",
                       "url": url + " + https://api.first.org/data/v1/epss",
                       "status": 200, "detail": f"{len(kevs)} KEV entries, {len(epss_map)} EPSS scores",
                       "catalog": str(data.get("catalogVersion", "")), "grade": "A2"}


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
