"""Live health check for keyless-api entries. No bodies stored, no scraping."""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import json
import ssl
import sys
import time
import urllib.request
from pathlib import Path

from .sources import SOURCES

UA = "Mozilla/5.0 (compatible; osint-cti-toolkit/0.1; keyless-public-endpoints-only)"


def _ctx() -> ssl.SSLContext:
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def probe(src: dict, timeout: float = 30.0) -> dict:
    accept = "application/dns-json" if "doh" in src["id"] else "application/json, application/rss+xml, application/xml, text/xml, */*"
    req = urllib.request.Request(src["url"], headers={"User-Agent": UA, "Accept": accept})
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_ctx()) as resp:
            body = resp.read(2048)  # sample only; never persisted
            status = resp.status
            detail = ""
    except Exception as exc:
        status = getattr(exc, "code", 0) or 0
        body = b""
        detail = type(exc).__name__ + ": " + str(exc)[:90]
    return {
        "id": src["id"], "layer": src["layer"], "lang": src["lang"],
        "access": src["access"], "url": src["url"], "status": status,
        "ms": int((time.monotonic() - t0) * 1000), "bytes_sample": len(body), "detail": detail,
    }


def check(limit: int = 0, out: str = "", timeout: float = 30.0) -> list[dict]:
    targets = [s for s in SOURCES if s["access"] == "keyless-api"]
    if limit:
        targets = targets[:limit]
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        rows = list(ex.map(lambda s: probe(s, timeout), targets))
    if out:
        p = Path(out)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("w", encoding="utf-8-sig", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)
    ok = sum(1 for r in rows if r["status"] == 200)
    print(f"keyless-api endpoints: {ok}/{len(rows)} HTTP 200")
    for r in rows:
        if r["status"] != 200:
            print(f"  {r['status'] or 'ERR'} {r['id']}: {r['detail']}")
    return rows


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Check free keyless OSINT/CTI endpoints")
    p.add_argument("--out", default="", help="optional CSV path")
    p.add_argument("--limit", type=int, default=0)
    p.add_argument("--timeout", type=float, default=30.0)
    a = p.parse_args(argv)
    rows = check(limit=a.limit, out=a.out, timeout=a.timeout)
    return 0 if any(r["status"] == 200 for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
