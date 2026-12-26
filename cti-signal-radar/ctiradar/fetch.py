"""Network fetch with browser-like UA, retries, and no hard dependency."""

from __future__ import annotations

import gzip
import ssl
import time
import urllib.error
import urllib.request
import zlib

# Browser-like UA to reduce WAF/bot false 403s; keep a fallback in notes.
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"
UA_FALLBACK = "regradar/0.2 (+CTI monitoring; transparent fetch)"


def _context() -> ssl.SSLContext | None:
    """Prefer certifi bundle when present (Windows often misses intermediates)."""
    try:
        import certifi  # type: ignore

        return ssl.create_default_context(cafile=certifi.where())
    except Exception:  # noqa: BLE001
        return None


def _do_fetch(url: str, timeout: int, user_agent: str) -> tuple[int, str]:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": user_agent,
            "Accept": "application/rss+xml, application/atom+xml, application/xml, text/xml, text/html;q=0.9, */*;q=0.8",
            "Accept-Language": "en-GB,en;q=0.9,pl;q=0.8",
            "Cache-Control": "no-cache",
            "Pragma": "no-cache",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_context()) as resp:
            raw = resp.read()
            encoding = (resp.headers.get("Content-Encoding") or "").lower()
            if encoding == "gzip" or raw[:2] == b"\x1f\x8b":
                try:
                    raw = gzip.decompress(raw)
                except Exception:  # noqa: BLE001
                    pass
            elif encoding == "deflate":
                try:
                    raw = zlib.decompress(raw, -zlib.MAX_WBITS)
                except Exception:  # noqa: BLE001
                    pass
            charset = "utf-8"
            ctype = resp.headers.get("Content-Type") or ""
            if "charset=" in ctype:
                charset = ctype.split("charset=")[-1].split(";")[0].strip() or "utf-8"
            try:
                body = raw.decode(charset, errors="replace")
            except LookupError:
                body = raw.decode("utf-8", errors="replace")
            return resp.status, body
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read().decode("utf-8", errors="replace") if hasattr(exc, "read") else ""
        except Exception:  # noqa: BLE001
            body = ""
        return exc.code, body[:2000]
    except Exception as exc:  # noqa: BLE001
        return 0, f"__ERROR__{type(exc).__name__}: {exc}"


def fetch(url: str, timeout: int = 30, retries: int = 2) -> tuple[int, str]:
    """Return (status, body). Status 0 means transport error. Retries on 403/429/5xx and on transport errors."""
    last = (0, "")
    for attempt in range(retries + 1):
        ua = UA if attempt == 0 else UA_FALLBACK
        status, body = _do_fetch(url, timeout, ua)
        last = (status, body)
        # success
        if 200 <= status < 300:
            return status, body
        # do not retry client errors except 403/429
        if status in (403, 429) or status == 0 or (500 <= status < 600):
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
        return status, body
    return last
