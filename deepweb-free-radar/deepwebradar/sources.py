"""Free-only source registry.

Policy (enforced in code):
- Every source must have cost == "free" and a public, machine-readable feed.
- No Tor, no login/paywall bypass, no paid tiers, no scraping of HTML pages.
- Only feeds verified live on 2026-12-22 are marked verified=True.
- Unavailable / unverified surfaces live in PENDING with the exact URL and reason,
  so gaps are visible rather than silently dropped or faked.

Coverage follows Bartosz Pelka's profile source-data.md (12 working languages,
plus NL/RO for source analysis). Russian and Chinese are known blind spots for
public machine-readable forum coverage; only verified free feeds are listed.
"""

from __future__ import annotations

# --------------------------------------------------------------------------
# Verified free feeds (live-probed 2026-12-22; HTTP 200 + parseable RSS/Atom)
# --------------------------------------------------------------------------

SOURCES: list[dict] = [
    # --- Direct dark/deep-web reporting desks (free tier only) ---
    {
        "id": "socradar",
        "name": "SOCRadar Dark Web category (incl. Dark Web Team weekly roundups)",
        "country": "GLOBAL", "lang": "en", "cost": "free",
        "url": "https://socradar.io/blog/category/dark-web/feed/",
        "role": "dark-web reporting", "verified": True,
        "note": "Highest free RSS yield: dark-web-specific full-text posts naming forums, handles, dates, claimed records and source screenshots. General /feed/ is ~10% yield.",
    },
    {
        "id": "darkwebinformer",
        "name": "Dark Web Informer (general public RSS)",
        "country": "GLOBAL", "lang": "en", "cost": "free",
        "url": "https://darkwebinformer.com/rss/",
        "role": "dark-web reporting", "verified": True,
        "note": "Free RSS = general cyber news only. Forum feeds, unredacted breach data and JSON/CSV export are paid (Plus $4/mo) and are deliberately excluded.",
    },
    {
        "id": "darkwebinformer-cybercrime",
        "name": "Dark Web Informer — Cybercrime tag RSS",
        "country": "GLOBAL", "lang": "en", "cost": "free",
        "url": "https://darkwebinformer.com/tag/cybercrime/rss/",
        "role": "dark-web reporting", "verified": True,
        "note": "Real underground forum-post reporting: actor handles, advertised services, claimed records, dates. 15 items, newest 2026-09-24 (not real-time).",
    },
    {
        "id": "recordedfuture",
        "name": "Recorded Future / Insikt Group",
        "country": "GLOBAL", "lang": "en", "cost": "free",
        "url": "https://www.recordedfuture.com/feed",
        "role": "vendor research", "verified": True,
        "note": "Finished research and technical analysis (IOCs, YARA); not raw forum quotes.",
    },
    {
        "id": "cyble",
        "name": "Cyble Blog (Dark Web Monitoring category)",
        "country": "GLOBAL", "lang": "en", "cost": "free",
        "url": "https://cyble.com/blog/feed/",
        "role": "vendor research", "verified": True,
        "note": "Open-web summaries and news; own disclaimer asks readers to confirm original sources.",
    },
    # --- Multilingual security research (vendor, free RSS) ---
    {
        "id": "kaspersky-ru",
        "name": "Kaspersky Blog (RU)",
        "country": "RU", "lang": "ru", "cost": "free",
        "url": "https://www.kaspersky.ru/blog/feed/",
        "role": "vendor research", "verified": True,
        "note": "Russian-language research; RU forum/underground chatter coverage is partial.",
    },
    {
        "id": "securelist",
        "name": "Securelist (Kaspersky)",
        "country": "GLOBAL", "lang": "en", "cost": "free",
        "url": "https://securelist.com/feed/",
        "role": "vendor research", "verified": True,
    },
    {
        "id": "talos",
        "name": "Cisco Talos Blog",
        "country": "GLOBAL", "lang": "en", "cost": "free",
        "url": "https://blog.talosintelligence.com/feed/",
        "role": "vendor research", "verified": True,
    },
    {
        "id": "unit42",
        "name": "Palo Alto Networks Unit 42",
        "country": "GLOBAL", "lang": "en", "cost": "free",
        "url": "https://unit42.paloaltonetworks.com/feed/",
        "role": "vendor research", "verified": True,
    },
    # --- National CERT / authority feeds (official signal, not forum chatter) ---
    {
        "id": "cert-pl",
        "name": "CERT Polska (NASK)",
        "country": "PL", "lang": "pl", "cost": "free",
        "url": "https://cert.pl/feed/",
        "role": "national CERT", "verified": True,
    },
    {
        "id": "cert-fr",
        "name": "CERT-FR (ANSSI)",
        "country": "FR", "lang": "fr", "cost": "free",
        "url": "https://www.cert.ssi.gouv.fr/feed/",
        "role": "national CERT", "verified": True,
    },
    {
        "id": "ncsc-nl",
        "name": "NCSC-NL Advisories",
        "country": "NL", "lang": "nl", "cost": "free",
        "url": "https://advisories.ncsc.nl/rss/advisories",
        "role": "national CERT", "verified": True,
    },
    {
        "id": "nukib-cz",
        "name": "NUKIB (Czech Republic)",
        "country": "CZ", "lang": "cs", "cost": "free",
        "url": "https://nukib.gov.cz/rss.xml",
        "role": "national authority", "verified": True,
    },
    {
        "id": "cert-lv",
        "name": "CERT.LV",
        "country": "LV", "lang": "en", "cost": "free",
        "url": "https://cert.lv/en/feed/rss/all",
        "role": "national CERT", "verified": True,
    },
    {
        "id": "ncsc-uk",
        "name": "NCSC UK Advisories",
        "country": "GB", "lang": "en", "cost": "free",
        "url": "https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml",
        "role": "national CERT", "verified": True,
    },
    {
        "id": "incibe-es",
        "name": "INCIBE (Spain)",
        "country": "ES", "lang": "es", "cost": "free",
        "url": "https://www.incibe.es/rss.xml",
        "role": "national authority", "verified": True,
    },
    # --- Independent cyber press (context / leads only, never verdicts) ---
    {
        "id": "therecord",
        "name": "The Record",
        "country": "GLOBAL", "lang": "en", "cost": "free",
        "url": "https://therecord.media/feed",
        "role": "press", "verified": True,
    },
    {
        "id": "bleepingcomputer",
        "name": "BleepingComputer",
        "country": "GLOBAL", "lang": "en", "cost": "free",
        "url": "https://www.bleepingcomputer.com/feed/",
        "role": "press", "verified": True,
    },
    {
        "id": "darkreading",
        "name": "Dark Reading",
        "country": "GLOBAL", "lang": "en", "cost": "free",
        "url": "https://www.darkreading.com/rss.xml",
        "role": "press", "verified": True,
    },
    {
        "id": "thehackernews",
        "name": "The Hacker News",
        "country": "GLOBAL", "lang": "en", "cost": "free",
        "url": "https://thehackernews.com/feeds/posts/default",
        "role": "press", "verified": True,
    },
]

# --------------------------------------------------------------------------
# Gaps: verified failures or untested surfaces. NOT coverage.
# --------------------------------------------------------------------------

PENDING: list[dict] = [
    {"id": "flashpoint", "lang": "en", "url": "https://flashpoint.io/blog/feed/",
     "status": "stale feed: newest item 2023-10-18 despite 2026 lastBuildDate", "needs": "site discovery, not RSS monitoring"},
    {"id": "socradar-comments", "lang": "en", "url": "https://socradar.io/blog/feed/",
     "status": "empty comments feed; use https://socradar.io/feed/", "needs": "none - documented trap"},
    {"id": "bsi-de", "lang": "de", "url": "https://www.bsi.bund.de/SiteGlobals/Functions/RSSFeed/DE/RSSNewsfeed/RSSNewsfeed_XML.xml",
     "status": "404", "needs": "discover current DE feed or HTML adapter"},
    {"id": "acn-it", "lang": "it", "url": "https://www.acn.gov.it/rss.xml",
     "status": "403", "needs": "discover official IT feed"},
    {"id": "cert-se", "lang": "sv", "url": "https://www.cert.se/rss.xml",
     "status": "404", "needs": "verify SV feed"},
    {"id": "ncsc-no", "lang": "no", "url": "https://www.ncsc.no/rss",
     "status": "HTML, not RSS", "needs": "verify NO feed"},
    {"id": "cfcs-dk", "lang": "da", "url": "https://cfcs.dk/rss/",
     "status": "HTML, not RSS", "needs": "verify DK feed"},
    {"id": "cert-pt", "lang": "pt", "url": "https://www.cert.pt/rss.xml",
     "status": "connection reset", "needs": "re-probe PT feed"},
    {"id": "cert-gib-ru", "lang": "ru", "url": "https://www.cert-gib.ru/feed/",
     "status": "HTML, not RSS", "needs": "HTML adapter or alternate RU feed"},
    {"id": "rucert-ru", "lang": "ru", "url": "https://www.rucert.ru/feed/",
     "status": "certificate verification failed", "needs": "verify RU CERT feed"},
    {"id": "ptsecurity-ru", "lang": "ru", "url": "https://www.ptsecurity.com/ru-ru/research/rss/",
     "status": "certificate verification failed", "needs": "verify RU vendor feed"},
    {"id": "darkweb-zh", "lang": "zh", "url": "",
     "status": "no verified free machine-readable ZH dark/deep-web source", "needs": "source discovery; ZH is a profile blind spot"},
    {"id": "darkweb-ro", "lang": "ro", "url": "",
     "status": "no verified free machine-readable RO source", "needs": "source discovery (source-analysis language)"},
    {"id": "darkwebinformer-plus", "lang": "en", "url": "https://darkwebinformer.com/pricing/",
     "status": "PAID ($4/mo Plus): 34+ forums, unredacted breach data, JSON/CSV export", "needs": "excluded by free-only policy"},
    {"id": "abuse-ch-keyless", "lang": "en", "url": "https://threatfox.abuse.ch/downloads/csv_recent/",
     "status": "HTTP 410 Gone since Oct 2026; free Auth-Key account now required", "needs": "free registration (account required) -> excluded by keyless-only policy"},
]

# Profile-derived language set (source-data.md)
PROFILE_LANGUAGES = {
    "pl": "Polish", "en": "English", "ru": "Russian", "de": "German",
    "es": "Spanish", "fr": "French", "it": "Italian", "pt": "Portuguese",
    "sv": "Swedish", "no": "Norwegian", "da": "Danish", "zh": "Chinese",
    "nl": "Dutch (source analysis)", "ro": "Romanian (source analysis)",
}


def load_sources(path: str | None = None) -> list[dict]:
    """Load verified free sources; optionally merge a JSON config of extra free sources.

    Paid sources are rejected, never silently allowed.
    """
    sources = [dict(s) for s in SOURCES if s.get("verified") and s.get("cost") == "free"]
    if path:
        import json
        with open(path, encoding="utf-8") as fh:
            cfg = json.load(fh)
        for extra in cfg.get("sources", []):
            if extra.get("cost") != "free":
                raise ValueError(f"paid source rejected by free-only policy: {extra.get('id')}")
            if not str(extra.get("url", "")).startswith(("https://", "http://")):
                raise ValueError(f"bad source url: {extra.get('id')}")
            if not extra.get("verified"):
                raise ValueError(f"unverified source rejected: {extra.get('id')}")
            sources.append(dict(extra))
    ids = [s["id"] for s in sources]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate source id in registry")
    return sources
