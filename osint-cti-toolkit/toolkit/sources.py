"""Curated free/safe OSINT + CTI source catalog.

Every entry is classified by `access`:
- keyless-api   : public documented endpoint, no account, machine-readable
- browser-only  : public browser searcher; NOT scraped by this toolkit
- free-account  : free registration / API key required; outside keyless automation
- paid          : excluded from automation, documented as a boundary

Safety policy: no Tor, no login/paywall/CAPTCHA bypass, no HTML scraping,
no stolen credentials or personal data storage.
"""

from __future__ import annotations

SOURCES: list[dict] = [
    # --- 1. Extortion / actor claim intelligence ---
    {"id": "ransomwatch-corpus", "layer": "claims", "name": "Ransomwatch claim corpus (14,677 sightings)",
     "access": "keyless-api", "url": "https://raw.githubusercontent.com/emdashcyber/ransomwatch/main/site/data/victims.json",
     "gives": "Actor victim claims: group, organization, dates, listing state; onion hosts redacted", "lang": "en"},
    {"id": "ransomware-live", "layer": "claims", "name": "ransomware.live v2 recentvictims (100)",
     "access": "keyless-api", "url": "https://api.ransomware.live/v2/recentvictims",
     "gives": "Live victim claims with country, sector, discovered date, claim ref", "lang": "en"},
    {"id": "ransomware-live-groups", "layer": "groups", "name": "ransomware.live v2 groups (450; 69 with ATT&CK TTPs)",
     "access": "keyless-api", "url": "https://api.ransomware.live/v2/groups",
     "gives": "Extortion group profiles, MITRE ATT&CK technique IDs, tools", "lang": "en"},
    {"id": "ransomlook", "layer": "claims", "name": "RansomLook api/last (127) + api/groups (676)",
     "access": "keyless-api", "url": "https://www.ransomlook.io/api/last",
     "gives": "Live victim claims with descriptions; group inventory", "lang": "en"},
    {"id": "socradar-darkweb", "layer": "forum-reporting", "name": "SOCRadar Dark Web category RSS",
     "access": "keyless-api", "url": "https://socradar.io/blog/category/dark-web/feed/",
     "gives": "Full-text weekly roundups: forums, handles, claimed records, skepticism", "lang": "en"},
    {"id": "dwi-cybercrime", "layer": "forum-reporting", "name": "Dark Web Informer Cybercrime tag RSS",
     "access": "keyless-api", "url": "https://darkwebinformer.com/tag/cybercrime/rss/",
     "gives": "Underground forum-post reports: actor handles, advertised services, claimed records", "lang": "en"},

    # --- 2. Vulnerabilities / exploitation evidence ---
    {"id": "cisa-kev", "layer": "vulns", "name": "CISA Known Exploited Vulnerabilities JSON",
     "access": "keyless-api", "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
     "gives": "Confirmed exploited CVEs, due dates, vendor/project — proof of active exploitation", "lang": "en"},
    {"id": "nvd", "layer": "vulns", "name": "NVD CVE API 2.0 (451,547 CVEs)",
     "access": "keyless-api", "url": "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1",
     "gives": "CVE records, CVSS, CPE, references", "lang": "en"},
    {"id": "github-advisories", "layer": "vulns", "name": "GitHub Advisory Database API",
     "access": "keyless-api", "url": "https://api.github.com/advisories?per_page=1",
     "gives": "GHSA/CVE advisories, affected packages, ecosystem", "lang": "en"},

    # --- 3. Passive infrastructure / DNS / archives ---
    {"id": "commoncrawl", "layer": "infrastructure", "name": "Common Crawl collinfo (131 indexes)",
     "access": "keyless-api", "url": "https://index.commoncrawl.org/collinfo.json",
     "gives": "Historical crawl CDX endpoints for passive URL discovery", "lang": "en"},
    {"id": "wayback-availability", "layer": "infrastructure", "name": "Wayback Machine availability API",
     "access": "keyless-api", "url": "https://archive.org/wayback/available?url=example.com",
     "gives": "Closest archived snapshot for a URL", "lang": "en"},
    {"id": "wayback-cdx", "layer": "infrastructure", "name": "Wayback CDX index",
     "access": "keyless-api", "url": "https://web.archive.org/cdx/search/cdx?url=example.com&output=json&limit=2",
     "gives": "Historical URL/mimetype/status/digest list; intermittent 503", "lang": "en"},
    {"id": "cloudflare-doh", "layer": "infrastructure", "name": "Cloudflare DNS-over-HTTPS",
     "access": "keyless-api", "url": "https://cloudflare-dns.com/dns-query?name=example.com&type=A",
     "gives": "DNS resolution JSON (A/AAAA/MX/TXT/CNAME)", "lang": "en"},
    {"id": "google-doh", "layer": "infrastructure", "name": "Google DNS-over-HTTPS",
     "access": "keyless-api", "url": "https://dns.google/resolve?name=example.com&type=A",
     "gives": "Independent DNS resolution cross-check", "lang": "en"},
    {"id": "crtsh", "layer": "infrastructure", "name": "crt.sh Certificate Transparency",
     "access": "keyless-api", "url": "https://crt.sh/?q=example.com&output=json",
     "gives": "Certificate transparency records / subdomain discovery; intermittent 502", "lang": "en"},
    {"id": "viewdns", "layer": "infrastructure", "name": "ViewDNS.info",
     "access": "browser-only", "url": "https://viewdns.info/",
     "gives": "Passive DNS, reverse IP, WHOIS history (browser research only)", "lang": "en"},
    {"id": "securitytrails", "layer": "infrastructure", "name": "SecurityTrails",
     "access": "browser-only", "url": "https://securitytrails.com/",
     "gives": "Historical DNS/WHOIS (free web tier; API needs key)", "lang": "en"},
    {"id": "fofa", "layer": "infrastructure", "name": "FOFA",
     "access": "browser-only", "url": "https://fofa.info/",
     "gives": "Device/banner search (free web points; API needs key)", "lang": "en,zh"},
    {"id": "netlas", "layer": "infrastructure", "name": "Netlas.io",
     "access": "browser-only", "url": "https://netlas.io/",
     "gives": "Internet asset search (free web tier; API needs key)", "lang": "en"},

    # --- 4. Multilingual official advisories (context/primary official signal) ---
    {"id": "cert-pl", "layer": "official", "name": "CERT Polska", "access": "keyless-api",
     "url": "https://cert.pl/feed/", "gives": "PL advisories and incidents", "lang": "pl"},
    {"id": "cert-fr", "layer": "official", "name": "CERT-FR (ANSSI)", "access": "keyless-api",
     "url": "https://www.cert.ssi.gouv.fr/feed/", "gives": "FR advisories", "lang": "fr"},
    {"id": "ncsc-nl", "layer": "official", "name": "NCSC-NL", "access": "keyless-api",
     "url": "https://advisories.ncsc.nl/rss/advisories", "gives": "NL advisories", "lang": "nl"},
    {"id": "nukib-cz", "layer": "official", "name": "NUKIB", "access": "keyless-api",
     "url": "https://nukib.gov.cz/rss.xml", "gives": "CZ authority advisories", "lang": "cs"},
    {"id": "cert-lv", "layer": "official", "name": "CERT.LV", "access": "keyless-api",
     "url": "https://cert.lv/en/feed/rss/all", "gives": "LV advisories", "lang": "en,lv"},
    {"id": "ncsc-uk", "layer": "official", "name": "NCSC UK", "access": "keyless-api",
     "url": "https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml", "gives": "UK advisories", "lang": "en"},
    {"id": "incibe-es", "layer": "official", "name": "INCIBE", "access": "keyless-api",
     "url": "https://www.incibe.es/rss.xml", "gives": "ES advisories", "lang": "es"},
    {"id": "kaspersky-ru", "layer": "research", "name": "Kaspersky Blog RU", "access": "keyless-api",
     "url": "https://www.kaspersky.ru/blog/feed/", "gives": "RU-language threat research", "lang": "ru"},

    # --- 5. Browser searchers and local tools (documented, never scraped) ---
    {"id": "intelx-public", "layer": "searcher", "name": "Intelligence X public search",
     "access": "browser-only", "url": "https://intelx.io/", "gives": "Public paste/document/leak-index search (no bulk download)", "lang": "en"},
    {"id": "tgstat", "layer": "searcher", "name": "TGStat", "access": "browser-only",
     "url": "https://tgstat.com/", "gives": "Public Telegram channel discovery and search", "lang": "ru,en"},
    {"id": "telemetr", "layer": "searcher", "name": "Telemetr", "access": "browser-only",
     "url": "https://telemetr.me/", "gives": "Public Telegram channel analytics", "lang": "ru,en"},
    {"id": "grep-app", "layer": "searcher", "name": "grep.app", "access": "browser-only",
     "url": "https://grep.app/", "gives": "Public code search (API rate-limited 429 on probe)", "lang": "en"},
    {"id": "yandex", "layer": "searcher", "name": "Yandex", "access": "browser-only",
     "url": "https://yandex.com/", "gives": "RU/CIS/Cyrillic web coverage", "lang": "ru,en"},
    {"id": "baidu", "layer": "searcher", "name": "Baidu", "access": "browser-only",
     "url": "https://www.baidu.com/", "gives": "ZH web coverage (manual research; blind spot for automated feeds)", "lang": "zh"},
    {"id": "seznam", "layer": "searcher", "name": "Seznam", "access": "browser-only",
     "url": "https://search.seznam.cz/", "gives": "CZ/SK web coverage", "lang": "cs,sk"},
    {"id": "theharvester", "layer": "tool", "name": "theHarvester", "access": "tool",
     "url": "https://github.com/laramies/theHarvester", "gives": "Passive email/subdomain/host discovery from public sources", "lang": "en"},
    {"id": "amass-passive", "layer": "tool", "name": "Amass (passive mode)", "access": "tool",
     "url": "https://github.com/owasp-amass/amass", "gives": "Passive attack-surface enumeration; no active brute force", "lang": "en"},
    {"id": "spiderfoot", "layer": "tool", "name": "SpiderFoot HX / CE", "access": "tool",
     "url": "https://www.spiderfoot.net/", "gives": "Automated OSINT pivots across public modules", "lang": "en"},
    {"id": "maltego-ce", "layer": "tool", "name": "Maltego CE", "access": "free-account",
     "url": "https://www.maltego.com/products/maltego-community-edition/", "gives": "Link-analysis graph UI (free community transforms)", "lang": "en"},
    {"id": "abuse-ch", "layer": "iocs", "name": "abuse.ch ThreatFox / URLhaus / MalwareBazaar",
     "access": "free-account", "url": "https://abuse.ch/", "gives": "Real IOC feeds; keyless CSVs HTTP 410 since Oct 2026, free Auth-Key required", "lang": "en"},
    {"id": "dwi-plus", "layer": "forum-reporting", "name": "Dark Web Informer Plus ($4/mo)",
     "access": "paid", "url": "https://darkwebinformer.com/pricing/",
     "gives": "34+ forum feeds, unredacted breach data, JSON/CSV export — paid boundary", "lang": "en"},
]

ACCESS_LEVELS = ("keyless-api", "browser-only", "free-account", "tool", "paid")


def sources_by_access(access: str) -> list[dict]:
    return [s for s in SOURCES if s["access"] == access]
