"""Keyless public endpoints only. No Tor, no scraping, no login/paywall bypass."""

ENDPOINTS = {
    "crtsh": "https://crt.sh/?q=%25.{domain}&output=json",
    "doh": "https://cloudflare-dns.com/dns-query?name={domain}&type={rtype}",
    "wayback_cdx": "https://web.archive.org/cdx/search/cdx?url={domain}/*&output=json&filter=statuscode:200&collapse=urlkey&limit={limit}",
    "cisa_kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "epss": "https://api.first.org/data/v1/epss?cve={cves}",
}

# Patterns that make a historical URL an investigation lead — NEVER fetched.
INTERESTING_PATH = (
    "admin", "staging", "dev.", "test.", "api/", "config", "backup", ".env",
    ".git", "login", "wp-admin", "phpmyadmin", "actuator", "swagger", "debug",
    "token", "secret", "internal", "jenkins", "grafana", "kibana",
)
