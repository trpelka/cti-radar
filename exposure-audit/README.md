# exposure-audit

**Target-driven external exposure & exploit-prioritisation brief from free, safe public sources.**
Answers a question an employer or client actually asks: *"Given this domain, what public exposure exists and which known-exploited CVEs should be prioritised first?"* Stdlib-only.

## Why this instead of another claim tracker

Ransomware claim lists are commodity CTI — everyone in the field knows them. This tool produces a **decision artefact** by joining four independent public evidence streams:

1. **Certificate Transparency (`crt.sh`)** → subdomains / shadow IT / stale non-prod names
2. **Public DNS (Cloudflare DoH, A/AAAA/MX/NS/TXT)** → current mail, name servers, records
3. **Wayback CDX** → *historical admin/config/API-style URL leads* (never fetched, query strings stripped)
4. **CISA KEV × FIRST EPSS** → 1,861 known-exploited CVEs ranked by 30-day exploitation probability, with CISA due dates and known-ransomware-campaign flags

Output: `brief.md`, `brief.html`, `evidence.csv` (source URL, retrieved timestamp, grade), `data.json`.

## Quick start

```powershell
cd exposure-audit
py -m unittest discover -s tests -q
py -m exposure --domain example.com --out out
py -m exposure --kev-only --kev-top 50 --out out
```

Live example (`2026-12-22T1214Z`, `example.com`): 3/4 sources OK, 7 CT subdomains, 9 DNS records, 25 KEV×EPSS priorities; top `CVE-2026-111497` (EPSS 1.0000, Google Brotli), `CVE-2025-53770` (SharePoint, ransomware use: Known). Wayback CDX timed out — reported as `0`, not padded.

## Safety boundaries

- Public keyless JSON endpoints only. No Tor, no login/paywall/CAPTCHA bypass, no HTML scraping, **no active scanning or fetching of discovered URLs**.
- `redact_secret()` strips emails, `token/key/secret/password=...` values, long random tokens and long digit strings before storage; Wayback query strings are always stripped.
- Evidence is graded (`A2` official/DoH, `B2` CT records, `B3` archived leads). Passive evidence only — no claim that a listed asset is vulnerable; not a pentest, not legal advice.

## Limitations

crt.sh (intermittent 502/timeout) and Wayback CDX (intermittent 503/timeout) have retries but can still fail; failures are recorded in `evidence.csv`. EPSS is a community model probability, not a guarantee. No authenticated views, no internal asset inventory, no Vietnamese/ZH/RU passive-web coverage built in.

v0.1.0, built 2026-12-22. Portfolio/investigation tool; no clients or commercial demand claimed.
