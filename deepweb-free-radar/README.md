# deepweb-free-radar

**Free-only, evidence-first, multilingual CTI / dark-deep-web reporting & claim-corpus toolkit.**
Stdlib-only. Separate from `reg-radar` and `cti-signal-radar`; CSV schemas are designed to merge into `intel-core`.

## What it actually produces (live run 2026-12-22)

| Output | Content |
|---|---|
| `out/corpus.csv` | **14,677** Ransomwatch actor claim sightings across **129** claiming group names (136 with country). `.onion` hosts redacted. |
| `out/claims.csv` | **227** live claim records from `api.ransomware.live/v2/recentvictims` (100) + `ransomlook.io/api/last` (127), with country/sector where available. |
| `out/groups.csv` | **772** tracked extortion groups: 450 from `api.ransomware.live/v2/groups` (**69 with MITRE ATT&CK technique IDs, 71 with tools**), 322 additional from `ransomlook.io/api/groups`. |
| `out/evidence.csv` | Multilingual RSS reporting (20 feeds, 10 relevant): `socradar` dark-web category, `darkwebinformer` cybercrime tag, `kaspersky-ru`, `bleepingcomputer`, `therecord`, official CERTs. |
| `out/brief.md` / `brief.html` | Source usefulness ranking, live claim table, group inventory, exact quotes, language coverage, gaps. |
| `out/corpus-query.md` / `.csv` | Filtered corpus query output (`--group`, `--org`, `--country`, `--since`). |

## Honest boundaries (enforced in code)

- **Free-only, keyless.** `load_sources()` rejects paid/unverified feeds; no login, paywall or CAPTCHA bypass.
- **No Tor, no `.onion` fetching, no HTML scraping.** Only public RSS/Atom feeds and documented JSON APIs over HTTPS. `.onion` hosts/URLs returned by trackers are redacted to `[onion-not-fetched]` — a reference, never an access path.
- **No stolen credentials, breach dumps, or personal data stored.** `scrub_pii()` redacts emails, `key=value` credential pairs, long digit strings and JWTs before SQLite/CSV.
- **Claim-only evidence.** Ransomwatch / ransomware.live / RansomLook rows are *actor claims* mirrored by public trackers (`B2`); group profiles are `B3` context. Not verified breaches, not attribution, not legal advice. Upstream country/sector are blank in 14,541 of 14,677 sightings and are **not inferred**.

## Quick start

```powershell
cd deepweb-free-radar
py -m unittest discover -s tests -q        # 8 tests
py -m deepwebradar --days 30 --out out --db data/radar.db
py -m deepwebradar.corpus --refresh --all --group rhysida --out out
py -m deepwebradar.corpus --org "example" --country Germany --since 2026-12-01 --out out
```

First corpus run downloads ~14.7 MB and caches it in `data/ransomwatch-victims.json` (git-ignored); subsequent runs are offline. Optional extra free feeds via `--config sources.json` (paid/unverified entries raise `ValueError`).

## Free/safe source map (live-probed 2026-12-22)

Layer | Source | Status / use
---|---|---
Extortion claims (volume) | `emdashcyber/ransomwatch` `victims.json`, `api.ransomware.live/v2/recentvictims`, `ransomlook.io/api/last` | **OK, keyless** — actor claims, group/victim/date/sector
Group CTI enrichment | `api.ransomware.live/v2/groups`, `ransomlook.io/api/groups` | **OK, keyless** — ATT&CK TTPs, tools, group profiles
Forum-post reporting | `socradar.io/blog/category/dark-web/feed/`, `darkwebinformer.com/tag/cybercrime/rss/` | **OK, keyless** — handles, advertised services, claimed records; delayed, not real-time
Vulnerability / CVE | `cisa.gov/.../known_exploited_vulnerabilities.json`, `services.nvd.nist.gov/rest/json/cves/2.0` | **OK, keyless** — 451,547 CVEs in NVD
Passive infrastructure | `index.commoncrawl.org/collinfo.json` (131 indexes), `cloudflare-dns.com/dns-query` (DoH) | **OK, keyless** — historical web index, DNS resolution
Degraded on probe | `crt.sh` (502), `web.archive.org/cdx` (503), `data.ransomware.live/posts.json` (429) | Retry with backoff; not assumed available
Gated | abuse.ch ThreatFox/URLhaus (HTTP 410 since Oct 2026; free Auth-Key account), OTX passive DNS (403), Intelx public search (401), Shodan/Censys/FOFA/Netlas (API key) | Excluded by keyless-only policy; abuse.ch is the cheapest legitimate upgrade if an account is acceptable
Paid | Dark Web Informer Plus ($4/mo, 34+ forum feeds), enterprise platforms | Excluded

## Language coverage

Profile-derived 12 working languages + NL/RO source analysis. EN and RU have partial free feed coverage; PL/FR/ES/CS/NL official CERT feeds yield 0 dark-web signal in this window. **DE, IT, PT, SV, NO, DA, ZH, RO are blind spots** for free machine-readable dark/deep-web sources — stated, not dropped.

## Status

v0.2.0, built 2026-12-22. Portfolio/analysis tool; no clients or commercial demand claimed.
