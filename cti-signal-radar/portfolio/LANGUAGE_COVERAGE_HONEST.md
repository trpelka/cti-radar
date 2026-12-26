# Language coverage — honest statement (no gaps fabricated)

**Last updated:** 2026-12-12 (search + verify pass: added SK RSS, added Canada Cyber.gc Alerts/News, added NCSC-FI news.xml; verified by fetch+parse)

## Principle
"10+ languages" (plus NL/RO used for analysis) means **declared language groups in configs** (`cti-signal-radar/config/sources.example.json`, `config/sources.cee-ru8.example.json`), not "every language has perfect daily coverage." No source is claimed verified unless tested (HTTP 200 + parsed count recorded) in run logs.

## Tooling notes
- `ctiradar.fetch`: browser-like `User-Agent`, expanded `Accept`, retries on 403/429/5xx/transport errors (up to 2). Some CDNs/WAFs still block in some environments (e.g. CISA in tests) -> manual/web/JSON unless proven otherwise.
- `ctiradar.run`: logs per-source fetched bytes, parsed/kept/new; warns on **HTTP 200 but 0 parsed** (format/HTML/JS mismatch), not "no news." Dedup by URL hash in SQLite.

## Per-language status (`config/sources.example.json`, tested 2026-12-12)
| Language/group | Verified automated (RSS/Atom/feeds) | Unverified/manual | Notes |
|---|---|---|---|
| EN (global/EU/CA) | CERT-EU, Canada Cyber.gc Alerts, Canada Cyber.gc News, The Record, BleepingComputer, Securelist, Unit42, MS Security Blog, Bitdefender Labs, Recorded Future, JPCERT/CC EN, CERT.at EN | CISA KEV (web, no stable RSS) | CISA 403 in tests -> manual/JSON (credible source, not automatable via RSS here). |
| PL | CERT.pl, Sekurak, Niebezpiecznik, Zaufana 3S | - | 4 verified. |
| FR | CERT-FR, Avis, CTI, IOC, Sekoia (EN), ZATAZ | - | 6 verified. |
| IT | CSIRT Italia, CERT-AGID | - | 2 verified. |
| PT (+BR) | CNCS Alertas/Noticias (PT), CERT.br Novidades (BR) | - | CTIR Gov no verified RSS -> manual. |
| ES | INCIBE Avisos, INCIBE Vulnerabilidades (ES) | - | CCN-CERT 403 in tests -> manual (INCIBE primary). |
| DE | CERT-Bund WID, BSI Burger-CERT, heise Security | - | 3 verified. |
| SV | CERT-SE Atom, Computer Sweden | - | 2 verified. |
| NO | NSM Nyheter, digi.no | KraftCERT manual (no stable RSS) | KraftCERT RSS/Atom variants tested 404 -> manual (kraftcert.no/nyheter/). |
| DA | SAMSIK feed, Version2 | - | 2 verified. |
| NL | NCSC-NL Advisories, Nieuws | - | 2 verified. |
| RO | DNSC feed, Bitdefender Labs (EN) | - | 2 verified. |
| FI (EN/FI) | NCSC-FI English feed, NCSC-FI news.xml (FI/EN mixed) | - | Verified 2026-12-12 (parsed). |
| BG | GovCERT.bg (BG), GovCERT.bg (EN feed) | - | 2 verified 2026-12-12. cert.bg feeds parsed 0 in tests (not usable in pipeline). |
| HU | NKI hirek, riasztasok | - | 2 verified. |
| RU | Securelist (EN), Habr Infosec (RU) | - | Vendor/community; RU official manual-only (geo/TLS/RSS). Corroborate attribution. |
| ZH | HKCERT EN, iThome TW (general RSS) | - | CN/TW official RSS not reliably verified -> manual; filter iThome manually. |
| SK | SK-CERT RSS (index.html?feed=rss) | - | Verified 2026-12-12 (HTTP 200, parsed 10). |
| LT | NKSC (LRV) news RSS (lt/naujienos/rss/) | NKSC website manual supplement | Verified 2026-12-12 (HTTP 200, parsed 30). Main nksc.lt feed endpoints 403 -> use LRV RSS. |

**Last run (example, 2026-12-12):** `py -m ctiradar.run --sources-config config/sources.example.json --outdir out --limit-per-source 5` -> 57 sources attempted, 101 new items in that run (see `out/evidence.csv` and run logs). Tests: `py -m unittest discover -s tests -q` OK.

## Explicit gaps / not verified (do not claim coverage)
- **NO KraftCERT:** no stable RSS found (tested 404 variants) -> manual only (credible source, no automatable RSS).
- **ES CCN-CERT:** 403 in tests -> manual (INCIBE is verified automated for ES).
- **CISA:** 403 / no stable RSS in tests -> manual/JSON workflow (credible source, blocked here).
- **RU official (BDU/NKTsKI/GosSOPKA context), ZH official CN/TW (CNCERT/CNVD/CVERC/TWCERT/QiAnXin):** manual-only watchlists (no reliable simple RSS verified).
- **BG:** GovCERT.bg BG+EN verified; cert.bg feeds parsed 0 in tests (kept out).
- **SK:** SK-CERT RSS verified (encoding artifacts possible in titles) - acceptable with caveat.
- **LT:** NKSC LRV news RSS verified; main nksc.lt feed endpoints blocked -> supplement manually.

## Reporting rule
Every brief/post/run summary must state config, date checked, attempted/ok/fail/parse0 (from logs), and blind spots. Output is leads; analyst verification required.

## Update rule
After changes, update this file and `SOURCES_BY_LANGUAGE_10PLUS.md` with dates, URLs, statuses, parsed counts.