# Cybersecurity / CTI sources by language (10+ languages) — curated, try-hard list (verified in this repo 2026-12-12)

**Owner context:** Bartosz Pelka — EN/PL native; RU, DE, ES, FR, IT, PT conversational; SV, NO, DA, ZH basic; NL, RO usable for source analysis.  
**Rule:** Prefer **official alerts/advisories** and **primary technical research**; treat **local press** as early signal (verify). For **RU/ZH** and some vendor research, note **narrative/state-adjacent/commercial bias** and corroborate.  
**Feeds:** Verified via `ctiradar.fetch` (browser-like UA + retries) + parser in this repo on dates noted. URLs change; re-test before relying.

---

## How to use (triage layers)

| Layer | Role | Example |
|-------|------|---------|
| **Official alerts / advisories** | Authoritative, often slower/sanitized | CERT/CSIRT/agency notices |
| **Technical research / CTI** | TTPs, malware, actor writeups | Vendor labs, national research blogs |
| **Local press / early signal** | Incidents/victims often reported first | Security news sites in-language |

**Rule:** Many republications are not independent confirmations. Keep the original source and note copies.

**Operational (this project):** “HTTP 200 but 0 parsed” = tooling/format issue (HTML/JS/wrong feed path) until proven otherwise — log it; do not claim coverage.

---

## English (EN) — verified automated feeds in `sources.example.json` (2026-12-12)

Verified (parsed > 0 in recent runs): CERT-EU Security Advisories, **Canadian Centre for Cyber Security — Alerts**, **Canadian Centre for Cyber Security — News**, The Record, BleepingComputer, Securelist, Unit42, Microsoft Security Blog, Bitdefender Labs, Recorded Future (blog), JPCERT/CC (EN), CERT.at (EN).  
Manual/unverified: **CISA KEV** (no stable RSS in tests, 403 patterns noted) — use web/JSON workflow.

Also useful (check manually / re-verify RSS): NCSC-UK advisories pages, ENISA publications, Google Threat Intelligence/Mandiant blog, Cisco Talos (feeds may vary).

---

## Polish (PL) — verified

CERT.pl (feed), Sekurak, Niebezpiecznik, Zaufana Trzecia Strona. (4 sources in config, verified.)

---

## French (FR) — verified

CERT-FR (feed), CERT-FR Avis, CERT-FR CTI, CERT-FR IOC, Sekoia.io blog (EN), ZATAZ. (6 verified.)

---

## Italian (IT) — verified

CSIRT Italia (ACN RSS), CERT-AGID. (2 verified.)

---

## Portuguese (PT) — Portugal + Brazil

Verified: CNCS/CERT.PT Alertas, CNCS/CERT.PT Noticias, **CERT.br Novidades** (`https://www.cert.br/rss/certbr-rss.xml`, verified 2026-12-11).  
Manual: **CTIR Gov** (no verified public RSS found in quick tests) — monitor https://www.gov.br/ctir manually.

---

## Spanish (ES) — Spain

Verified: INCIBE-CERT Avisos, INCIBE-CERT Vulnerabilidades (ES feed).  
Manual: **CCN-CERT** feeds returned 403 in tests -> monitor https://www.ccn-cert.cni.es/ manually (use INCIBE as primary here).

---

## German (DE) — verified

CERT-Bund (WID advisories RSS), BSI Burger-CERT RSS, heise Security (Atom). (3 verified.)

---

## Swedish (SV) — verified

CERT-SE (Atom), Computer Sweden RSS. (2 verified.)

---

## Norwegian (NO) — mixed

Verified: NSM Nyheter RSS, digi.no RSS.  
Manual: **KraftCERT** (no stable RSS found in tests, 2026-12-11: tried rss.xml/feed.xml/atom variants -> 404) — monitor https://www.kraftcert.no/nyheter/ manually.

---

## Danish (DA) — verified

SAMSIK feed, Version2 RSS. (2 verified.)

---

## Dutch (NL) — verified

NCSC-NL Advisories RSS, NCSC-NL Nieuws RSS. (2 verified.)

---

## Romanian (RO) — verified

DNSC feed, Bitdefender Labs (EN RSS) as complement. (2 verified in config.)

---

## Finnish (FI/EN) — verified (added 2026-12-12)

Verified: NCSC-FI English feed (`https://kyberturvallisuuskeskus.fi/feed/rss/en`), **NCSC-FI news.xml** (`https://www.kyberturvallisuuskeskus.fi/sites/default/files/rss/news.xml`, parsed in tests 2026-12-12; may be FI/EN mixed).

---

## Bulgarian (BG) — thin but real

Verified: **GovCERT.bg** (`https://www.govcert.bg/feed/`, verified 2026-12-11).  
Not verified: cert.bg feeds parsed 0 in tests; no second verified RSS found. Monitor https://www.govcert.bg/ and https://cert.bg/ manually.

---

## Hungarian (HU) — verified

NKI hirek feed, NKI riasztasok feed. (2 verified.)

---

## Russian (RU) — bias/corroboration required

Verified automated in config: Securelist (EN, vendor; corroborate attribution), Habr Infosecurity (RU, community/leads; verify).  
Manual-only: **RU official** (BDU FSTEC, NKTsKI/GosSOPKA context) often geo/TLS/RSS barriers — use manual watchlists only. Treat vendor attribution carefully.

---

## Chinese (ZH) — bias/corroboration required

Verified automated in config: HKCERT Security Bulletins (EN), iThome (TW, general RSS) — filter security manually (early signal).  
Manual-only: CNCERT/CNVD/CVERC/TWCERT/QiAnXin and most CN official channels have no reliable simple RSS verified in tests — monitor official sites + EN mirrors; prioritize technical IOCs/TTPs and corroborate.

---

## Slovak (SK) — verified (added 2026-12-12)

Verified: **SK-CERT RSS** (`https://www.sk-cert.sk/index.html%3Ffeed=rss`, HTTP 200, parsed 10 on 2026-12-12). Note: some titles may show encoding artifacts in certain views, but items/links are present.  
Also monitor: NBU/NKCBB pages manually for deeper context if needed.

---

## Lithuanian (LT) — GAP (no verified RSS)

No verified parsed RSS found (tested 2026-12-11/12: feed URLs returned 403 or parsed 0).  
Manual monitoring: https://www.nksc.lt/ and https://nksc.lrv.lt/lt/naujienos/ (EN/LT). Record “tested -> 403/parsed 0” in notes; do not claim RSS coverage.

---

## Forums / platforms (manual leads)

X/Twitter lists of CERT accounts and researchers, Telegram groups/channels (high noise, not authoritative alone), Reddit (mixed quality), vendor advisory pages/mail lists, Exploit-DB/NVD for technical corroboration. Use as leads only; verify against primaries.

---

## Maintenance note

- Re-test feed URLs quarterly (sites redesign often).
- In run notes record: date checked, URL, status (ok/403/parse0), parsed count.
- This file must stay in sync with `cti-signal-radar/config/sources.example.json` and `portfolio/LANGUAGE_COVERAGE_HONEST.md`.