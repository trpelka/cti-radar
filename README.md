[![tests](https://github.com/trpelka/cti-radar/actions/workflows/tests.yml/badge.svg)](https://github.com/trpelka/cti-radar/actions/workflows/tests.yml)

# cti-radar

Four small, testable OSINT / CTI tools built around the same discipline:
**public keyless sources, exact quotes, graded evidence, honest gaps, no
attribution beyond what a source supports.**

| Folder | Job | Tests |
|---|---|---|
| `osint-cti-toolkit/` | Curated, live-checkable catalog of 40 free/safe investigation sources across the whole chain; classifies `keyless-api` / `browser-only` / `free-account` / `tool` / `paid` and probes endpoint health. | 2 |
| `deepweb-free-radar/` | Extortion-claim corpus (Ransomwatch, ransomware.live, RansomLook) + multilingual RSS reporting + group/ATT&CK enrichment, SQLite and query CLI, PII scrubbing. | 8 |
| `cti-signal-radar/` | 19 multilingual public advisory feed groups (54 verified feeds + explicit manual-only gaps), SQLite dedupe, evidence CSV, draft brief and analyst notes template. | 4 |
| `exposure-audit/` | Target-driven external exposure brief: crt.sh subdomains, public DNS, Wayback historical URL leads, and CISA KEV × FIRST EPSS exploit priority. No active scanning. | 2 |

Run any folder independently; no shared runtime dependency.

```powershell
cd osint-cti-toolkit; py -m unittest discover -s tests -q; py -m toolkit --out out/health.csv
cd ../deepweb-free-radar; py -m unittest discover -s tests -q; py -m deepwebradar --days 30 --out out --db data/radar.db
cd ../cti-signal-radar; py -m unittest discover -s tests -q; py -m ctiradar.run --sources-config config/sources.example.json --outdir out
cd ../exposure-audit; py -m unittest discover -s tests -q; py -m exposure --domain example.com --out out
```

## Companion public repos

- [actor-dossier](https://github.com/trpelka/actor-dossier) — evidence-linked
  threat-actor case files with computed Admiralty confidence and optional ATT&CK IDs.
- [reg-radar](https://github.com/trpelka/reg-radar) — NIS2 / DORA / CRA
  regulatory feed monitoring with stateful `new / changed / gone` diffs and an
  obligation matrix.
- [evidence-ledger](https://github.com/trpelka/evidence-ledger) — company
  identity/registry verification and claim-to-source auditing.

## Hard lines (enforced in code)

- No Tor, no `.onion` fetching, no login/paywall/CAPTCHA bypass, no HTML
  scraping as a substitute for access you do not have.
- No active scanning or fetching of discovered URLs; no stolen credentials,
  breach dumps, or personal data stored (`scrub_pii` / `redact_secret`).
- Ransomware victim rows are **actor claims (B2)**, not verified breaches and
  not attribution; upstream country/sector blanks are never inferred.
- Feed failures and language blind spots are recorded as such, never padded.

`cti-signal-radar` drafts are approval-only; nothing is posted automatically.
Portfolio/investigation aid; not legal advice; no clients or commercial demand
claimed.
