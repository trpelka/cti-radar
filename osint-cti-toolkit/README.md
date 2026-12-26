# osint-cti-toolkit

**Curated, live-checkable catalog of free, safe OSINT / CTI investigation sources.**
40 sources across the full investigation chain — extortion claims, group TTPs, vulnerability evidence, passive infrastructure, multilingual official advisories, browser searchers and local tools. Stdlib-only.

## Quick start

```powershell
cd osint-cti-toolkit
py -m unittest discover -s tests -q
py -m toolkit --out out/health.csv      # probes all keyless-api endpoints, no bodies stored
```

## Policy (enforced by classification)

| Access | Automation | Meaning |
|---|---|---|
| `keyless-api` | Yes, by `deepweb-free-radar` / `reg-radar` | Public documented endpoint, no account, machine-readable |
| `browser-only` | **No** | Human research in browser; never scraped |
| `free-account` | Opt-in | Free registration / API key (abuse.ch Auth-Key, Maltego CE) |
| `tool` | Local CLI | theHarvester passive, Amass passive, SpiderFoot |
| `paid` | **Excluded** | Dark Web Informer Plus ($4/mo), enterprise platforms |

Hard lines: no Tor, no `.onion` fetching, no login/paywall/CAPTCHA bypass, no HTML scraping, no stolen credentials or personal-data storage. Every claim record is graded `B2` (actor claim, not verified breach, not attribution).

## The repo set for employability

Four public repos, each with one clear job:

| Repo | Folder here | What it proves |
|---|---|---|
| [cti-radar](https://github.com/trpelka/cti-radar) | `osint-cti-toolkit`, `deepweb-free-radar`, `cti-signal-radar`, `exposure-audit` | Source craftsmanship (40 verified free/safe sources + health check), real corpus engineering (14,677 Ransomwatch sightings, 227 live claims, 772 group profiles, PII scrubbing), 54 multilingual advisory feeds, and target-driven exposure + KEV/EPSS priority |
| [evidence-ledger](https://github.com/trpelka/evidence-ledger) | `intel-core`, `proofdesk` | Evidence discipline: Admiralty grading, source/retrieval ledger, computed confidence, refusal logic, quote-backed claim audit and client packs |
| [actor-dossier](https://github.com/trpelka/actor-dossier) | — | Structured threat-actor case files with evidence-linked assessments |
| [reg-radar](https://github.com/trpelka/reg-radar) | — | Regulatory/operational change monitoring across 9 official sources, Markdown/HTML briefs, 25 tests |

Common thread for interviews: **evidence-first, multilingual (12 working languages + NL/RO), reproducible, safe-by-design, honest about blind spots** — not a "scrape everything" pipeline.

## Known blind spots

DE/IT/PT/SV/NO/DA/ZH/RO have no verified free machine-readable dark/deep-web feed; Russian forum chatter is partial (Kaspersky RU only). Latest health check: **21/23 keyless endpoints HTTP 200**; `ransomware.live` rate-limits to 429 under repeated runs and `crt.sh` is intermittently 502 (Wayback CDX intermittently 503). OTX passive DNS (403), Intelx public API (401) and keyless abuse.ch CSVs (410 since Oct 2026) are gated.

v0.1.0, curated and live-probed 2026-12-22. Portfolio/investigation aid; not legal advice, no clients claimed.
