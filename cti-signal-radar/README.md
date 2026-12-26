# cti-signal-radar

Multilingual-oriented **public advisory signal monitor** (stdlib-only). Fetches public RSS/Atom feeds, deduplicates in SQLite, writes evidence CSV, a draft brief, and an **analyst notes template** you fill by hand.

## Verified snapshot (2026-12-17)

Latest local run: **57 sources attempted, 54 fetched and parsed OK, 3 failures logged, 101 deduped evidence rows, 19/19 language groups with at least one verified automated feed, 4 tests green**. Output is **leads only** — analyst verification is required. Failures and manual-only surfaces stay visible; they are never presented as coverage. LinkedIn drafts are approval-only; nothing is posted automatically.

## What it is

- Evidence-first: every item keeps source URL, retrieved timestamp, language tag, quoted/snippet text in CSV.
- **Configurable multilingual groups** via `--sources-config config/sources.example.json` (19 groups; verified feeds plus explicitly marked manual-only gaps).
- Outputs: `out/evidence.csv`, `out/brief.md`, `out/analyst_notes.md` (template).

## What it is not

- Not a private-intel or dark-web tool. No scraping of sites that require login/paywalls as a substitute for access you don’t have.
- Not automated publishing. Not attribution or severity verdicts.
- Config records which feeds were tested and which surfaces stay manual; re-test URLs before relying on them.

## Run

```powershell
cd cti-signal-radar
py -m unittest discover -s tests -q
py -m ctiradar.run --outdir out
# multilingual/grouped example (edit the file first to add real verified feeds):
py -m ctiradar.run --sources-config config\sources.example.json --outdir out
py -m ctiradar.postdraft --outdir out
```

## Your differentiator (use it)

Fill `analyst_notes.md`: add at least one **native-language insight** note when wording matters, list blind spots (especially RU/ZH if you marked basic), and state audience. That’s what agencies struggle to copy at your personal quality bar.

## Evidence rule

Health lines in the brief record **FAIL/SKIP** honestly. Do not present failed fetches as coverage.
