# D. Portfolio case study (compact)

## Project
**Multilingual CTI/OSINT signal monitoring (public sources)** — a small, auditable pipeline that collects public RSS/Atom cybersecurity/advisory feeds, normalizes items, deduplicates, applies lightweight tagging, and produces reviewable artifacts for analyst work.

**Repository/workspace context:** `cti-signal-radar/` inside `C:\Users\nazwa\Documents\Projekt domyślny` (local workspace). This case study is written for GitHub README or a simple portfolio page.

---

## Problem
Cybersecurity and policy-relevant security updates are published across many countries and languages (CERT/CSIRT sites, national agencies). Manual checking is slow, easy to miss, and hard to track consistently. At the same time, automated “news digests” often hide failures and overstate confidence.

**Goal:** make multilingual monitoring **transparent**: what was collected, from where, in which language, what failed, and what still needs analyst verification.

---

## Sources and geographic coverage (examples)

**CEE-focused config (`sources.cee-ru8.example.json`):** PL, CZ, SK, HU, RO, SI, BG, LT (groups defined).  
- Observed in a recorded run: PL/CZ/HU/RO/SI produced parsed items; **SK/BG** had fetch/parse edge cases recorded (0 parsed in that run context) requiring manual verification; **LT** returned **403** in probes/runs recorded.  
- **RU:** not included as an auto feed (no verified lawful source added) — **explicit blind spot**.  
- **DE:** available in broader config (`sources.example.json`) as CERT-Bund/Bürger-CERT examples, not in the CEE-only set.

**Broader multilingual config (`sources.example.json`) includes examples across:** DE, FR, ES, IT, FI, LV, SE, NO, AT, UK, US (some often fail), JP, HK, plus EN secondary media labeled as leads — **plus manual watchlists** for languages/markets not yet wired (NL/PT/RO/DK/RU/ZH and others) to avoid pretending coverage exists.

> Coverage is **declared in config** and must be reported as **verified vs unverified vs blind spots** in every brief.

---

## Workflow (high level)

1. **Configure sources** (JSON): source URL, language, country, role, notes.
2. **Fetch** public RSS/Atom feeds (HTTP). Record status/errors.
3. **Parse** into normalized items (title, URL, date if present, summary snippet, language).
4. **Dedupe** via stable fingerprint + local state (`state/seen.json`).
5. **Lightweight classify/tag:** topics/kind heuristics + CVE regex extraction (assistive only).
6. **Emit outputs:**
   - `out/evidence.csv` — structured evidence table (provenance fields)
   - `out/brief.md` — human-readable draft brief with source health section
   - `out/analyst_notes.md` — analyst fill-in template (confidence, gaps, non-claims)
7. **Analyst review** (required): verify originals, translate carefully, corroborate, assign confidence, decide what (if anything) to publish.

Optional helper: `postdraft.py` can generate a **draft** LinkedIn text from artifacts — **never auto-posted**.

---

## Example outputs (from this workspace)

- `cti-signal-radar/out/brief.md` — draft brief including **Source health (recorded, not hidden)** and deduped signals (examples: CERT-Bund WID items, CSIRT Italia note, BleepingComputer lead in broader run).
- `cti-signal-radar/out/evidence.csv` — rows with source, URL, language, retrieved time, quote/snippet, kind/topics/CVEs columns (schema may evolve).
- `cti-signal-radar/out/analyst_notes.md` — template prompting coverage statement, translation notes, triage table, and explicit “what I am NOT claiming”.
- `cti-signal-radar/out/linkedin-draft.md` — generated draft (requires human editing and approval).

**Screenshots (suggested for portfolio page):**  
- Terminal run showing `sources attempted`, `new items`, and output paths.  
- Snippet of `brief.md` “Source health” section.  
- Snippet of `evidence.csv` in a spreadsheet view.  
(Do not include any private data; redact if needed.)

---

## Known limitations (be explicit)

- Public feeds only; **no private intelligence sources**.
- **HTTP 200 ≠ successful parsing**; **0 parsed** and **403/timeouts** are recorded as gaps, not as “nothing happened.”
- Lightweight classification misses nuance and can mislabel; **analyst review is required**.
- No automated corroboration scoring across independent sources yet.
- Translation quality depends on analyst skill/tools; key items must be checked in original language.
- Feed content may include historical/backfill items depending on source behavior (dates should be verified on originals).

---

## What this demonstrates to employers

- Multilingual **OSINT collection and monitoring** discipline with provenance.
- **Data quality and failure transparency** (health reporting).
- Ability to produce **analyst-reviewed** outputs (samples, methodology, case study) rather than pretending automation equals analysis.
- Clear boundaries: supports CTI/OSINT research workflows; does **not** claim senior IR/malware/attribution expertise.

---

## Suggested next improvements (honest backlog)

1. Add a visible **“health dashboard” summary** per run (table: source, HTTP, parsed count, last error).
2. Improve parsers for feeds that return 200 but parse 0 (investigate format differences).
3. Add optional **manual evidence CSV import** workflow for sources without RSS (lawful, documented).
4. Add a lightweight **corroboration log** (second source URL + note) in analyst template.
5. Expand **verified** sources only after testing; keep unverified lists labeled.

---

## Contact / attribution
Author: Bartosz Pełka (see workspace profile files). This case study describes a personal learning/portfolio project; outputs are drafts for review.