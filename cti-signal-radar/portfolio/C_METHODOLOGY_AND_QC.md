# C. Methodology and quality control (CTI/OSINT collection pipeline)

**Scope:** This document describes the **current** behavior of the `cti-signal-radar` workflow (public RSS/Atom collection) and the analyst controls required to turn collected items into credible intelligence notes. It is written for recruiters, hiring managers, and technical reviewers who need to understand **what is automated vs what is analyst judgment**.

---

## 1) Purpose and boundaries

**Purpose:** Collect publicly available cybersecurity/advisory signals from national and selected public sources, normalize them into a consistent evidence table, deduplicate, apply lightweight tagging, and produce reviewable artifacts (brief, evidence CSV, analyst template).

**Explicit non-goals (do not claim):**
- No access to private forums, Telegram/Signal groups, closed mailing lists, or paywalled intelligence without lawful, explicit manual access.
- No attribution, victim impact confirmation, or exploitation-in-the-wild verdicts without corroboration.
- No malware analysis, incident response actions, or legal advice.
- No automated publishing/outreach.

**Golden rule:** **Automated collection is not finished intelligence.** Every outward-facing statement should be traceable to an original URL and marked with confidence/verification status.

---

## 2) Source selection and provenance

### 2.1 Selection principles (current practice)
- Prefer **official/national sources** (CERT/CSIRT/agency feeds) for higher institutional provenance.
- Secondary media may be included only as **leads** and must be corroborated against primary sources before any serious claim.
- Sources are defined in JSON configs (e.g., `config/sources.example.json`, `config/sources.cee-ru8.example.json`) with fields such as: `id`, `name`, `country`, `lang`, `url`, `role`, `verified` (manual flag), and optional notes.

### 2.2 Provenance fields preserved
For each collected item, artifacts retain (at minimum): source name, source URL, language tag, retrieval timestamp (UTC), and the original title/summary snippet used for triage. The evidence CSV (`evidence.csv`) is the structured record for review.

### 2.3 “Verified” flag meaning
`verified: true` means **manually tested/checked at a point in time** (documented in notes) that the URL was reachable and parsed in that context. It does **not** mean the content is accurate, complete, or permanently stable.

---

## 3) Collection workflow (what the tool does)

1. **Load sources** from a selected config (built-in defaults or `--sources-config`).
2. **Fetch** each feed URL (HTTP(S)) with timeouts; record status and errors in run output/health lines.
3. **Parse** RSS/Atom into normalized items (title, link/URL, published date if present, summary/snippet, language tag from source config).
4. **Dedupe** using a stable fingerprint (to avoid repeating the same item across runs).
5. **Classify (lightweight):** keyword/CVE heuristics for topics and kind (`alert`/`vuln-advisory`/`update`/`notice`) to assist triage — **not** a verdict.
6. **Emit artifacts:**
   - `evidence.csv` (structured rows)
   - `brief.md` (human-readable draft brief)
   - `analyst_notes.md` (manual template)
7. **State:** seen-item fingerprints stored locally (e.g., `state/seen.json`) so later runs can report “new since last run.”

---

## 4) Language handling

- **Declared coverage:** comes from config `groups[].languages` (e.g., CEE config declares `bg, cs, en, hu, lt, pl, ro, sk, sl`; broader example config declares additional groups).  
- **Operational reality:** a language being “declared” does **not** guarantee a working, high-quality feed for that language today. Coverage must be reported as: **declared vs verified vs unverified vs blind spot**.
- **Analyst responsibility:** for non-native items, verify meaning on the original page; note translation uncertainty when it could change risk interpretation.
- **Known blind spots (examples):** **Russian (ru)** and **Chinese (zh)** often lack verified lawful feeds in current configs — must be stated explicitly, not filled with assumptions. Other markets may be “basic” or not monitored.

---

## 5) Deduplication

- Deduplication is based on a **fingerprint** of key fields (implementation-specific in code) to reduce repeats across runs.
- Limitations:
  - The same story published under different URLs/titles may not dedupe.
  - Feed item edits can change fingerprints in some cases.
- Analyst should still scan for **semantic duplicates** during review.

---

## 6) Classification and enrichment (current)

- **Topics** (examples): vulnerability, phishing, ransomware, incident/data-breach related cues, etc., via regex/keyword heuristics (including some non-English terms added iteratively).
- **Kind:** heuristic mapping to `alert`, `vuln-advisory`, `update`, `notice`.
- **CVEs:** extracted by pattern `CVE-YYYY-NNNN+` from title/summary text when present.
- **Limitations:**
  - Heuristics produce **false negatives and false positives**.
  - Absence of a detected topic/CVE does **not** mean absence in the original article.
  - Severity, exploitability, and affected versions are **not** determined by this step.

---

## 7) Source availability and parsing failures (health model)

Health is recorded per source/run and must be reported honestly.

### 7.1 Separate concepts (critical)
- **HTTP/fetch outcome:** e.g., `200 OK`, `403 Forbidden`, timeout/DNS/error strings.
- **Parse outcome:** number of items parsed from a successful fetch (can be `0` even if HTTP is `200`).
- **Content freshness:** whether items are new vs backfilled/historical depends on feed behavior (not guaranteed).

### 7.2 How to label in reports (recommended)
- `OK (N items parsed)` — fetched and parsed N items.
- `HTTP OK but 0 parsed (unverified/empty/parse mismatch)` — **do not** say “no threats”; say collection produced no parsed records and requires manual verification of the original page/feed.
- `FAIL (HTTP 403/timeout/error)` — record code/error; note possible blocking, rate limits, or connectivity issues; do not infer intent.
- `Skipped/disabled` — not attempted in that run.

### 7.3 Examples from recorded runs (illustrative)
- Some sources have returned **403** (access blocked or policy) in tested environments.
- Some sources have returned **HTTP 200** yet yielded **0 parsed items** in a given run — requires checking original site/feed structure and parser compatibility.
- Timeouts can occur intermittently; record separately from hard failures.

---

## 8) Corroboration vs repetition

- **One source is not confirmation.** A single CERT post is a strong *publisher signal* but not the same as independent technical corroboration.
- **Repetition is not corroboration** when outlets repeat the same primary claim without adding independent evidence.
- Minimum analyst practice for important claims:
  1. Identify the **primary** source (vendor advisory, operator statement, original CERT page).
  2. Look for a **second independent** source (different organization) before stating facts as confirmed.
  3. If only one source exists, label confidence **Low** and list what is missing.

A structured corroboration matrix is **recommended but not yet automated** in this toolchain.

---

## 9) Confidence assessment (practical rubric)

Use plain language in briefs:

- **High (rare in this pipeline alone):** multiple independent primary sources agree on core facts; key details verified.
- **Medium:** credible primary publisher (e.g., national CERT) with clear details, **but** limited independent corroboration or unverified technical specifics.
- **Low:** single source, summarized/secondary reporting, or important fields missing (versions, scope, dates unclear).

Always pair confidence with **“what would raise it”** (e.g., vendor advisory link, NVD entry, second CERT).

---

## 10) Explicit intelligence gaps (must be stated)

Every published brief/report should include a short “gaps” section covering, as applicable:
- Sources not fetched (blocked, timeout, not configured).
- Languages not covered or not verified.
- Topics not detected due to heuristics or missing keywords.
- Time window limits (e.g., last N days) and feed retention behavior.
- No access to non-public channels.
- Unresolved questions (who is affected, which versions, is exploitation active?).

---

## 11) Analyst review workflow (human-in-the-loop)

1. Triage `brief.md` + `evidence.csv` for audience relevance.
2. Open original URLs; verify titles/summaries are not mistranslated in meaning.
3. Extract: entities, technologies, CVEs, affected products/versions (if stated), dates, and recommended actions from originals.
4. Assign confidence and corroboration status per item.
5. Record in `analyst_notes.md` (or equivalent): what was verified, what remains unknown, what is **not claimed**.
6. Only then produce any external-facing “intelligence sample” or LinkedIn text — and keep it approved by you before posting.

---

## 12) What this pipeline demonstrates (for employability)

- Multilingual **source discovery and monitoring** discipline (with explicit gaps).
- **Provenance-preserving** collection and structured output.
- **Data quality honesty** (health failures visible).
- Lightweight automation + **analyst-review boundary** clearly defined.

It does **not** by itself demonstrate senior incident response, malware reverse engineering, or formal attribution — and that boundary is stated intentionally to remain credible.