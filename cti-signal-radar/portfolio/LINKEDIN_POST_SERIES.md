# CTI Radar LinkedIn series — marketable follow-ups (approve before posting)

**Context (2026-12-17):** You published Post 1 yourself. Do **not** repost it. Posts 2–6 below are a connected, role-ready series that stands alone after the anchor. Every post follows **sharp hook → what I did → measurable result → business impact → CTA**. Latest verified run: **57 sources attempted, 54 OK, 3 failures logged, 101 evidence rows, 19 language groups, 4 tests green**. **DRAFTS ONLY — nothing posted, sent or published by the assistant. Verify links/numbers before posting.**

**Series arc:** 1) claim → 2) source trust → 3) collection judgment → 4) evidence trail → 5) translation risk → 6) role-ready offer.

---

## Post 1 — already published (anchor)

**“Most ‘multilingual CTI’ claims die at the first question: show me the source.”**

No action. Use it as the anchor for the next posts.

---

## Post 2 — “HTTP 200 tells you nothing. Parsed items tell you everything.”

A feed can be live and still useless.

**What I did**
- Stopped treating source lists as coverage.
- Built per-source logs: fetched bytes, parsed items, kept items, new items.
- Added warnings for HTTP 200 but 0 parsed — a tooling/format problem, not “no news.”
- Marked manual/blocked surfaces instead of hiding them.

**What I got**
- 57 sources attempted; 54 OK; 3 visible failures.
- 101 deduped evidence rows.
- Failures stayed visible in the brief, not buried in a green dashboard.

**Business impact**
A CTI team can trust the collection layer: they know which sources worked, which failed, and what needs a human decision.

If your watchlist is still a spreadsheet of links, I can help turn it into an auditable pipeline.

#ThreatIntelligence #OSINT #CTI #Python

---

## Post 3 — “The hard part wasn’t translation. It was finding the channel.”

A “language gap” is often a collection-design problem.

**What I did**
- **LT:** obvious `nksc.lt` feed endpoints were blocked; official LRV news RSS worked → 30 items parsed.
- **SK:** SK-CERT RSS worked → 10 items parsed; title encoding caveat recorded, not ignored.
- **BG:** GovCERT.bg BG + EN feeds worked → 10 + 10 items; `cert.bg` returned 200 but parsed 0, so I rejected it.
- **NO:** KraftCERT had no stable RSS, so it stayed manual.

**What I got**
- Two former gaps converted to automated coverage.
- One thin group strengthened with a second verified feed.
- Manual boundaries documented, not dressed up as automation.

**Business impact**
Missing a local-language advisory is not a translation failure. It is often a source-discovery failure.

That is the judgment I bring to multilingual OSINT/CTI work: find the authoritative channel, test it, then decide what can be automated.

#OSINT #CTI #ThreatIntel #Multilingual

---

## Post 4 — “I don’t sell dashboards. I sell a defensible trail from source to signal.”

A manager should be able to ask “where did this come from?” and get more than a screenshot.

**What I did**
- Added SQLite dedupe and evidence rows with source, URL, retrieved time, language, quote, topics and CVEs.
- Generated a brief with source health and deduped signals.
- Built analyst notes that separate “observed” from “verified.”
- Tagged the layer: official advisory, technical research or local press.

**What I got**
- 101 evidence rows with traceable provenance.
- 19/19 language groups covered in config.
- A repeatable run, not a one-off demo.
- 4 tests green.

**Business impact**
Less argument about where a signal came from. More time spent deciding what it means.

That is the standard I bring to threat-intel support: provenance first, verdict only after verification.

#CTI #OSINT #ThreatIntelligence #Evidence

---

## Post 5 — “Machine translation can make a bad source sound credible.”

The risk is not only a mistranslated word. It is a mistranslated source relationship.

**What I did**
- Built checks around origin vs republication: who published first, who is only repeating it?
- Kept native-language attention on scope, negation, certainty and attribution.
- Flagged vendor/state-adjacent bias for RU/ZH sources and kept official channels manual where RSS was unreliable.
- Treated every automated item as a lead, not a conclusion.

**What I got**
- A workflow where source, language and quote stay attached to the signal.
- Clear separation between automation and analyst judgment.
- Honest manual gaps instead of false confidence.

**Business impact**
Fewer confident mistakes. No acting on republished noise. No treating machine translation as evidence.

If your work touches multilingual OSINT, CTI or adverse-media monitoring, this is the gap I can close.

#Multilingual #OSINT #CTI #Translation

---

## Post 6 — “If I joined your CTI team, this is what I’d bring in the first 30 days.”

Not a generic “languages + motivation” pitch. A concrete offer.

**What I would do**
- Audit the current source list: fetch, parse, dedupe, provenance.
- Convert workable sources into verified feeds.
- Document blocked/manual surfaces instead of hiding them.
- Deliver an evidence table, source-health log and weekly multilingual brief.
- Apply EN/PL native language skills, additional working languages, Python automation and certified-translator discipline.

**Proof I already have**
- Prototype built: 57 sources, 54 OK, 101 evidence rows, 19 language groups.
- Failures visible: 3 recorded in the latest run.
- Test suite green: 4/4.

**Business impact**
Fewer missed local-language signals, an auditable evidence trail, and clear gaps from day one.

Open to CTI/OSINT, multilingual intelligence and threat-intel research work where evidence quality matters. *(Use this CTA only if true.)*

#OpenToWork #CTI #OSINT #Multilingual

---

## Optional signal lines for Post 2 (pick max 3, verify first)

From the latest `brief.md` “New signals” section:
- Canadian Centre for Cyber Security — Alerts: Progress security advisory (AV26-1265)
- Canadian Centre for Cyber Security — Alerts: Red Hat security advisory (AV26-1264), CVE-2026-123146 / CVE-2026-86329
- The Record: Kazu ransomware suspect arrested in Morocco after US/NZ infrastructure takedown

Use these only as examples of “signals observed”, not as verified verdicts about impact or attribution.

---

## Maintenance note
- Keep in sync with `portfolio/LANGUAGE_COVERAGE_HONEST.md`, `portfolio/SOURCES_BY_LANGUAGE_10PLUS.md`, and `out/linkedin-draft.md`.
- Generated paste-ready version: `out/linkedin-draft.md` (`py -m ctiradar.postdraft --outdir out`).
- Nothing is posted automatically. Approval required.
