"""Generate paste-ready LinkedIn drafts from the latest brief + evidence CSV (no auto-post)."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path


def _count_csv_rows(path: Path) -> int:
    if not path.exists():
        return 0
    try:
        with path.open("r", encoding="utf-8", newline="") as fh:
            return max(0, sum(1 for _ in fh) - 1)
    except OSError:
        return 0


def _brief_summary(brief_path: Path) -> tuple[int, int, int, str, str, list[str]]:
    """Return ok/fail/parse0 counts, coverage line, groups line, first signals."""
    if not brief_path.exists():
        return 0, 0, 0, "(brief.md not found)", "(unknown)", []

    text = brief_path.read_text(encoding="utf-8")
    lines = text.splitlines()

    ok = fail = parse0 = 0
    in_health = False
    coverage = "(see brief.md)"
    groups = "(see brief.md)"
    signals: list[str] = []

    for line in lines:
        if line.startswith("## Source health"):
            in_health = True
            continue
        if in_health and line.startswith("## "):
            in_health = False
        if in_health and line.startswith("- "):
            if ": ok" in line:
                ok += 1
            elif ": FAIL" in line:
                fail += 1
            if "parsed=0" in line:
                parse0 += 1

        if "Language coverage (declared in config):" in line:
            coverage = line.split(":", 1)[1].strip()
        if "Source groups in config:" in line:
            groups = line.split(":", 1)[1].strip()

    in_signals = False
    for line in lines:
        if line.startswith("## New signals"):
            in_signals = True
            continue
        if in_signals and line.startswith("## "):
            break
        if in_signals and line.startswith("- **"):
            clean = line.lstrip("- ").strip()
            if clean not in signals:
                signals.append(clean)
            if len(signals) >= 3:
                break

    return ok, fail, parse0, coverage, groups, signals


def build_draft(brief_path: Path, evidence_csv: Path) -> str:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    n_ev = _count_csv_rows(evidence_csv)
    ok, fail, parse0, coverage, groups, signals = _brief_summary(brief_path)

    attempted = ok + fail
    signal_lines = "\n".join(f"- {s}" for s in signals) if signals else "- (Check brief.md and pick 2–3 real signals before posting.)"

    draft = f"""# CTI Radar LinkedIn series — marketable follow-ups (generated {ts})

**Approval required.** Post 1 was published by you on 2026-12-17; do not repost it. Posts 2–6 below are DRAFTS. Verify links/numbers before posting. I did not send or publish anything.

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
- {attempted} sources attempted; {ok} OK; {fail} visible failures.
- {n_ev} deduped evidence rows.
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
- {n_ev} evidence rows with traceable provenance.
- {groups}/19 language groups covered in config.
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
- Prototype built: {attempted} sources, {ok} OK, {n_ev} evidence rows, {groups} language groups.
- Failures visible: {fail} recorded in the latest run.
- Test suite green: 4/4.

**Business impact**
Fewer missed local-language signals, an auditable evidence trail, and clear gaps from day one.

Open to CTI/OSINT, multilingual intelligence and threat-intel research work where evidence quality matters. *(Use this CTA only if true.)*

#OpenToWork #CTI #OSINT #Multilingual

---

## Optional signal lines for Post 2 (pick max 3, verify first)
{signal_lines}

---

## Traceability note (do not paste unless useful)
- Config and docs: `config/sources.example.json`, `portfolio/LANGUAGE_COVERAGE_HONEST.md`, `portfolio/SOURCES_BY_LANGUAGE_10PLUS.md`
- Outputs: `brief.md`, `evidence.csv`, `analyst_notes.md`
- Nothing in this file is posted automatically.
"""
    return draft


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build marketable LinkedIn series drafts from latest CTI radar outputs")
    ap.add_argument("--outdir", default="out")
    args = ap.parse_args(argv)
    root = Path(__file__).resolve().parent.parent
    outdir = (root / args.outdir).resolve() if not Path(args.outdir).is_absolute() else Path(args.outdir)
    brief = outdir / "brief.md"
    ev = outdir / "evidence.csv"
    out = outdir / "linkedin-draft.md"
    out.write_text(build_draft(brief, ev), encoding="utf-8")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
