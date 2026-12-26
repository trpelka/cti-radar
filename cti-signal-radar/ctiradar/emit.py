"""Emit evidence CSV + Markdown brief + analyst notes template (intel-core-style schema)."""
from __future__ import annotations

import csv
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .classify import extract_cves, kind as classify_kind, topics
from .sources import Item


EVIDENCE_HEADERS = [
    "subject",
    "claim",
    "source_name",
    "source_url",
    "retrieved_at",
    "language",
    "reliability",
    "credibility",
    "quote",
    "kind",
    "topics",
    "cves",
]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def write_evidence(items: Iterable[Item], path: Path, subject: str = "CTI signal monitoring (public feeds)") -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    ts = _now_iso()
    n = 0
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=EVIDENCE_HEADERS)
        w.writeheader()
        for it in items:
            quote = it.title
            if it.summary:
                quote = f"{it.title} - {it.summary[:240]}"
            tg = topics(it.title, it.summary)
            cves = extract_cves(it.title, it.summary)
            w.writerow(
                {
                    "subject": subject,
                    "claim": f"Public advisory/signal observed: {it.title}",
                    "source_name": it.source_name,
                    "source_url": it.url or "(no URL in feed item)",
                    "retrieved_at": ts,
                    "language": it.lang,
                    "reliability": "A",
                    "credibility": "2",
                    "quote": quote[:500],
                    "kind": classify_kind(it.title, it.summary),
                    "topics": "|".join(tg),
                    "cves": "|".join(cves),
                }
            )
            n += 1
    return n


def render_brief(
    items: list[Item],
    out_md: Path,
    health_lines: list[str],
    config_meta: dict[str, Any] | None = None,
) -> None:
    out_md.parent.mkdir(parents=True, exist_ok=True)
    ts = _now_iso()
    lines: list[str] = []
    lines.append("# Multilingual CTI / advisory signal brief (draft)")
    lines.append(f"Generated (UTC): {ts}")
    lines.append("")
    lines.append("## Scope")
    lines.append("- Public RSS/Atom feeds only (see sources config / built-in list).")
    lines.append("- **Not legal advice.** No automated publishing/outreach. Treat as leads until you verify.")
    if config_meta and config_meta.get("groups"):
        langs = sorted({lang for g in config_meta["groups"] for lang in (g.get("languages") or [])})
        lines.append(f"- Language coverage (declared in config): {', '.join(langs) if langs else 'see config'}")
        lines.append(f"- Source groups in config: {len(config_meta['groups'])}")
    lines.append("")
    lines.append("## Source health (recorded, not hidden)")
    lines.extend(health_lines or ["- (none)"])
    lines.append("")
    lines.append("## New signals (deduped since last run)")
    if not items:
        lines.append("_No new items since last run._")
    else:
        for it in items[:80]:
            tg = ", ".join(topics(it.title, it.summary)) or "-"
            cves = extract_cves(it.title, it.summary)
            cves_s = ", ".join(cves) if cves else "-"
            lines.append(f"- **[{it.source_name}]** ({it.published or 'date unknown'}, lang={it.lang}) {it.title}")
            lines.append(f"  - URL: {it.url or '(none)'}")
            lines.append(f"  - Topics: {tg} | CVEs: {cves_s} | Kind: {classify_kind(it.title, it.summary)}")
    lines.append("")
    lines.append("## What this does not tell you (read before sharing)")
    lines.append("- No private forums, Telegram, closed groups, or paywalled intel without lawful manual access.")
    lines.append("- No attribution, severity, or victim impact verdict without corroboration.")
    lines.append("- Machine translation of titles/summaries can be wrong; verify key items in the original language.")
    lines.append("- For RU/ZH and some markets marked basic: state **blind spots** explicitly rather than guessing.")
    lines.append("")
    lines.append("## Analyst notes")
    lines.append("Fill `analyst_notes.md` (generated next to this file) after review. Do **not** publish automated output as final analysis.")
    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")


def render_analyst_notes_template(path: Path, config_meta: dict[str, Any] | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    ts = _now_iso()
    langs = ""
    if config_meta and config_meta.get("groups"):
        langs = ", ".join(sorted({lang for g in config_meta["groups"] for lang in (g.get("languages") or [])}))
    lines: list[str] = []
    lines.append("# Analyst notes (fill in manually — never auto-publish as fact)")
    lines.append(f"Generated template (UTC): {ts}")
    lines.append("")
    lines.append("## Coverage statement (edit this)")
    lines.append(f"- Languages declared in config: {langs or '(built-in/default)'}")
    lines.append("- Languages I personally verified today (list): `...`")
    lines.append("- Blind spots / not checked (be explicit): `...`")
    lines.append("")
    lines.append("## Native-language insight (differentiator) — at least 1 per post if possible")
    lines.append("For any item where wording in original language matters, add:")
    lines.append("- Source URL:")
    lines.append("- Original excerpt (short, fair use/context):")
    lines.append("- My translation/interpretation note (what nuance is easy to miss):")
    lines.append("- Why it matters (sector/region):")
    lines.append("")
    lines.append("## Signal triage (pick top 3–5 from brief)")
    lines.append("| # | Source | Date | URL | Why it matters (1 line) | Confidence (low/med/high) | Needs corroboration? |")
    lines.append("|---|--------|------|-----|-------------------------|---------------------------|----------------------|")
    lines.append("| 1 |        |      |     |                         |                           |                      |")
    lines.append("")
    lines.append("## What I am NOT claiming")
    lines.append("- No attribution / no severity rating beyond source wording unless I cite a second source.")
    lines.append("- No private/internal data. Public feeds only.")
    lines.append("")
    lines.append("## Audience (pick one for this brief)")
    lines.append("- [ ] MSP / IT service providers")
    lines.append("- [ ] SaaS / product security teams")
    lines.append("- [ ] NGOs / researchers")
    lines.append("- [ ] Recruiters / hiring managers (portfolio signal)")
    lines.append("- [ ] Other: `...`")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
