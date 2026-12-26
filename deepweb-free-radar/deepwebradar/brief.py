"""Usefulness report + evidence brief (Markdown and dependency-free HTML)."""

from __future__ import annotations

import html
from collections import Counter, defaultdict
from pathlib import Path

from .sources import PENDING, PROFILE_LANGUAGES


def _verdict(ok: bool, items: list[dict]) -> tuple[str, str]:
    if not ok:
        return "FAIL", "fetch/parse failed - not coverage"
    rel = [i for i in items if i.get("relevant")]
    prim = set()
    for i in rel:
        prim.update(f for f in str(i.get("primary_families", "")).split(",") if f)
    if len(rel) >= 3 and len(prim) >= 2:
        return "HIGH", f"{len(rel)} relevant items across {len(prim)} signal families"
    if rel:
        return "MEDIUM", f"{len(rel)} relevant item(s); useful but thin"
    if items:
        return "LOW", "no dark/deep-web signal; context/official feed only"
    return "EMPTY", "0 items returned"


def render_markdown(
    run_id: str,
    sources: list[dict],
    results: dict[str, dict],
    items: list[dict],
    days: int,
    claims: list[dict] | None = None,
    claim_results: dict[str, dict] | None = None,
    groups: list[dict] | None = None,
) -> str:
    claims = claims or []
    claim_results = claim_results or {}
    groups = groups or []
    by_source: dict[str, list[dict]] = defaultdict(list)
    for it in items:
        by_source[it["source_id"]].append(it)
    relevant = [i for i in items if i.get("relevant")]

    lines = [
        f"# deepweb-free-radar brief — {run_id}",
        "",
        f"Window: {days} days · Free-only public feeds + claim APIs · **{len(sources)} RSS feeds** "
        f"(**{len(relevant)} relevant**) · **{len(claims)} live actor claim records** · "
        f"**{len(groups)} tracked extortion groups**",
        "",
        "> **Evidence discipline:** every relevant row is a *secondary claim* from a public source "
        "(source URL, retrieved date, exact quote, grade). Not proof of a breach, not attribution, "
        "not legal advice. No Tor, no login/paywall bypass, no paid feeds, no personal data stored.",
        "",
        "## 1. Which sources are actually useful (ranking)",
        "",
        "| Source | Lang | Role | Items | Relevant | Families | Newest | Verdict | Why |",
        "|---|---|---|---:|---:|---|---|---|---|",
    ]
    ranked = []
    for src in sources:
        ok = results.get(src["id"], {}).get("status") == 200
        sitems = by_source.get(src["id"], [])
        verdict, why = _verdict(ok, sitems)
        rel = [i for i in sitems if i.get("relevant")]
        fams = sorted({f for i in rel for f in str(i.get("primary_families", "")).split(",") if f})
        newest = max((i.get("published", "") for i in sitems), default="")
        ranked.append((0 if verdict == "HIGH" else 1 if verdict == "MEDIUM" else 2 if verdict == "LOW" else 3,
                       -len(rel), src, sitems, rel, fams, newest, verdict, why))
    for _, _, src, sitems, rel, fams, newest, verdict, why in sorted(ranked, key=lambda r: (r[0], r[1], r[2]["id"])):
        rate = f"{len(rel)}/{len(sitems)}" if sitems else "0/0"
        lines.append(
            f"| `{src['id']}` | {src.get('lang','')} | {src.get('role','')} | {len(sitems)} | "
            f"{len(rel)} ({rate}) | {', '.join(fams) or '-'} | {newest[:10] or '-'} | "
            f"**{verdict}** | {why} |"
        )

    lines += ["", "## 1b. Live actor claim records (high-volume real signal)", ""]
    if not claims:
        lines += ["No claim records retrieved.", ""]
    else:
        grp = Counter(c["group_name"] for c in claims if c["group_name"])
        cty = Counter(c["country"] for c in claims if c["country"])
        by_api = Counter(c["source_id"] for c in claims)
        lines += [
            "Public, keyless JSON APIs mirroring ransomware/extortion leak-site posts. ",
            "These are **actor claims** (`B2`, not verified breaches, not attribution). ",
            "`.onion` claim links are never fetched — only redacted references are stored.",
            "",
            f"- Records: **{len(claims)}** (by API: {', '.join(f'{k}={v}' for k, v in by_api.items())})",
            f"- Top groups: {', '.join(f'{k} ({v})' for k, v in grp.most_common(8))}",
            f"- Top countries: {', '.join(f'{k} ({v})' for k, v in cty.most_common(10))}",
            "",
            "| Discovered | Group | Victim | Country | Sector | Source |",
            "|---|---|---|---|---|---|",
        ]
        for c in sorted(claims, key=lambda x: x.get("discovered", ""), reverse=True)[:25]:
            lines.append(
                f"| {c.get('discovered','')[:10]} | {c.get('group_name') or '-'} | {c.get('victim') or '-'} "
                f"| {c.get('country') or '-'} | {c.get('activity') or '-'} | `{c.get('source_id')}` |"
            )
        lines.append("")

    if groups:
        enriched = [g for g in groups if g.get("technique_ids")]
        by_g = Counter(g["source_id"] for g in groups)
        lines += [
            "## 1c. Extortion-group inventory (`out/groups.csv`)", "",
            f"- **{len(groups)} groups** ({', '.join(f'{k}={v}' for k, v in by_g.items())}), "
            f"**{len(enriched)}** with MITRE ATT&CK technique IDs, "
            f"**{sum(1 for g in groups if int(g.get('tools_count') or 0))}** with tool references.",
            "- Group profiles come from `api.ransomware.live/v2/groups` and `ransomlook.io/api/groups`; "
            "`.onion` locations are redacted, never fetched. Group metadata is `B3` context, not attribution.",
            "",
        ]
    lines += ["", "## 2. Relevant signal (exact quotes, claim-only)", ""]
    if not relevant:
        lines += ["No dark/deep-web signal in this window. Not padded.", ""]
    else:
        for i in sorted(relevant, key=lambda x: (x.get("published", ""), x["relevance"]), reverse=True)[:40]:
            lines.append(f"### [{i['grade']}] {i['title']}")
            lines.append(f"- Source: `{i['source_id']}` ({i['lang']}, {i['role']}) · {i.get('published','')[:10]}")
            lines.append(f"- Signals: `{i['families']}` · relevance {i['relevance']} · **CLAIM ONLY, verify against primary disclosure**")
            lines.append(f"- Quote: \"{i['quote']}\"")
            lines.append(f"- URL: {i['link']}")
            lines.append("")

    lines += ["## 3. Language coverage (profile-derived)", "", "| Language | Verified feeds | Relevant hits | Status |", "|---|---:|---:|---|"]
    feeds_by_lang: dict[str, list[str]] = defaultdict(list)
    for src in sources:
        feeds_by_lang[src.get("lang", "")].append(src["id"])
    rel_by_lang: dict[str, int] = defaultdict(int)
    for i in relevant:
        rel_by_lang[i.get("lang", "")] += 1
    for code, label in PROFILE_LANGUAGES.items():
        fl = feeds_by_lang.get(code, [])
        hits = rel_by_lang.get(code, 0)
        status = ("COVERED" if hits >= 2 else "THIN (1 hit)" if hits else "PARTIAL (feed only)") if fl else "BLIND SPOT"
        lines.append(f"| {label} (`{code}`) | {len(fl)} ({', '.join(fl[:3]) or '-'}) | {hits} | {status} |")

    lines += ["", "## 4. Source health", ""]
    failed = [(sid, r) for sid, r in results.items() if r.get("status") != 200]
    failed_api = [(sid, r) for sid, r in claim_results.items() if r.get("status") != 200]
    if not failed and not failed_api:
        lines.append(f"All {len(sources)} RSS feeds and {len(claim_results)} claim APIs OK.")
    else:
        for sid, r in failed + failed_api:
            lines.append(f"- `FAIL` `{sid}`: {r.get('detail','')}")
    lines.append("")

    lines += ["## 5. Known gaps & paid boundaries (NOT coverage)", ""]
    for p in PENDING:
        lines.append(f"- `{p['id']}` (`{p.get('lang','')}`): {p['status']} — {p['needs']}")
    lines += [
        "",
        "## 6. Merge note",
        "",
        "`out/evidence.csv` uses an intel-core/cti-signal-radar-compatible schema "
        "(source URL, retrieved timestamp, language, exact quote, grade). It can be "
        "merged into a wider evidence pipeline later without changing the collector.",
        "",
    ]
    return "\n".join(lines)


def render_html(md: str, title: str = "deepweb-free-radar brief") -> str:
    """Tiny escaped Markdown-to-HTML wrapper; no external deps."""
    css = (
        "body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;max-width:1100px;margin:2rem auto;"
        "padding:0 1rem;line-height:1.5;color:#1b1f24}table{border-collapse:collapse;width:100%;font-size:.9rem}"
        "th,td{border:1px solid #d8dee6;padding:.4rem .55rem;text-align:left}th{background:#f2f5fa}"
        "code{background:#f1f3f5;padding:.1rem .3rem;border-radius:3px}"
        "h1,h2,h3{color:#12263a}blockquote{border-left:3px solid #4a7dbd;margin:1rem 0;padding:.4rem 1rem;background:#f6f9fd}"
        "ul{padding-left:1.4rem}"
    )
    body: list[str] = []
    in_table = False
    for raw in md.splitlines():
        line = raw.rstrip()
        if line.startswith("|") and line.endswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if all(set(c) <= set("-: ") for c in cells):
                continue
            if not in_table:
                body.append("<table>")
                in_table = True
                body.append("<tr>" + "".join("<th>" + html.escape(c) + "</th>" for c in cells) + "</tr>")
            else:
                body.append("<tr>" + "".join("<td>" + html.escape(c) + "</td>" for c in cells) + "</tr>")
            continue
        if in_table:
            body.append("</table>")
            in_table = False
        if not line:
            continue
        t = html.escape(line)
        if line.startswith("### "):
            body.append("<h3>" + t[4:] + "</h3>")
        elif line.startswith("## "):
            body.append("<h2>" + t[3:] + "</h2>")
        elif line.startswith("# "):
            body.append("<h1>" + t[2:] + "</h1>")
        elif line.startswith("> "):
            body.append("<blockquote>" + t[2:] + "</blockquote>")
        elif line.startswith("- "):
            body.append("<li>" + t[2:] + "</li>")
        else:
            body.append("<p>" + t + "</p>")
    if in_table:
        body.append("</table>")
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{html.escape(title)}</title><style>{css}</style></head><body>"
        + "\n".join(body)
        + "</body></html>"
    )


def write_outputs(md: str, outdir: str) -> None:
    d = Path(outdir)
    d.mkdir(parents=True, exist_ok=True)
    (d / "brief.md").write_text(md, encoding="utf-8")
    (d / "brief.html").write_text(render_html(md), encoding="utf-8")
