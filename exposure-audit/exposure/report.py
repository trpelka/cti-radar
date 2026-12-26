"""Actionable Markdown/HTML report + evidence CSV. All HTML escaped."""

from __future__ import annotations

import csv
import html
from pathlib import Path

EVIDENCE_COLUMNS = ["source", "url", "retrieved", "status", "grade", "detail"]


def render_markdown(domain: str, retrieved: str, data: dict) -> str:
    subs = data["subdomains"]
    dns = data["dns"]
    leads = data["leads"]
    prio = data["priority"]
    health = data["health"]
    lines = [
        f"# External exposure & exploit-priority brief — `{domain}`",
        "",
        f"Retrieved: {retrieved} · Free/safe public sources only · **not** a penetration test or vulnerability scan",
        "",
        "> **What this is:** dated, reproducible evidence from Certificate Transparency, public DNS "
        "and archived URLs, joined with known-exploited CVEs ranked by EPSS exploit probability. "
        "Historical URLs are *investigation leads* — never fetched, query strings stripped, no "
        "credentials or personal data stored. Not legal advice.",
        "",
        "## 1. What to look at first",
        "",
    ]
    if prio:
        top = prio[0]
        lines.append(
            f"- **Highest EPSS among known-exploited CVEs:** `{top['cve']}` "
            f"(EPSS {top['epss']:.4f}, percentile {top['percentile']:.4f}) — {top['vendor']} {top['product']}, "
            f"CISA due {top['due_date'] or 'n/a'}."
        )
    if leads:
        lines.append(f"- **{len(leads)} historical admin/config/API-style URL leads** found in archived captures; verify ownership and current state manually.")
    unexpected = [s for s in subs if any(k in s for k in ("dev", "staging", "test", "admin", "vpn", "old", "backup"))]
    if unexpected:
        lines.append(f"- **{len(unexpected)} potentially stale/non-prod certificate names**: " + ", ".join(f"`{s}`" for s in unexpected[:15]))
    if not prio and not leads and not subs:
        lines.append("- No data returned in this run — see source health; not padded.")
    lines += ["", "## 2. KEV × EPSS priority (known exploited, ranked by exploit probability)", "",
              "| CVE | Vendor / Product | EPSS | Percentile | KEV added | CISA due | Ransomware use |",
              "|---|---|---:|---:|---|---|---|"]
    for r in prio:
        lines.append(f"| `{r['cve']}` | {r['vendor']} / {r['product']} | {r['epss']:.4f} | "
                     f"{r['percentile']:.4f} | {r['date_added']} | {r['due_date']} | {r['ransomware_use']} |")
    lines += ["", f"## 3. Certificate Transparency subdomains ({len(subs)})", ""]
    lines += [f"- `{s}`" for s in subs[:200]] or ["- None returned (crt.sh may be intermittently 502)."]
    lines += ["", f"## 4. Public DNS records ({len(dns)})", "",
              "| Type | Name | Data (redacted) | TTL |", "|---|---|---|---|"]
    for a in dns[:80]:
        lines.append(f"| {a['type']} | {a['name']} | `{a['data']}` | {a['ttl']} |")
    lines += ["", f"## 5. Historical URL leads ({len(leads)}) — NOT FETCHED", "",
              "| Archived | URL (query stripped) |", "|---|---|"]
    for l in leads[:50]:
        lines.append(f"| {l['timestamp'][:14]} | `{l['url']}` |")
    lines += ["", "## 6. Source health & evidence ledger", "",
              "| Source | Status | Grade | Detail |", "|---|---:|---|---|"]
    for h in health:
        lines.append(f"| {h['source']} | {h['status']} | {h.get('grade','-')} | {h['detail']} |")
    lines += ["", "Limitations: passive/official data only; no active scanning, no authenticated views, "
              "no confirmation that listed assets are vulnerable; empty results are reported honestly.", ""]
    return "\n".join(lines)


def render_html(md: str) -> str:
    css = ("body{font-family:system-ui,Segoe UI,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;"
           "line-height:1.5;color:#1b1f24}table{border-collapse:collapse;width:100%;font-size:.88rem}"
           "th,td{border:1px solid #d8dee6;padding:.4rem .55rem;text-align:left}th{background:#f2f5fa}"
           "code{background:#f1f3f5;padding:.1rem .3rem;border-radius:3px}"
           "blockquote{border-left:3px solid #4a7dbd;margin:1rem 0;padding:.4rem 1rem;background:#f6f9fd}")
    body: list[str] = []
    in_table = False
    for raw in md.splitlines():
        line = raw.rstrip()
        if line.startswith("|") and line.endswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if all(set(c) <= set("-: ") for c in cells):
                continue
            if not in_table:
                body.append("<table>"); in_table = True
                body.append("<tr>" + "".join("<th>" + html.escape(c) + "</th>" for c in cells) + "</tr>")
            else:
                body.append("<tr>" + "".join("<td>" + html.escape(c) + "</td>" for c in cells) + "</tr>")
            continue
        if in_table:
            body.append("</table>"); in_table = False
        if not line:
            continue
        t = html.escape(line)
        if line.startswith("### "): body.append("<h3>" + t[4:] + "</h3>")
        elif line.startswith("## "): body.append("<h2>" + t[3:] + "</h2>")
        elif line.startswith("# "): body.append("<h1>" + t[2:] + "</h1>")
        elif line.startswith("> "): body.append("<blockquote>" + t[2:] + "</blockquote>")
        elif line.startswith("- "): body.append("<li>" + t[2:] + "</li>")
        else: body.append("<p>" + t + "</p>")
    if in_table:
        body.append("</table>")
    return ("<!doctype html><html><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<title>External exposure brief</title><style>" + css + "</style></head><body>"
            + "\n".join(body) + "</body></html>")


def write_outputs(domain: str, retrieved: str, data: dict, outdir: str) -> None:
    d = Path(outdir)
    d.mkdir(parents=True, exist_ok=True)
    md = render_markdown(domain, retrieved, data)
    (d / "brief.md").write_text(md, encoding="utf-8")
    (d / "brief.html").write_text(render_html(md), encoding="utf-8")
    with (d / "evidence.csv").open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=EVIDENCE_COLUMNS, extrasaction="ignore")
        w.writeheader()
        for h in data["health"]:
            w.writerow({"source": h["source"], "url": h["url"], "retrieved": retrieved,
                        "status": h["status"], "grade": h.get("grade", ""), "detail": h["detail"]})
