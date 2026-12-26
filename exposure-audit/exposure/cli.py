"""CLI: py -m exposure --domain example.com --out out [--kev-only]."""

from __future__ import annotations

import argparse
import json
import sys

from .collect import crtsh_subdomains, doh_records, kev_epss_priority, now, wayback_leads
from .report import write_outputs


def run(domain: str = "", outdir: str = "out", kev_top: int = 25, kev_only: bool = False,
        wayback_limit: int = 200) -> int:
    retrieved = now()
    health: list[dict] = []
    subs: list[str] = []
    dns: list[dict] = []
    leads: list[dict] = []
    if not kev_only:
        subs, h1 = crtsh_subdomains(domain)
        dns, h2 = doh_records(domain)
        leads, h3 = wayback_leads(domain, wayback_limit)
        for h in (h1, h2, h3):
            h["retrieved"] = retrieved
            health.append(h)
    prio, h4 = kev_epss_priority(kev_top)
    h4["retrieved"] = retrieved
    health.append(h4)

    data = {"subdomains": subs, "dns": dns, "leads": leads, "priority": prio, "health": health}
    write_outputs(domain or "KEV+EPSS", retrieved, data, outdir)
    with open(f"{outdir}/data.json", "w", encoding="utf-8") as fh:
        json.dump({"domain": domain, "retrieved": retrieved, **data}, fh, ensure_ascii=False, indent=2)
    ok = sum(1 for h in health if h["status"] == 200)
    print(f"{retrieved}: {ok}/{len(health)} sources OK | {len(subs)} subdomains | {len(dns)} DNS records "
          f"| {len(leads)} historical leads (not fetched) | {len(prio)} KEVxEPSS priorities")
    print(f"  {outdir}/brief.md | {outdir}/brief.html | {outdir}/evidence.csv")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Free/safe external exposure & KEV/EPSS priority brief")
    p.add_argument("--domain", default="", help="target domain (omit with --kev-only)")
    p.add_argument("--out", default="out")
    p.add_argument("--kev-top", type=int, default=25)
    p.add_argument("--kev-only", action="store_true", help="KEV x EPSS priority only, no domain scope")
    p.add_argument("--wayback-limit", type=int, default=200)
    a = p.parse_args(argv)
    if not a.kev_only and not a.domain:
        p.error("--domain is required unless --kev-only is set")
    return run(domain=a.domain, outdir=a.out, kev_top=a.kev_top, kev_only=a.kev_only,
               wayback_limit=a.wayback_limit)


if __name__ == "__main__":
    sys.exit(main())
