"""Queryable free/safe CTI corpus: Ransomwatch sightings + extortion-group inventories.

Sources (all public, keyless, no Tor, no login):
- https://raw.githubusercontent.com/emdashcyber/ransomwatch/main/site/data/victims.json
  (14,677 sightings, 433 groups, 3,055 source hosts as of 2026-12-17)
- https://api.ransomware.live/v2/groups (450 groups; 69 with ATT&CK TTPs, 71 with tools)
- https://www.ransomlook.io/api/groups (676 group names)

Safety:
- `.onion` hosts/URLs are NEVER fetched and are redacted to `[onion-not-fetched]`.
- No leaked records, credentials, or personal data are stored.
- All rows are actor claims (`B2`), not verified breaches and not attribution.
"""

from __future__ import annotations

import csv
import json
import re
import sys
import urllib.parse
from pathlib import Path

from .live import fetch_json

RANSOMWATCH_URL = "https://raw.githubusercontent.com/emdashcyber/ransomwatch/main/site/data/victims.json"
RLIVE_GROUPS_URL = "https://api.ransomware.live/v2/groups"
RANSOMLOOK_GROUPS_URL = "https://www.ransomlook.io/api/groups"

SIGHTING_COLUMNS = [
    "id", "source_id", "source_name", "source_url", "group_name", "organization",
    "post_title", "post_type", "country", "sector", "first_seen_at", "last_seen_at",
    "reported_date", "listing_state", "source_host_ref", "grade", "claim_only",
]
GROUP_COLUMNS = [
    "source_id", "name", "altname", "added_date", "description", "ttps_count",
    "technique_ids", "tools_count", "locations_count", "profile_url", "grade",
]


def _redact_onion(value) -> str:
    s = str(value or "")
    if not s or s == "None":
        return ""
    if ".onion" in s.lower():
        return "[onion-not-fetched]"
    return s[:200]


def load_json_cached(url: str, cache: str, refresh: bool = False) -> tuple[object, bool]:
    """Return (payload, from_cache). Cache avoids re-downloading 14.7 MB each run."""
    p = Path(cache)
    if p.exists() and not refresh:
        return json.loads(p.read_text(encoding="utf-8")), True
    status, body, detail = fetch_json(url, max_bytes=25 * 1024 * 1024)
    if status != 200 or not body:
        raise RuntimeError(f"failed to fetch {url}: {detail}")
    payload = json.loads(body)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(body)
    return payload, False


def normalize_sightings(payload: dict) -> list[dict]:
    """Normalize Ransomwatch schema v2 sightings, redacting onion hosts."""
    if not isinstance(payload, dict) or not isinstance(payload.get("sightings"), list):
        raise ValueError("unexpected Ransomwatch payload")
    out = []
    for s in payload["sightings"]:
        if not isinstance(s, dict):
            continue
        out.append({
            "id": str(s.get("id", ""))[:40],
            "source_id": "ransomwatch-corpus",
            "source_name": "Ransomwatch transparent claim corpus",
            "source_url": RANSOMWATCH_URL,
            "group_name": str(s.get("group_name") or "")[:120],
            "organization": str(s.get("organization") or "")[:200],
            "post_title": str(s.get("post_title") or "")[:200],
            "post_type": str(s.get("post_type") or "")[:30],
            "country": str(s.get("country") or "")[:60] if s.get("country") not in (None, "None") else "",
            "sector": str(s.get("sector") or "")[:120] if s.get("sector") not in (None, "None") else "",
            "first_seen_at": str(s.get("first_seen_at") or "")[:25],
            "last_seen_at": str(s.get("last_seen_at") or "")[:25],
            "reported_date": str(s.get("reported_date") or "")[:25] if s.get("reported_date") not in (None, "None") else "",
            "listing_state": str(s.get("listing_state") or "")[:30],
            "source_host_ref": _redact_onion(s.get("source_host")),
            "grade": "B2",
            "claim_only": True,
        })
    return out


def normalize_groups(rlive_payload, rlook_payload) -> list[dict]:
    out: list[dict] = []
    if isinstance(rlive_payload, list):
        for g in rlive_payload:
            if not isinstance(g, dict):
                continue
            ttps = g.get("ttps") if isinstance(g.get("ttps"), list) else []
            tech: list[str] = []
            for tactic in ttps:
                if isinstance(tactic, dict):
                    for t in tactic.get("techniques") or []:
                        if isinstance(t, dict) and t.get("technique_id"):
                            tech.append(str(t["technique_id"]))
            tools = g.get("tools") if isinstance(g.get("tools"), list) else []
            locs = g.get("locations") if isinstance(g.get("locations"), list) else []
            desc = str(g.get("description") or "")
            out.append({
                "source_id": "ransomware-live-groups",
                "name": str(g.get("name") or "")[:120],
                "altname": str(g.get("altname") or "")[:120] if g.get("altname") not in (None, "None") else "",
                "added_date": str(g.get("added_date") or "")[:20],
                "description": re.sub(r"\s+", " ", desc).strip()[:500] if desc not in ("None", "") else "",
                "ttps_count": len(ttps),
                "technique_ids": ",".join(sorted(set(tech))),
                "tools_count": len(tools),
                "locations_count": len(locs),
                "profile_url": _redact_onion(g.get("url")),
                "grade": "B3",
            })
    if isinstance(rlook_payload, list):
        seen = {g["name"].lower() for g in out if g["name"]}
        for name in rlook_payload:
            if isinstance(name, str) and name.strip() and name.strip().lower() not in seen:
                out.append({
                    "source_id": "ransomlook-groups", "name": name.strip()[:120], "altname": "",
                    "added_date": "", "description": "", "ttps_count": 0, "technique_ids": "",
                    "tools_count": 0, "locations_count": 0, "profile_url": "", "grade": "B3",
                })
    return out


def query_sightings(rows: list[dict], *, group: str = "", org: str = "", country: str = "",
                    since: str = "", post_type: str = "", limit: int = 50) -> list[dict]:
    """Case-insensitive filters; sorted newest first."""
    g, o, c = group.lower().strip(), org.lower().strip(), country.lower().strip()
    out = []
    for r in rows:
        if g and g not in r["group_name"].lower():
            continue
        if o and o not in (r["organization"] + " " + r["post_title"]).lower():
            continue
        if c and c not in r["country"].lower():
            continue
        if post_type and post_type.lower() != r["post_type"].lower():
            continue
        if since and r["first_seen_at"][:10] < since:
            continue
        out.append(r)
    out.sort(key=lambda r: (r["first_seen_at"], r["last_seen_at"]), reverse=True)
    return out[:limit]


def write_csv(rows: list[dict], columns: list[str], path: str) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=columns, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in columns})


def render_query_md(rows: list[dict], total: int, filters: str, stats: dict) -> str:
    lines = [
        "# CTI claim corpus query",
        "",
        f"Filters: `{filters or 'none'}` · **{len(rows)} shown / {total} total sightings**",
        "",
        "> Actor claims (`B2`) mirrored by public trackers. Not verified breaches, not attribution. "
        "No Tor, no `.onion` fetching, no leaked records or personal data. "
        "Country/sector are frequently blank in the upstream corpus — not inferred.",
        "",
        f"Corpus: {stats.get('groups', 0)} groups, {stats.get('with_country', 0)} sightings with country, "
        f"{stats.get('updated_at', '')} upstream update.",
        "",
        "| First seen | Group | Organization | Country | Sector | State |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| {r['first_seen_at'][:10]} | {r['group_name'] or '-'} | {r['organization'] or r['post_title'] or '-'} "
            f"| {r['country'] or '-'} | {r['sector'] or '-'} | {r['listing_state'] or '-'} |"
        )
    lines += ["", "Source: `https://github.com/emdashcyber/ransomwatch` (transparent claim tracker)", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    import argparse
    p = argparse.ArgumentParser(description="Query the free/safe Ransomwatch CTI claim corpus")
    p.add_argument("--refresh", action="store_true", help="re-download cached corpus JSON")
    p.add_argument("--cache", default="data/ransomwatch-victims.json")
    p.add_argument("--group", default="")
    p.add_argument("--org", default="")
    p.add_argument("--country", default="")
    p.add_argument("--since", default="", help="YYYY-MM-DD")
    p.add_argument("--post-type", default="")
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--all", action="store_true", help="write full normalized corpus CSV")
    p.add_argument("--out", default="out")
    args = p.parse_args(argv)

    payload, cached = load_json_cached(RANSOMWATCH_URL, args.cache, args.refresh)
    rows = normalize_sightings(payload)
    stats = {
        "groups": len({r["group_name"] for r in rows if r["group_name"]}),
        "with_country": sum(1 for r in rows if r["country"]),
        "updated_at": str(payload.get("updated_at", "")),
    }
    filters = " ".join(f"{k}={v}" for k, v in [("group", args.group), ("org", args.org),
                                              ("country", args.country), ("since", args.since),
                                              ("type", args.post_type)] if v)
    found = query_sightings(rows, group=args.group, org=args.org, country=args.country,
                            since=args.since, post_type=args.post_type, limit=args.limit)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    write_csv(found, SIGHTING_COLUMNS, str(out / "corpus-query.csv"))
    (out / "corpus-query.md").write_text(render_query_md(found, len(rows), filters, stats), encoding="utf-8")
    if args.all:
        write_csv(rows, SIGHTING_COLUMNS, str(out / "corpus.csv"))
    print(f"Ransomwatch corpus ({'cached' if cached else 'fresh'}): {len(rows)} sightings, "
          f"{stats['groups']} groups, {stats['with_country']} with country, updated {stats['updated_at']}")
    print(f"Query [{filters or 'all'}] -> {len(found)} rows: {out / 'corpus-query.csv'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
