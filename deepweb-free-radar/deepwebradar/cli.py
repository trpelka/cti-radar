"""CLI: python -m deepwebradar --out out --days 30 [--config sources.json]."""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .brief import render_markdown, write_outputs
from .classify import classify
from .corpus import GROUP_COLUMNS, RLIVE_GROUPS_URL, RANSOMLOOK_GROUPS_URL, normalize_groups, write_csv
from .fetch import fetch_feed, parse_feed
from .live import CLAIM_APIS, PARSERS, fetch_json
from .sources import load_sources
from .store import connect, ingest, ingest_claims, record_run, write_claims_csv, write_evidence_csv


def _in_window(published: str, days: int) -> bool:
    if not published:
        return True  # unknown date: keep, don't silently drop
    try:
        dt = datetime.strptime(published, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return dt >= datetime.now(timezone.utc) - timedelta(days=days)
    except ValueError:
        return True


def run(days: int = 30, outdir: str = "out", db: str = "data/radar.db", config: str | None = None) -> int:
    sources = load_sources(config)
    run_id = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%MZ")
    results: dict[str, dict] = {}
    all_items: list[dict] = []

    def work(src: dict) -> tuple[str, dict, list[dict]]:
        status, body, detail = fetch_feed(src["url"])
        if status != 200 or not body:
            return src["id"], {"status": status, "detail": detail}, []
        try:
            items = parse_feed(body, src, run_id)
        except Exception as exc:
            return src["id"], {"status": 0, "detail": f"parse error: {type(exc).__name__}: {str(exc)[:100]}"}, []
        return src["id"], {"status": 200, "detail": "", "items": len(items)}, [classify(i) for i in items]

    def work_api(api: dict) -> tuple[str, dict, list[dict]]:
        status, body, detail = fetch_json(api["url"])
        if status != 200 or not body:
            return api["id"], {"status": status, "detail": detail}, []
        try:
            recs = PARSERS[api["id"]](body, api, run_id)
        except Exception as exc:
            return api["id"], {"status": 0, "detail": f"parse error: {type(exc).__name__}: {str(exc)[:100]}"}, []
        return api["id"], {"status": 200, "detail": "", "records": len(recs)}, recs

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        for sid, res, items in ex.map(work, sources):
            results[sid] = res
            all_items.extend(items)
        claim_results: dict[str, dict] = {}
        claims: list[dict] = []
        for sid, res, recs in ex.map(work_api, CLAIM_APIS):
            claim_results[sid] = res
            claims.extend(recs)

    def work_groups() -> list[dict]:
        payloads = []
        for url in (RLIVE_GROUPS_URL, RANSOMLOOK_GROUPS_URL):
            status, body, _ = fetch_json(url)
            if status == 200 and body:
                try:
                    payloads.append(json.loads(body))
                except Exception:
                    pass
        return normalize_groups(payloads[0] if len(payloads) > 0 else None,
                                payloads[1] if len(payloads) > 1 else None)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        groups = ex.submit(work_groups).result()

    windowed = [i for i in all_items if _in_window(i.get("published", ""), days)]
    relevant = [i for i in windowed if i.get("relevant")]
    ok = sum(1 for r in results.values() if r.get("status") == 200)
    fail = len(results) - ok
    api_ok = sum(1 for r in claim_results.values() if r.get("status") == 200)
    api_fail = len(claim_results) - api_ok

    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    conn = connect(db)
    try:
        delta = ingest(conn, run_id, windowed)
        cdelta = ingest_claims(conn, run_id, claims)
        record_run(conn, run_id, ok, fail, len(windowed), len(relevant))
    finally:
        conn.close()

    write_evidence_csv(windowed, str(out / "evidence.csv"))
    write_claims_csv(claims, str(out / "claims.csv"))
    write_csv(groups, GROUP_COLUMNS, str(out / "groups.csv"))
    md = render_markdown(run_id, sources, results, windowed, days, claims, claim_results, groups)
    write_outputs(md, str(out))
    (out / "run.json").write_text(json.dumps({
        "run": run_id, "days": days, "sources": len(sources), "ok": ok, "fail": fail,
        "items": len(windowed), "relevant": len(relevant), "new": delta["new"],
        "changed": delta["changed"], "claim_apis": len(claim_results), "claim_api_ok": api_ok,
        "claims": len(claims), "claims_new": cdelta["new"], "groups": len(groups),
        "results": results, "claim_results": claim_results,
    }, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"{run_id}: {ok}/{len(sources)} RSS OK, {api_ok}/{len(claim_results)} claim APIs OK, "
          f"{len(windowed)} items ({len(relevant)} relevant) + {len(claims)} actor claim records "
          f"({cdelta['new']} new)")
    for sid, r in list(results.items()) + list(claim_results.items()):
        if r.get("status") != 200:
            print(f"  FAIL {sid}: {r.get('detail')}")
    print(f"  brief: {out / 'brief.md'} | {out / 'brief.html'} | {out / 'claims.csv'} | "
          f"{out / 'groups.csv'} ({len(groups)}) | {out / 'evidence.csv'}")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Free-only multilingual dark/deep-web reporting monitor")
    p.add_argument("--days", type=int, default=30)
    p.add_argument("--out", default="out")
    p.add_argument("--db", default="data/radar.db")
    p.add_argument("--config", default=None, help="JSON with verified free extra sources")
    args = p.parse_args(argv)
    return run(days=args.days, outdir=args.out, db=args.db, config=args.config)


if __name__ == "__main__":
    sys.exit(main())
