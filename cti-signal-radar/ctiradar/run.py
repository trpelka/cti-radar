"""CLI: fetch feeds -> dedupe -> write evidence CSV + brief + analyst notes template."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path

from . import fetch
from .emit import render_analyst_notes_template, render_brief, write_evidence
from .sources import SOURCES, parse_feed
from .sources_config import load_sources_config
from .store import connect, insert_new


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="CTI signal radar (public feeds, stdlib only)")
    ap.add_argument("--db", default="data/cti_signals.db", help="SQLite path")
    ap.add_argument("--outdir", default="out", help="Output directory")
    ap.add_argument("--limit-per-source", type=int, default=50)
    ap.add_argument("--source-id", action="append", default=[], help="Only these source ids (repeatable)")
    ap.add_argument(
        "--sources-config",
        default="",
        help="Path to JSON config (groups). If set, overrides built-in SOURCES list.",
    )
    args = ap.parse_args(argv)

    root = Path(__file__).resolve().parent.parent
    db_path = (root / args.db).resolve() if not Path(args.db).is_absolute() else Path(args.db)
    outdir = (root / args.outdir).resolve() if not Path(args.outdir).is_absolute() else Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    sources_list: list[dict] = list(SOURCES)
    config_meta: dict | None = None
    if args.sources_config:
        cfg_path = Path(args.sources_config)
        if not cfg_path.is_absolute():
            cfg_path = (root / cfg_path).resolve()
        sources_list, config_meta = load_sources_config(cfg_path)
        if not sources_list:
            print(f"Warning: no sources loaded from {cfg_path}; using built-in SOURCES.")

    wanted = set(args.source_id) if args.source_id else None
    con = connect(db_path)
    health: list[str] = []
    all_new = []
    fetched_ids: list[str] = []
    per_source_log: list[str] = []

    for src in sources_list:
        if wanted and src.get("id") not in wanted:
            continue
        sid = src.get("id") or "unknown"
        fetched_ids.append(sid)
        url = src.get("url") or ""
        if not url or url.startswith("http://example.invalid") or "placeholder" in sid.lower():
            msg = f"- {src.get('name', sid)}: SKIP (placeholder or no URL) [{sid}]"
            health.append(msg)
            per_source_log.append(f"{sid}: SKIP no URL")
            continue
        status, body = fetch.fetch(url)
        note = src.get("note")
        note_sfx = f" Note: {note}" if note else ""
        if status != 200 or body.startswith("__ERROR__"):
            msg = f"- {src.get('name', sid)}: FAIL http={status}{note_sfx}"
            health.append(msg)
            per_source_log.append(f"{sid}: FAIL http={status}")
            print(f"[fetch] {sid}: FAIL http={status} url={url}")
            continue
        items_all = parse_feed(src, body)
        items = items_all[: args.limit_per_source]
        # Warn when fetched but 0 parsed (common: wrong path, JS page, or parser mismatch)
        warn = ""
        if len(items_all) == 0:
            snippet = (body[:160] or "").replace("\n", " ").replace("\r", " ")
            warn = " WARNING: HTTP 200 but 0 parsed items (check URL/feed format or parser)."
            print(f"[parse0] {sid}: HTTP 200 but 0 parsed. body_snippet={snippet!r}")
        msg = f"- {src.get('name', sid)}: ok fetched_bytes~{len(body)} parsed={len(items_all)} kept={len(items)}{warn}{note_sfx}"
        health.append(msg)
        per_source_log.append(f"{sid}: ok parsed={len(items_all)} kept={len(items)}")
        ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
        new = insert_new(con, items, ts)
        all_new.extend(new)
        print(f"[ok] {sid}: parsed={len(items_all)} kept={len(items)} new={len(new)}")

    con.close()

    csv_path = outdir / "evidence.csv"
    md_path = outdir / "brief.md"
    notes_path = outdir / "analyst_notes.md"
    n = write_evidence(all_new, csv_path)
    render_brief(all_new, md_path, health, config_meta=config_meta)
    render_analyst_notes_template(notes_path, config_meta=config_meta)

    print(f"sources attempted: {len(fetched_ids)} (from {'config' if args.sources_config else 'built-in'})")
    print(f"new items: {len(all_new)} (written {n} rows to {csv_path})")
    print(f"brief: {md_path}")
    print(f"analyst notes template: {notes_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
