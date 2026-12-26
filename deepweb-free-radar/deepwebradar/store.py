"""SQLite state + evidence CSV. Parameterized queries only."""

from __future__ import annotations

import csv
import sqlite3
from pathlib import Path

COLUMNS = [
    "id", "source_id", "source_name", "source_url", "country", "lang", "cost", "role",
    "title", "link", "published", "retrieved", "families", "primary_families",
    "relevance", "relevant", "grade", "claim_only", "quote", "pii_scrubbed",
]


def connect(db_path: str) -> sqlite3.Connection:
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS runs (
            id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            sources_ok INTEGER NOT NULL,
            sources_fail INTEGER NOT NULL,
            items INTEGER NOT NULL,
            relevant INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS items (
            id TEXT PRIMARY KEY,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            source_id TEXT NOT NULL,
            source_name TEXT NOT NULL,
            source_url TEXT NOT NULL,
            country TEXT NOT NULL,
            lang TEXT NOT NULL,
            cost TEXT NOT NULL,
            role TEXT NOT NULL,
            title TEXT NOT NULL,
            link TEXT NOT NULL,
            published TEXT NOT NULL,
            retrieved TEXT NOT NULL,
            families TEXT NOT NULL,
            primary_families TEXT NOT NULL,
            relevance INTEGER NOT NULL,
            relevant INTEGER NOT NULL,
            grade TEXT NOT NULL,
            claim_only INTEGER NOT NULL,
            quote TEXT NOT NULL,
            pii_scrubbed INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS claims (
            id TEXT PRIMARY KEY,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            source_id TEXT NOT NULL,
            source_name TEXT NOT NULL,
            source_url TEXT NOT NULL,
            source_kind TEXT NOT NULL,
            victim TEXT NOT NULL,
            group_name TEXT NOT NULL,
            country TEXT NOT NULL,
            activity TEXT NOT NULL,
            discovered TEXT NOT NULL,
            description TEXT NOT NULL,
            onion_ref TEXT NOT NULL,
            grade TEXT NOT NULL,
            claim_only INTEGER NOT NULL,
            pii_scrubbed INTEGER NOT NULL,
            retrieved TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_items_source ON items(source_id);
        CREATE INDEX IF NOT EXISTS idx_items_relevant ON items(relevant);
        CREATE INDEX IF NOT EXISTS idx_claims_group ON claims(group_name);
        CREATE INDEX IF NOT EXISTS idx_claims_country ON claims(country);
    """)
    conn.commit()
    return conn


def ingest(conn: sqlite3.Connection, run_id: str, items: list[dict]) -> dict:
    """Upsert classified items. Returns new/changed counts."""
    new = changed = 0
    now = items[0]["retrieved"] if items else run_id
    for it in items:
        row = tuple(int(bool(it.get(c))) if c in ("relevant", "claim_only", "pii_scrubbed") else it.get(c, "") for c in COLUMNS)
        cur = conn.execute("SELECT relevance, families, quote FROM items WHERE id = ?", (it["id"],))
        old = cur.fetchone()
        if old is None:
            conn.execute(
                "INSERT INTO items (id, first_seen, last_seen, " + ", ".join(COLUMNS) + ") VALUES (?, ?, ?, " + ", ".join("?" for _ in COLUMNS) + ")",
                (it["id"], now, now) + row,
            )
            new += 1
        else:
            if (old[0], old[1], old[2]) != (it["relevance"], it["families"], it["quote"]):
                conn.execute(
                    "UPDATE items SET last_seen=?, " + ", ".join(f"{c}=?" for c in COLUMNS) + " WHERE id=?",
                    (now,) + row + (it["id"],),
                )
                changed += 1
            else:
                conn.execute("UPDATE items SET last_seen=? WHERE id=?", (now, it["id"]))
    conn.commit()
    return {"new": new, "changed": changed}


def record_run(conn: sqlite3.Connection, run_id: str, ok: int, fail: int, items: int, relevant: int) -> None:
    conn.execute(
        "INSERT OR REPLACE INTO runs (id, created_at, sources_ok, sources_fail, items, relevant) VALUES (?, ?, ?, ?, ?, ?)",
        (run_id, run_id, ok, fail, items, relevant),
    )
    conn.commit()


def ingest_claims(conn: sqlite3.Connection, run_id: str, claims: list[dict]) -> dict:
    from .live import CLAIM_COLUMNS
    new = changed = 0
    now = claims[0]["retrieved"] if claims else run_id
    for c in claims:
        row = tuple(int(bool(c.get(k))) if k in ("claim_only", "pii_scrubbed") else c.get(k, "") for k in CLAIM_COLUMNS)
        cur = conn.execute("SELECT victim, group_name, discovered FROM claims WHERE id = ?", (c["id"],))
        old = cur.fetchone()
        if old is None:
            conn.execute(
                "INSERT INTO claims (id, first_seen, last_seen, " + ", ".join(CLAIM_COLUMNS) + ") "
                "VALUES (?, ?, ?, " + ", ".join("?" for _ in CLAIM_COLUMNS) + ")",
                (c["id"], now, now) + row,
            )
            new += 1
        else:
            conn.execute("UPDATE claims SET last_seen=? WHERE id=?", (now, c["id"]))
    conn.commit()
    return {"new": new, "changed": changed}


def write_evidence_csv(items: list[dict], path: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS, extrasaction="ignore")
        w.writeheader()
        for it in items:
            w.writerow({c: it.get(c, "") for c in COLUMNS})


def write_claims_csv(claims: list[dict], path: str) -> None:
    from .live import CLAIM_COLUMNS
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=CLAIM_COLUMNS, extrasaction="ignore")
        w.writeheader()
        for c in claims:
            w.writerow({k: c.get(k, "") for k in CLAIM_COLUMNS})
