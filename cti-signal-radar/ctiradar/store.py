"""SQLite dedupe store (stdlib sqlite3)."""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Iterable

from .sources import Item


def connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db_path)
    con.execute(
        """CREATE TABLE IF NOT EXISTS seen (
            uid TEXT PRIMARY KEY,
            first_seen TEXT NOT NULL,
            source_id TEXT NOT NULL,
            url TEXT NOT NULL,
            title TEXT NOT NULL,
            published TEXT NOT NULL
        )"""
    )
    con.commit()
    return con


def insert_new(con: sqlite3.Connection, items: Iterable[Item], seen_at: str) -> list[Item]:
    new: list[Item] = []
    for it in items:
        cur = con.execute("SELECT 1 FROM seen WHERE uid=?", (it.uid,))
        if cur.fetchone():
            continue
        con.execute(
            "INSERT INTO seen(uid,first_seen,source_id,url,title,published) VALUES(?,?,?,?,?,?)",
            (it.uid, seen_at, it.source_id, it.url, it.title, it.published),
        )
        new.append(it)
    con.commit()
    return new
