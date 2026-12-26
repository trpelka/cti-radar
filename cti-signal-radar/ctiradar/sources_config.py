"""Load multilingual/grouped source config (JSON). Falls back to legacy SOURCES list."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _flatten_groups(data: dict[str, Any]) -> list[dict[str, Any]]:
    sources: list[dict[str, Any]] = []
    for g in data.get("groups") or []:
        gid = g.get("id", "ungrouped")
        gname = g.get("name", gid)
        glangs = g.get("languages") or []
        for s in g.get("sources") or []:
            row = dict(s)
            row["_group_id"] = gid
            row["_group_name"] = gname
            row["_group_languages"] = glangs
            sources.append(row)
    return sources


def load_sources_config(path: Path) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """
    Returns (sources_list, meta). meta is None for legacy list-only behavior.
    """
    if not path.exists():
        return [], None
    raw = path.read_text(encoding="utf-8")
    data = json.loads(raw)
    if isinstance(data, list):
        return data, None
    if isinstance(data, dict) and "groups" in data:
        return _flatten_groups(data), {"groups": data.get("groups", []), "path": str(path)}
    if isinstance(data, dict) and "sources" in data:
        return list(data["sources"]), None
    return [], None
