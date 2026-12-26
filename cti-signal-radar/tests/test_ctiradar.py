import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ctiradar import classify, sources, store
from ctiradar.emit import write_evidence


class TestParseAndClassify(unittest.TestCase):
    def test_parse_atom_minimal(self):
        atom = """<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><entry>
        <title>Test advisory</title><link href="https://example.eu/x"/>
        <id>u1</id><updated>2026-01-01</updated><summary>short</summary></entry></feed>"""
        src = {"id": "x", "name": "X", "country": "EU", "lang": "en", "role": "test"}
        items = sources.parse_feed(src, atom)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].title, "Test advisory")
        self.assertIn("https://example.eu/x", items[0].url)

    def test_topics(self):
        self.assertIn("vulnerability", classify.topics("Critical CVE-2026-1234 in product"))


class TestStoreAndEmit(unittest.TestCase):
    def test_dedupe(self):
        src = {"id": "x", "name": "X", "country": "EU", "lang": "en", "role": "test"}
        atom = """<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><entry>
        <title>T</title><link href="https://example.eu/x"/>
        <id>u1</id><updated>2026-01-01</updated></entry></feed>"""
        items = sources.parse_feed(src, atom)
        with tempfile.TemporaryDirectory() as td:
            con = store.connect(Path(td) / "d.db")
            new1 = store.insert_new(con, items, "2026-01-01T00:00:00+00:00")
            new2 = store.insert_new(con, items, "2026-01-01T00:00:01+00:00")
            con.close()
            self.assertEqual(len(new1), 1)
            self.assertEqual(len(new2), 0)

    def test_emit_csv_headers(self):
        src = {"id": "x", "name": "X", "country": "EU", "lang": "en", "role": "test"}
        atom = """<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><entry>
        <title>T</title><link href="https://example.eu/x"/>
        <id>u1</id><updated>2026-01-01</updated></entry></feed>"""
        items = sources.parse_feed(src, atom)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "e.csv"
            n = write_evidence(items, p)
            self.assertEqual(n, 1)
            text = p.read_text(encoding="utf-8")
            self.assertIn("source_url,retrieved_at,language", text)


if __name__ == "__main__":
    unittest.main()
