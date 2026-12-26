import csv
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from deepwebradar.brief import render_html, render_markdown
from deepwebradar.classify import classify, scrub_pii
from deepwebradar.fetch import parse_feed
from deepwebradar.corpus import normalize_groups, normalize_sightings, query_sightings, render_query_md
from deepwebradar.live import CLAIM_APIS, parse_ransomlook, parse_ransomware_live
from deepwebradar.store import ingest_claims, write_claims_csv
from deepwebradar.sources import PENDING, PROFILE_LANGUAGES, load_sources
from deepwebradar.store import connect, ingest, record_run, write_evidence_csv


def sample_feed() -> bytes:
    return b"""<?xml version="1.0" encoding="UTF-8"?>
    <rss version="2.0"><channel><title>T</title><link>https://example.org</link>
    <item><title>Dark Web Team: alleged data leak on BreachForums</title>
    <link>https://example.org/a</link><pubDate>Mon, 21 Dec 2026 09:00:00 +0000</pubDate>
    <description><![CDATA[<p>Forum user claimed a database sale; contact test@example.com or pass:SuperSecret123</p>]]></description>
    </item>
    <item><title>Routine patch Tuesday</title><link>https://example.org/b</link>
    <pubDate>Mon, 21 Dec 2026 09:00:00 +0000</pubDate><description>No signal here.</description></item>
    </channel></rss>"""


class TestRadar(unittest.TestCase):
    def test_free_only_policy(self):
        sources = load_sources()
        self.assertTrue(sources)
        self.assertTrue(all(s["cost"] == "free" and s.get("verified") for s in sources))
        self.assertIn("pl", PROFILE_LANGUAGES)
        self.assertIn("zh", PROFILE_LANGUAGES)
        self.assertTrue(any(p["id"] == "darkwebinformer-plus" for p in PENDING))

    def test_rejects_paid_and_unverified_config(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
            fh.write('{"sources":[{"id":"paid","cost":"paid","url":"https://x.test/feed","verified":true}]}')
            paid = fh.name
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
            fh.write('{"sources":[{"id":"unv","cost":"free","url":"https://x.test/feed","verified":false}]}')
            unverified = fh.name
        try:
            with self.assertRaises(ValueError):
                load_sources(paid)
            with self.assertRaises(ValueError):
                load_sources(unverified)
        finally:
            os.unlink(paid)
            os.unlink(unverified)

    def test_parse_and_classify_with_pii_scrub(self):
        src = {"id": "socradar", "name": "T", "url": "https://example.org/feed", "country": "GLOBAL",
               "lang": "en", "role": "dark-web reporting", "cost": "free"}
        items = parse_feed(sample_feed(), src, "2026-12-22T0000Z")
        self.assertEqual(len(items), 2)
        a, b = classify(items[0]), classify(items[1])
        self.assertTrue(a["relevant"])
        self.assertTrue(a["claim_only"])
        self.assertEqual(a["grade"], "B2")
        self.assertIn("leak_claim", a["families"])
        self.assertTrue(a["pii_scrubbed"])
        self.assertNotIn("test@example.com", a["quote"])
        self.assertNotIn("SuperSecret123", a["quote"])
        self.assertFalse(b["relevant"])

    def test_multilingual_patterns(self):
        cases = [
            ("Утечка базы данных в даркнете", "ru"),
            ("暗网论坛出售数据库 数据泄露", "zh"),
            ("Wyciek danych na czarnej sieci", "pl"),
            ("Fuite de données sur un forum clandestin", "fr"),
            ("Venta de datos en foro de hackers", "es"),
            ("Datenleck im Darknet-Forum", "de"),
            ("Datalek op darknet forum", "nl"),
            ("Scurgere de date pe darknet", "ro"),
        ]
        for title, lang in cases:
            with self.subTest(lang=lang):
                it = classify({"title": title, "summary": "", "role": "vendor research", "lang": lang})
                self.assertTrue(it["relevant"], title)

    def test_scrub_pii_patterns(self):
        text, changed = scrub_pii("user=secretpass99 and 123456789012 and eyJhbGciOiJIUzI1NiJ9")
        self.assertTrue(changed)
        self.assertNotIn("secretpass99", text)
        self.assertNotIn("123456789012", text)
        self.assertNotIn("eyJhbGci", text)

    def test_store_and_brief(self):
        sources = load_sources()
        src = sources[0]
        item = classify({
            "id": "abc123", "source_id": src["id"], "source_name": src["name"], "source_url": src["url"],
            "country": src["country"], "lang": src["lang"], "cost": "free", "role": src["role"],
            "title": "Dark Web Team: alleged data leak on BreachForums",
            "link": "https://example.org/a", "published": "2026-12-21T09:00:00Z",
            "retrieved": "2026-12-22T0000Z", "summary": "Forum user claimed a database sale",
        })
        with tempfile.TemporaryDirectory() as d:
            db = str(Path(d) / "test.db")
            conn = connect(db)
            delta = ingest(conn, "2026-12-22T0000Z", [item])
            self.assertEqual(delta["new"], 1)
            self.assertEqual(ingest(conn, "2026-12-22T0100Z", [item])["new"], 0)
            record_run(conn, "2026-12-22T0000Z", 1, 0, 1, 1)
            conn.close()
            csv_path = str(Path(d) / "evidence.csv")
            write_evidence_csv([item], csv_path)
            with open(csv_path, encoding="utf-8-sig", newline="") as fh:
                self.assertEqual(len(list(csv.DictReader(fh))), 1)
            md = render_markdown("2026-12-22T0000Z", sources, {src["id"]: {"status": 200}}, [item], 30)
            self.assertIn("Which sources are actually useful", md)
            self.assertIn("blind spot", md.lower())
            html_out = render_html("<script>alert(1)</script>")
            self.assertNotIn("<script>", html_out)
            self.assertIn("&lt;script&gt;", html_out)


    def test_claim_api_parsers_and_onion_redaction(self):
        rlive = next(a for a in CLAIM_APIS if a["id"] == "ransomware-live")
        rlook = next(a for a in CLAIM_APIS if a["id"] == "ransomlook")
        raw_live = json.dumps([{
            "victim": "Example GmbH", "group": "rhysida", "country": "DE",
            "activity": "Manufacturing", "discovered": "2026-12-22T04:00:00+00:00",
            "description": "contact a@b.example.com",
            "claim_url": "http://abc123def456.onion/companies/1/example",
        }]).encode()
        raw_look = json.dumps([{
            "post_title": "Acme SpA", "group_name": "spacebears",
            "discovered": "2026-12-22 12:00:00", "description": "acme.it 600 GB taken",
            "link": "None",
        }]).encode()
        a = parse_ransomware_live(raw_live, rlive, "2026-12-22T1200Z")[0]
        b = parse_ransomlook(raw_look, rlook, "2026-12-22T1200Z")[0]
        self.assertEqual(a["victim"], "Example GmbH")
        self.assertEqual(a["group_name"], "rhysida")
        self.assertEqual(a["onion_ref"], "[onion-ref-not-fetched]")
        self.assertNotIn(".onion", json.dumps(a))
        self.assertNotIn("a@b.example.com", a["description"])
        self.assertEqual(b["victim"], "Acme SpA")
        self.assertTrue(a["claim_only"] and b["claim_only"])
        self.assertEqual(a["grade"], "B2")
        with tempfile.TemporaryDirectory() as d:
            conn = connect(str(Path(d) / "claims.db"))
            self.assertEqual(ingest_claims(conn, "r", [a, b])["new"], 2)
            conn.close()
            p = str(Path(d) / "claims.csv")
            write_claims_csv([a, b], p)
            with open(p, encoding="utf-8-sig", newline="") as fh:
                self.assertEqual(len(list(csv.DictReader(fh))), 2)
            md = render_markdown("r", load_sources(), {}, [], 30, [a, b],
                                 {x["id"]: {"status": 200} for x in CLAIM_APIS})
            self.assertIn("Live actor claim records", md)
            self.assertIn("Example GmbH", md)


    def test_corpus_normalization_query_and_onion_redaction(self):
        payload = {
            "updated_at": "2026-12-17T09:19:10Z",
            "sightings": [{
                "id": "s1", "group_name": "VORTEX", "organization": "Veracyte, Inc.",
                "post_title": "Veracyte, Inc.", "post_type": "victim", "country": None,
                "sector": None, "first_seen_at": "2026-12-16T14:04:24Z",
                "last_seen_at": "2026-12-17T09:18:16Z", "listing_state": "listed",
                "source_host": "zyz6phauvraxghujxmecpwzlg34gtogybb4wzcmw6pvps5m2nzvsriid.onion",
            }, {
                "id": "s2", "group_name": "rhysida", "organization": "Example GmbH",
                "post_title": "Example GmbH", "post_type": "victim", "country": "Germany",
                "sector": "Manufacturing", "first_seen_at": "2026-12-20T10:00:00Z",
                "last_seen_at": "2026-12-20T10:00:00Z", "listing_state": "listed",
                "source_host": "example.org",
            }],
        }
        rows = normalize_sightings(payload)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["source_host_ref"], "[onion-not-fetched]")
        self.assertEqual(rows[0]["country"], "")
        self.assertTrue(rows[0]["claim_only"])
        q = query_sightings(rows, group="rhysida", country="germany")
        self.assertEqual(len(q), 1)
        self.assertEqual(q[0]["organization"], "Example GmbH")
        md = render_query_md(q, 2, "group=rhysida", {"groups": 2, "with_country": 1, "updated_at": "2026-12-17"})
        self.assertIn("Example GmbH", md)
        grp = normalize_groups([
            {"name": "rhysida", "ttps": [{"tactic_id": "TA0001", "techniques": [
                {"technique_id": "T1078", "technique_name": "Valid Accounts"}]}],
             "tools": ["x"], "locations": [{"fqdn": "abc.onion"}], "url": "https://www.ransomware.live/group/rhysida"}
        ], ["Rhysida", "VORTEX"])
        self.assertEqual(len(grp), 2)
        self.assertEqual(grp[0]["technique_ids"], "T1078")
        self.assertTrue(all(".onion" not in json.dumps(g) for g in grp))


if __name__ == "__main__":
    unittest.main()
