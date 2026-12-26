import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from toolkit.check import probe
from toolkit.sources import ACCESS_LEVELS, SOURCES, sources_by_access


class TestCatalog(unittest.TestCase):
    def test_registry_integrity(self):
        self.assertGreaterEqual(len(SOURCES), 35)
        ids = [s["id"] for s in SOURCES]
        self.assertEqual(len(ids), len(set(ids)))
        for s in SOURCES:
            self.assertIn(s["access"], ACCESS_LEVELS)
            self.assertTrue(s["url"].startswith("https://"))
            self.assertTrue(s["gives"])
            self.assertTrue(s["lang"])
        self.assertTrue(sources_by_access("keyless-api"))
        self.assertTrue(sources_by_access("browser-only"))
        self.assertTrue(sources_by_access("paid"))

    def test_probe_never_stores_body(self):
        r = probe({"id": "local", "layer": "test", "lang": "en", "access": "keyless-api",
                   "url": "https://invalid.invalid/"}, timeout=1.0)
        self.assertEqual(r["status"], 0)
        self.assertNotIn("body", r)
        self.assertEqual(r["bytes_sample"], 0)


if __name__ == "__main__":
    unittest.main()
