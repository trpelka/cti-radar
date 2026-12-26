import csv
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from exposure.collect import redact_secret
from exposure.report import render_html, render_markdown, write_outputs


class TestAudit(unittest.TestCase):
    def test_redaction(self):
        text, changed = redact_secret("contact admin@example.com token=abc123456789 and eyJhbGciOiJIUzI1NiJ9abcdefgh1234")
        self.assertTrue(changed)
        self.assertNotIn("admin@example.com", text)
        self.assertNotIn("abc123456789", text)
        self.assertNotIn("eyJhbGci", text)

    def test_report_renders_and_escapes(self):
        data = {
            "subdomains": ["dev.example.com", "api.example.com"],
            "dns": [{"type": "A", "name": "example.com", "ttl": 300, "data": "93.184.216.34", "pii_scrubbed": False}],
            "leads": [{"timestamp": "20260101", "url": "https://example.com/wp-admin/", "query_stripped": True}],
            "priority": [{"cve": "CVE-2024-3094", "vendor": "Vendor", "product": "Product", "name": "RCE",
                          "date_added": "2024-03-29", "due_date": "2024-04-12", "ransomware_use": "Unknown",
                          "epss": 0.909, "percentile": 0.9981}],
            "health": [{"source": "crt.sh", "url": "https://crt.sh/", "status": 200, "grade": "B2",
                        "detail": "12 certificate records"}],
        }
        md = render_markdown("example.com", "2026-12-22T1200Z", data)
        self.assertIn("dev.example.com", md)
        self.assertIn("CVE-2024-3094", md)
        self.assertIn("NOT FETCHED", md)
        h = render_html(md)
        self.assertIn("<table>", h)
        self.assertNotIn("<script>", render_html("<script>alert(1)</script>"))
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            write_outputs("example.com", "2026-12-22T1200Z", data, d)
            with open(Path(d) / "evidence.csv", encoding="utf-8-sig", newline="") as fh:
                self.assertEqual(len(list(csv.DictReader(fh))), 1)
            self.assertTrue((Path(d) / "brief.html").exists())


if __name__ == "__main__":
    unittest.main()
