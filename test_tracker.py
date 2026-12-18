import tempfile
import unittest
from datetime import date
from unittest.mock import MagicMock

import tracker

FAKE_VULN = {
    "id": "GHSA-xxxx-yyyy-zzzz",
    "aliases": ["CVE-2099-0001"],
    "summary": "Example remote code execution",
    "database_specific": {"severity": "CRITICAL"},
    "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}],
}
NO_SEVERITY_VULN = {"id": "PYSEC-2099-1", "aliases": [], "summary": "No label"}


def fake_session(responses):
    """Build a fake requests session returning queued JSON responses."""
    session = MagicMock()
    queue = list(responses)

    def post(url, json=None, timeout=None):
        resp = MagicMock()
        resp.raise_for_status.return_value = None
        resp.json.return_value = queue.pop(0)
        return resp

    session.post.side_effect = post
    return session


class TrackerTests(unittest.TestCase):
    def test_parse_requirements_skips_unpinned_and_comments(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("# comment\nRequests==2.19.0\nflask>=1.0\n\nDjango==2.2.10  # inline\n")
        packages, skipped = tracker.parse_requirements(f.name)
        self.assertEqual(packages, [("requests", "2.19.0"), ("django", "2.2.10")])
        self.assertEqual(skipped, ["flask>=1.0"])

    def test_severity_mapping(self):
        self.assertEqual(tracker.get_severity(FAKE_VULN), "CRITICAL")
        self.assertEqual(tracker.get_severity({"database_specific": {"severity": "MEDIUM"}}), "MODERATE")
        self.assertEqual(tracker.get_severity(NO_SEVERITY_VULN), "UNKNOWN")

    def test_cve_and_fixed_version(self):
        self.assertEqual(tracker.get_cve(FAKE_VULN), "CVE-2099-0001")
        self.assertEqual(tracker.get_fixed_versions(FAKE_VULN), "2.0.0")

    def test_build_rows_assigns_owner_and_due_date(self):
        session = fake_session([{"vulns": [FAKE_VULN, NO_SEVERITY_VULN]}])
        rows, errors = tracker.build_rows(
            [("requests", "2.19.0")], {"requests": "Platform Team"}, date(2026, 1, 1), session=session
        )
        self.assertEqual(errors, [])
        self.assertEqual(rows[0]["severity"], "CRITICAL")
        self.assertEqual(rows[0]["due_date"], "2026-01-08")  # 7 days
        self.assertEqual(rows[0]["owner"], "Platform Team")
        self.assertEqual(rows[1]["severity"], "UNKNOWN")
        self.assertEqual(rows[1]["due_date"], "2026-01-31")  # 30 days

    def test_pagination_collects_all_pages(self):
        session = fake_session([
            {"vulns": [FAKE_VULN], "next_page_token": "abc"},
            {"vulns": [NO_SEVERITY_VULN]},
        ])
        vulns = tracker.query_osv("requests", "2.19.0", session=session)
        self.assertEqual(len(vulns), 2)

    def test_no_vulns_gives_empty_report(self):
        session = fake_session([{}])
        rows, errors = tracker.build_rows([("safe", "1.0")], {}, date(2026, 1, 1), session=session)
        self.assertEqual((rows, errors), ([], []))

    def test_summary_mentions_urgent_items(self):
        session = fake_session([{"vulns": [FAKE_VULN]}])
        rows, _ = tracker.build_rows([("requests", "2.19.0")], {}, date(2026, 1, 1), session=session)
        text = tracker.summarize(rows, 1, date(2026, 1, 1))
        self.assertIn("CRITICAL: 1 (fix within 7 days)", text)
        self.assertIn("upgrade to 2.0.0", text)


if __name__ == "__main__":
    unittest.main()
