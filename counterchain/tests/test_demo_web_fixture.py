"""The clickable web-hunt fixture exercises the published behavior lead."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from counterchain.core import CounterChain
from counterchain.demo_app import DEFAULT_DB, MICROSOFT_WEB_EVENTS, detect_text


class DemoWebFixtureTests(unittest.TestCase):
    def test_default_database_is_outside_integrity_checked_code(self) -> None:
        self.assertEqual(DEFAULT_DB.parent.name, "data")
        self.assertEqual(DEFAULT_DB.name, "demo.sqlite")

    def test_web_fixture_creates_cited_lead_without_attribution(self) -> None:
        rows = [json.loads(line) for line in Path(MICROSOFT_WEB_EVENTS).read_text(
            encoding="utf-8").splitlines()]
        self.assertEqual(len(rows), 100)
        self.assertEqual(len({row["path"] for row in rows}), 100)
        self.assertEqual(sum(400 <= row["http_status"] < 500 for row in rows), 50)
        self.assertTrue(all(row["source"] == "synthetic_waf" for row in rows))
        self.assertTrue(all(row["user_agent"] == "SyntheticApprovedCrawler/1.0"
                            for row in rows))
        with tempfile.TemporaryDirectory() as directory:
            chain = CounterChain(Path(directory) / "cases.sqlite")
            self.assertEqual(chain.ingest_events(rows)["accepted"], 100)
            listing = chain.list_incidents()
            self.assertEqual(listing["total"], 1)
            incident = chain.get_incident(listing["incidents"][0]["incident_id"])
            hunt = next(finding for finding in incident["findings"]
                        if finding["rule_id"] == "MSFT_WEB_PATH_4XX_BURST")
            self.assertEqual(len(hunt["evidence_event_ids"]), 100)
            self.assertEqual(hunt["observed_window"]["http_4xx_count"], 50)
            self.assertEqual(hunt["observed_window"]["distinct_path_count"], 100)
            self.assertEqual(incident["ai_adversary_assessment"]["attribution"]["ai_use"],
                             "unproven")
            self.assertEqual(incident["ai_adversary_assessment"]["attribution"]["artex_use"],
                             "unproven")
            display = detect_text(incident)
            self.assertIn("MSFT_WEB_PATH_4XX_BURST", display[:3000])
            self.assertIn("+94 more in case record", display)
            self.assertIn("+97 more source refs in case record", display)
            self.assertIn("This pattern does not prove ARTEX", display)


if __name__ == "__main__":
    unittest.main()
