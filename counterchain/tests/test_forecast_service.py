"""Database cohort selection never feeds a target case its future."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from counterchain.core import CounterChain, CounterChainError


PACKAGE = Path(__file__).resolve().parents[1]


class ForecastServiceTests(unittest.TestCase):
    def test_strict_earlier_same_domain_cohort_and_synthetic_marker(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            chain = CounterChain(Path(directory) / "cases.sqlite",
                                 security_domain="cohort-test")
            for name in ("demo_events.jsonl", "demo_microsoft_web_events.jsonl"):
                rows = [json.loads(line) for line in
                        (PACKAGE / name).read_text().splitlines()]
                for offset in range(0, len(rows), 100):
                    chain.ingest_events(rows[offset:offset + 100])
            listing = chain.list_incidents(limit=100)["incidents"]
            self.assertEqual(len(listing), 3)
            newest = listing[0]["incident_id"]
            oldest = listing[-1]["incident_id"]

            def projection(case: dict, references: list[dict]) -> dict:
                return {"incident_id": case["incident_id"],
                        "reference_ids": [row["incident_id"] for row in references]}

            with patch("counterchain.core.build_behavior_forecast",
                       side_effect=projection):
                result = chain.get_behavior_forecast(newest)
                self.assertEqual(set(result["reference_ids"]),
                                 {row["incident_id"] for row in listing[1:]})
                self.assertEqual(result["local_reference_case_limit"], 48)
                self.assertEqual(result["local_reference_policy"],
                                 "same_domain_cases_completed_before_target_start")
                self.assertEqual(chain.get_behavior_forecast(oldest)["reference_ids"], [])
                self.assertEqual(chain.get_behavior_forecast(newest,
                    include_local_references=False)["reference_ids"], [])
                with chain._connect(write=True) as connection:
                    connection.execute(
                        "INSERT OR REPLACE INTO metadata(key,value) VALUES(?,?)",
                        ("citadel_corpus_mode", "synthetic_demo"),
                    )
                synthetic = chain.get_behavior_forecast(newest)
                self.assertEqual(synthetic["reference_ids"], [])
                self.assertEqual(synthetic["local_reference_policy"],
                                 "synthetic_console_references_excluded")
            with self.assertRaises(CounterChainError):
                chain.get_behavior_forecast(newest, include_local_references="no")

    def test_reference_updated_after_candidate_query_is_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            chain = CounterChain(Path(directory) / "cases.sqlite",
                                 security_domain="cohort-race")
            rows = [json.loads(line) for line in
                    (PACKAGE / "demo_events.jsonl").read_text().splitlines()]
            chain.ingest_events(rows)
            listing = chain.list_incidents(limit=100)["incidents"]
            self.assertGreaterEqual(len(listing), 2)
            newest = listing[0]["incident_id"]
            target_start = chain.get_incident(newest)["first_seen"]
            original_read = chain.get_incident

            def changed_after_query(incident_id: str) -> dict:
                snapshot = original_read(incident_id)
                if incident_id != newest:
                    snapshot["last_seen"] = target_start
                return snapshot

            with (patch.object(chain, "get_incident", side_effect=changed_after_query),
                  patch("counterchain.core.build_behavior_forecast",
                        side_effect=lambda case, references: {
                            "reference_ids": [item["incident_id"] for item in references],
                        })):
                self.assertEqual(chain.get_behavior_forecast(newest)["reference_ids"], [])


if __name__ == "__main__":
    unittest.main()
