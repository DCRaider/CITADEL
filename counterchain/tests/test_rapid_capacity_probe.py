"""Smoke check for the bounded, offline Rapid Guard capacity CLI."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
import unittest

from counterchain.rapid_capacity_probe import main


class RapidCapacityProbeTests(unittest.TestCase):
    def test_thousand_synthetic_events_emit_json_and_first_batch_lead(self) -> None:
        output = io.StringIO()
        with redirect_stdout(output):
            exit_code = main(["--events", "1000"])
        result = json.loads(output.getvalue())
        self.assertEqual(exit_code, 0)
        self.assertEqual(result["probe"], "counterchain-rapid-guard-offline-capacity")
        self.assertEqual(result["parameters"]["synthetic_events"], 1_000)
        self.assertEqual(result["parameters"]["batch_size"], 100)
        self.assertEqual(result["parameters"]["batch_count"], 10)
        self.assertEqual(result["result"]["accepted_events"], 1_000)
        self.assertEqual(result["result"]["first_lead_batch"], 1)
        self.assertEqual(result["result"]["final_lead_count"], 1)
        self.assertEqual(result["result"]["pending_repair_keys"], 0)
        self.assertEqual(result["result"]["bounded_cited_event_count"], 100)
        self.assertEqual(result["result"]["trigger_rule"],
                         "MSFT_WEB_PATH_4XX_BURST")
        self.assertTrue(result["result"]["check_passed"])
        self.assertGreaterEqual(result["latency_seconds"]["first_lead_elapsed"], 0)
        self.assertGreaterEqual(result["latency_seconds"]["p95_batch_nearest_rank"], 0)
        self.assertTrue(any("no TLS" in item for item in result["limitations"]))


if __name__ == "__main__":
    unittest.main()
