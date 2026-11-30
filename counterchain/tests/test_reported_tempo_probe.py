"""The public-aggregate stress probe remains synthetic and bounded."""

from __future__ import annotations

import unittest

from counterchain.reported_tempo_probe import run_probe


class ReportedTempoProbeTests(unittest.TestCase):
    def test_auth_peak_shape_reports_early_bounded_lead_and_limits(self) -> None:
        result = run_probe(300)
        self.assertTrue(result["result"]["check_passed"])
        self.assertEqual(result["result"]["first_lead_batch"], 1)
        self.assertEqual(result["result"]["witness_event_count"], 5)
        self.assertEqual(result["source_constraint"]["input_status"],
                         "synthetic_derived_from_public_aggregate")
        self.assertIn("does not establish real adversary", " ".join(result["limitations"]))


if __name__ == "__main__":
    unittest.main()
