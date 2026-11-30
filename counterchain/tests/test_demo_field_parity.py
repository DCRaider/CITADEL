"""The GUI keeps captured data separate from synthetic cases and attribution."""

from __future__ import annotations

import unittest
from pathlib import Path
from queue import Queue
from unittest.mock import patch

from counterchain.demo_app import CounterChainDemo, field_parity_text


class FieldParityDisplayTests(unittest.TestCase):
    def test_empty_view_does_not_invent_real_art_ex_parity(self) -> None:
        rendered = field_parity_text()
        self.assertIn("NO VERIFIED ARTEX CAPTURE OR FIELD PARITY MEASUREMENT", rendered)
        self.assertIn("No captured activity has been imported", rendered)
        self.assertIn("independently", rendered)

    def test_report_shows_misses_and_claim_provenance_without_verdict(self) -> None:
        report = {
            "security_domain": "field-exercise",
            "capture": {
                "capture_id": "capture-one",
                "manifest_sha256": "a" * 64,
                "telemetry_sha256": "b" * 64,
                "provenance_status": "digest_pinned_operator_claim",
                "collection": {"source_system": "operator-export",
                               "clock_basis": "none"},
            },
            "metrics": {
                "rapid": {"lead_count": 1, "p95_batch_seconds": 0.01},
                "case_engine": {"status": "not_run"},
                "capture_timing": {"status": "unavailable"},
            },
            "labels": [{
                "label_id": "candidate-one", "expected_rule_ids": ["RULE_A"],
                "missed_rule_ids": ["RULE_A"],
            }],
            "parity": {"status": "not_established", "miss_count": 1},
            "limitations": ["No independently authenticated ARTEX execution record."],
            "report_sha256": "c" * 64,
        }
        rendered = field_parity_text(report)
        self.assertIn("not_established", rendered)
        self.assertIn("digest_pinned_operator_claim", rendered)
        self.assertIn("operator-export", rendered)
        self.assertIn("missed_rule_ids", rendered)
        self.assertIn("RULE_A", rendered)
        self.assertIn("p95_batch_seconds", rendered)
        self.assertIn("source-to-collector lag only", rendered)
        self.assertIn("deployed defender commit and audit", rendered)
        self.assertIn("Real adversary speed parity is not established", rendered)
        self.assertNotIn("Status: verified", rendered)

    def test_report_view_is_bounded(self) -> None:
        report = {
            "parity": {"status": "not_established"},
            "labels": [{"operator_note": "x" * 200_000}],
        }
        rendered = field_parity_text(report)
        self.assertLess(len(rendered), 85_000)
        self.assertIn("[section truncated for display]", rendered)

    def test_background_action_passes_pinned_manifest_scope_to_evaluator(self) -> None:
        # This worker has no Tk operations, so its tool boundary can be tested
        # without a display or a live capture file.
        app = object.__new__(CounterChainDemo)
        app._field_results = Queue()
        report = {"parity": {"status": "not_established"}}
        with patch("counterchain.field_parity.evaluate_manifest",
                   return_value=report) as evaluate:
            app._evaluate_field_capture(Path("/private/capture.json"), "a" * 64,
                                        "exercise-domain")
        evaluate.assert_called_once_with(
            Path("/private/capture.json"),
            expected_security_domain="exercise-domain",
            expected_manifest_sha256="a" * 64,
        )
        self.assertEqual(app._field_results.get_nowait(), ("ok", report))


if __name__ == "__main__":
    unittest.main()
