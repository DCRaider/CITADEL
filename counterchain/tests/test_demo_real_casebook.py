"""The demo presents sourced incidents without importing them as case telemetry."""

from __future__ import annotations

import unittest

from counterchain.demo_app import real_casebook_text
from counterchain.real_incidents import get_casebook


class RealCasebookDisplayTests(unittest.TestCase):
    def test_real_incident_detail_keeps_parity_caveat_and_citations(self) -> None:
        summary = get_casebook()
        detail = get_casebook("divd_2026")
        rendered = real_casebook_text(summary, detail)
        self.assertIn("REAL INCIDENT CASEBOOK", rendered)
        self.assertIn("NOT ESTABLISHED", rendered)
        self.assertIn("not imported into the synthetic case database", rendered)
        self.assertIn("divd_2026", rendered)
        self.assertIn("https://", rendered)
        self.assertIn("Evidence gaps:", rendered)

    def test_unavailable_casebook_does_not_claim_detection(self) -> None:
        rendered = real_casebook_text(None)
        self.assertIn("unavailable", rendered)
        self.assertIn("NOT ESTABLISHED", rendered)


if __name__ == "__main__":
    unittest.main()
