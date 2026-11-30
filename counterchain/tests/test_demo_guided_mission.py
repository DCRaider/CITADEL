"""The guided demo briefs an LLM and operator from actual cited case reads."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from counterchain.artex_defensive_twin import execute_scenario, load_scenario
from counterchain.core import CounterChain
from counterchain.expert_system import build_expert_assessment
from counterchain.demo_app import (
    GUIDED_PHASES, expert_assessment_text, guided_stage_note, mission_brief_text,
)


class GuidedMissionBriefTests(unittest.TestCase):
    def test_twin_cloud_case_brief_cites_rules_and_keeps_authority_boundary(self) -> None:
        run = execute_scenario(load_scenario())
        with tempfile.TemporaryDirectory() as directory:
            chain = CounterChain(
                Path(directory) / "cases.sqlite", security_domain="local-demo"
            )
            for offset in range(0, len(run["events"]), 100):
                chain.ingest_events(run["events"][offset:offset + 100])
            case = next(
                row for row in chain.list_incidents(limit=100)["incidents"]
                if row["entity"].get("target") == "cloud-twin.demo.invalid"
            )
            brief = mission_brief_text(
                chain.get_incident(case["incident_id"]), chain.get_coverage()
            )
        self.assertIn("FBI_CLOUD_CAPABILITY_SPREAD", brief)
        self.assertIn("MICROSOFT_CLOUD_API_VERSION_RETRY", brief)
        self.assertIn("twin-defensive-twin-demo-001-retry-000", brief)
        self.assertIn("raw_ref=synthetic:twin:", brief)
        self.assertIn("AI use: unproven; ARTEX use: unproven", brief)
        self.assertIn("The model cannot approve or execute containment", brief)
        self.assertIn("A separate verifier must attest recovery", brief)

    def test_each_step_has_a_read_route_and_explicit_decision_boundary(self) -> None:
        self.assertEqual(GUIDED_PHASES,
                         ("Observe", "Protect", "Detect", "Respond", "Recover"))
        for phase in GUIDED_PHASES:
            with self.subTest(phase=phase):
                note = guided_stage_note(phase)
                self.assertIn("LLM reads: counterchain_", note)
                self.assertIn("Decision boundary:", note)
        with self.assertRaises(ValueError):
            guided_stage_note("Execute")

    def test_expert_tab_uses_cited_cloud_case_and_preserves_unknowns(self) -> None:
        run = execute_scenario(load_scenario())
        with tempfile.TemporaryDirectory() as directory:
            chain = CounterChain(
                Path(directory) / "cases.sqlite", security_domain="local-demo"
            )
            for offset in range(0, len(run["events"]), 100):
                chain.ingest_events(run["events"][offset:offset + 100])
            case = next(
                row for row in chain.list_incidents(limit=100)["incidents"]
                if row["entity"].get("target") == "cloud-twin.demo.invalid"
            )
            incident = chain.get_incident(case["incident_id"])
            expert = build_expert_assessment(incident)
            rendered = expert_assessment_text(expert)
            brief = mission_brief_text(incident, chain.get_coverage(), expert)
        self.assertIn("cloud_capability_privilege_secret_progression", rendered)
        self.assertIn("twin-defensive-twin-demo-001-cap-000", rendered)
        self.assertIn("ARTEX_SOURCE_TRACE.md", rendered)
        self.assertIn("e6ec56999175509551a1e43a3ee3b053d0941bd9", rendered)
        self.assertIn("production call site not found", rendered)
        self.assertIn("An approved deployment or administrator", rendered)
        self.assertIn("Observe:", rendered)
        self.assertIn("Recover:", rendered)
        self.assertIn("original ARTEX: unproven", rendered)
        self.assertIn("Expert-system hypotheses", brief)
        self.assertIn("Benign alternative:", brief)


if __name__ == "__main__":
    unittest.main()
