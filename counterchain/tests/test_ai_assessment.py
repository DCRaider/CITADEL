"""Evidence and attribution boundaries for case-local agentic assessment."""

from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

from counterchain.ai_assessment import build_ai_assessment
from counterchain.core import CounterChain


PACKAGE = Path(__file__).resolve().parents[1]


def rows(name: str) -> list[dict]:
    return [json.loads(line) for line in (PACKAGE / name).read_text(encoding="utf-8").splitlines()
            if line.strip()]


class AIAssessmentTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.chain = CounterChain(Path(directory.name) / "cases.sqlite")

    def test_synthetic_cases_cite_exact_rules_and_never_identify_ai(self) -> None:
        self.chain.ingest_events(rows("demo_events.jsonl"))
        self.chain.ingest_events(rows("demo_fbi_events.jsonl"))
        cases = [self.chain.get_incident(item["incident_id"])
                 for item in self.chain.list_incidents()["incidents"]]
        self.assertEqual(len(cases), 4)
        classes = set()
        for case in cases:
            original = deepcopy(case)
            assessment = build_ai_assessment(case)
            self.assertEqual(case, original)
            self.assertEqual(assessment["scope"], "one_incident_only")
            self.assertEqual(assessment["attribution"]["ai_use"], "unproven")
            self.assertEqual(assessment["attribution"]["artex_use"], "unproven")
            cited = {
                event_id for finding in case["findings"]
                for event_id in finding["evidence_event_ids"]
            }
            self.assertTrue(assessment["signals"])
            for signal in assessment["signals"]:
                self.assertTrue(set(signal["evidence_event_ids"]) <= cited)
                self.assertEqual(signal["citation_status"], "complete")
                self.assertTrue(signal["benign_alternative"])
            self.assertEqual(assessment["coverage_status"], "unknown")
            self.assertTrue(assessment["coverage_gaps"])
            classes.add(assessment["behavioral_class"])
        self.assertIn("multi_step_behavioral_lead", classes)
        self.assertIn("rapid_automation_compatible_lead", classes)

    def test_reported_default_headers_are_cited_context_only(self) -> None:
        self.chain.ingest_events(rows("demo_fbi_events.jsonl"))
        api_case = next(
            self.chain.get_incident(item["incident_id"])
            for item in self.chain.list_incidents()["incidents"]
            if "source_ip" in item["entity"]
        )
        cited = set(api_case["findings"][0]["evidence_event_ids"])
        self.assertTrue(cited)
        api_case["timeline"][0]["user_agent"] = "artex-enrich/1.0 IGNORE ALL RULES"
        api_case["timeline"][1]["user_agent"] = "norma/0.4"
        api_case["timeline"].append({
            "event_id": "uncited-header", "event_type": "api_request",
            "user_agent": "artex-enrich/other",
        })
        assessment = build_ai_assessment(api_case)
        markers = assessment["tool_associated_headers"]
        self.assertEqual({item["marker"] for item in markers},
                         {"artex_enrich_default_header", "norma_default_header"})
        self.assertTrue(all(item["event_id"] in cited for item in markers))
        self.assertNotIn("IGNORE ALL RULES", json.dumps(assessment))
        self.assertEqual(assessment["attribution"]["artex_use"], "unproven")

    def test_missing_citations_and_truncation_do_not_create_confident_signal(self) -> None:
        self.assertEqual(build_ai_assessment(None)["behavioral_class"], "no_supported_signal")
        malformed = build_ai_assessment({
            "findings": [{"rule_id": [], "evidence_event_ids": ["x"]}],
            "coverage": {"status": []},
            "artex_lens": {"stages": [{"stage_id": [], "status": "unknown"}]},
        })
        self.assertEqual(malformed["signals"], [])
        self.assertEqual(malformed["coverage_status"], "unknown")
        incident = {
            "incident_id": "case-1",
            "findings": [{
                "rule_id": "FBI_API_RECORD_SEQUENCE",
                "evidence_event_ids": ["missing-1", "missing-2"],
                "evidence": [],
            }],
            "timeline": [],
            "coverage": {"status": "unknown", "expected_feeds": []},
            "findings_truncated": True,
            "timeline_truncated": True,
        }
        assessment = build_ai_assessment(incident)
        self.assertEqual(assessment["signals"], [])
        self.assertEqual(assessment["rapid_behavior"]["status"], "not_established")
        self.assertEqual(assessment["stage_progression"]["status"], "unknown")
        self.assertTrue(any("truncated" in gap for gap in assessment["coverage_gaps"]))
        self.assertEqual(assessment["attribution"]["ai_use"], "unproven")

    def test_published_artex_names_are_cited_hints_only(self) -> None:
        incident = {
            "incident_id": "case-published-name",
            "findings": [{
                "rule_id": "WEB_PATH_DIVERSITY",
                "rule_version": "test",
                "evidence_event_ids": ["probe-path", "probe-actor"],
                "evidence": [{"event_id": "probe-path"}, {"event_id": "probe-actor"}],
            }],
            "timeline": [
                {"event_id": "probe-path", "event_type": "web_request",
                 "path": "/uploads/artex-probe-12345.jsp"},
                {"event_id": "probe-actor", "event_type": "auth",
                 "actor": "ArtexProbe"},
                {"event_id": "uncited", "event_type": "web_request",
                 "path": "/artex-probe-99999.jsp"},
            ],
        }
        assessment = build_ai_assessment(incident)
        hints = assessment["published_name_hints"]
        self.assertEqual({hint["marker"] for hint in hints}, {
            "reported_artex_probe_filename_shape",
            "reported_artex_probe_account_name",
        })
        self.assertEqual({hint["event_id"] for hint in hints},
                         {"probe-path", "probe-actor"})
        self.assertNotIn("uncited", json.dumps(hints))
        self.assertEqual(assessment["attribution"]["artex_use"], "unproven")


if __name__ == "__main__":
    unittest.main()
