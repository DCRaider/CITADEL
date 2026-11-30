"""The model's first case read stays small and keeps citation boundaries."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from counterchain.core import CounterChain
from counterchain.model_case_brief import (
    MAX_BRIEF_BYTES, build_model_case_brief,
)


PACKAGE = Path(__file__).resolve().parents[1]


class ModelCaseBriefTests(unittest.TestCase):
    def test_real_case_brief_is_bounded_and_cited(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            chain = CounterChain(Path(directory) / "cases.sqlite")
            events = [
                json.loads(line) for line in
                (PACKAGE / "demo_fbi_events.jsonl").read_text().splitlines()
            ]
            chain.ingest_events(events)
            case_id = chain.list_incidents()["incidents"][0]["incident_id"]
            full_case = chain.get_incident(case_id)
            brief = chain.get_model_case_brief(case_id)
            original_ids = {
                event_id for finding in full_case["findings"]
                for event_id in finding["evidence_event_ids"]
            }
            self.assertEqual(brief["incident_id"], case_id)
            self.assertEqual(brief["security_domain"], "local-demo")
            self.assertLessEqual(
                len(json.dumps(brief, ensure_ascii=False).encode("utf-8")),
                MAX_BRIEF_BYTES,
            )
            self.assertTrue(set(brief["evidence_event_ids"]) <= original_ids)
            self.assertEqual(brief["assessment"]["ai_use"], "unproven")
            self.assertEqual(brief["assessment"]["artex_use"], "unproven")
            self.assertNotIn("timeline", brief)
            self.assertNotIn("raw_ref", json.dumps(brief))
            self.assertIn("counterchain_get_expert_assessment",
                          brief["next_read_tools"])

    def test_dense_case_marks_omitted_findings_and_citations(self) -> None:
        case = {
            "incident_id": "case-1", "security_domain": "test-domain",
            "status": "open", "active": True, "review_priority": "medium",
            "first_seen": "2026-11-28T00:00:00Z",
            "last_seen": "2026-11-28T00:01:00Z",
            "entity": {"target": "test-asset"},
            "findings": [
                {
                    "rule_id": "FBI_API_RECORD_SEQUENCE", "rule_version": "test",
                    "review_priority": "medium",
                    "evidence_event_ids": [f"event-{i}-{j}" for j in range(20)],
                }
                for i in range(20)
            ],
            "findings_truncated": False,
            "ai_adversary_assessment": {
                "attribution": {"ai_use": "unproven", "artex_use": "unproven"},
            },
            "coverage": {"status": "unknown"},
        }
        brief = build_model_case_brief(case)
        self.assertTrue(brief["findings_truncated"])
        self.assertTrue(brief["evidence_ids_truncated"])
        self.assertEqual(len(brief["findings"]), 12)
        self.assertTrue(all(
            row["evidence_ids_truncated"] and len(row["evidence_event_ids"]) == 6
            for row in brief["findings"]
        ))
        self.assertLessEqual(
            len(json.dumps(brief, ensure_ascii=False).encode("utf-8")),
            MAX_BRIEF_BYTES,
        )


if __name__ == "__main__":
    unittest.main()
