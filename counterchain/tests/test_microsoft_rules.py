"""Focused evidence and non-attribution checks for the Microsoft retry lead."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import unittest

from counterchain.detector import RULE_VERSION, _parse_event
from counterchain.microsoft_rules import RULE_ID, detect_microsoft
from counterchain.schema import normalize_event


START = datetime(2026, 11, 28, 17, 0, tzinfo=timezone.utc)
FIXTURE = Path(__file__).resolve().parents[1] / "demo_microsoft_events.jsonl"


def stamp(seconds: float) -> str:
    return (START + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def cloud(event_id: str, seconds: float, *, status: int, version: str,
          **changes: object) -> dict:
    row: dict = {
        "event_id": event_id, "timestamp": stamp(seconds),
        "event_type": "cloud_api", "actor": "app/observer",
        "target": "resource/sql/firewall-rules", "action": "FirewallRulesRead",
        "source": "azure_activity", "outcome": "failure" if status >= 400 else "success",
        "http_status": status, "api_version": version,
        "raw_ref": f"audit:{event_id}", "source_record_sha256": "a" * 64,
    }
    row.update(changes)
    return row


def parsed(rows: list[dict]) -> list:
    return [_parse_event(row, index) for index, row in enumerate(rows, 1)]


class MicrosoftRuleTests(unittest.TestCase):
    def test_synthetic_fixture_has_two_cited_events_without_attribution(self) -> None:
        rows = [json.loads(line) for line in FIXTURE.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(rows), 2)
        self.assertEqual(normalize_event(rows[0])["api_version"], "2020-01-01")
        self.assertEqual(normalize_event(rows[1])["http_status"], 200)
        finding, = detect_microsoft(parsed(rows))
        self.assertEqual(finding["rule_id"], RULE_ID)
        self.assertEqual(finding["rule_version"], RULE_VERSION)
        self.assertEqual(finding["evidence_event_ids"], ["ms-arm-400", "ms-arm-200"])
        self.assertEqual([item["raw_ref"] for item in finding["evidence"]],
                         ["synthetic:ms-arm-400", "synthetic:ms-arm-200"])
        self.assertIn("does not establish AI or ARTEX", finding["caveat"])

    def test_exact_match_and_deterministic_input_order(self) -> None:
        rows = [cloud("fail", 0, status=400, version="old"),
                cloud("success", 28, status=200, version="new")]
        first, = detect_microsoft(parsed(rows))
        reverse, = detect_microsoft(parsed(list(reversed(rows))))
        self.assertEqual(first, reverse)
        self.assertEqual(first["evidence_event_ids"], ["fail", "success"])
        self.assertEqual(first["entities"], {
            "actor": "app/observer", "target": "resource/sql/firewall-rules",
            "action": "FirewallRulesRead", "source": "azure_activity",
        })
        self.assertEqual(first["evidence"][0]["source_record_sha256"], "a" * 64)

    def test_all_four_join_keys_and_nonblank_source_required(self) -> None:
        failure = cloud("fail", 0, status=400, version="old")
        changes = (
            {"actor": "app/other"}, {"target": "resource/other"},
            {"action": "OtherRead"}, {"source": "other_audit"},
            {"source": ""},
        )
        for change in changes:
            with self.subTest(change=change):
                success = cloud("success", 28, status=200, version="new", **change)
                self.assertEqual(detect_microsoft(parsed([failure, success])), [])

    def test_explicit_status_outcome_and_changed_versions_required(self) -> None:
        failure = cloud("fail", 0, status=400, version="old")
        success = cloud("success", 28, status=200, version="new")
        cases = (
            [cloud("fail", 0, status=400, version="old", http_status=None), success],
            [failure, cloud("success", 28, status=200, version="new", http_status=None)],
            [cloud("fail", 0, status=401, version="old"), success],
            [failure, cloud("success", 28, status=201, version="new")],
            [failure, cloud("success", 28, status=200, version="old")],
            [failure, cloud("success", 28, status=200, version="")],
            [cloud("fail", 0, status=400, version=""), success],
            [failure, cloud("success", 28, status=200, version="new",
                            event_type="sensitive_action", api_version="",
                            http_status=None)],
        )
        for rows in cases:
            with self.subTest(rows=rows):
                self.assertEqual(detect_microsoft(parsed(rows)), [])

    def test_strict_order_and_inclusive_120_second_boundary(self) -> None:
        failure = cloud("fail", 0, status=400, version="old")
        self.assertEqual(len(detect_microsoft(parsed([
            failure, cloud("success", 120, status=200, version="new")
        ]))), 1)
        for seconds in (0, 120.001):
            with self.subTest(seconds=seconds):
                self.assertEqual(detect_microsoft(parsed([
                    failure, cloud("success", seconds, status=200, version="new")
                ])), [])
        self.assertEqual(detect_microsoft(parsed([
            cloud("success", 0, status=200, version="new"),
            cloud("fail", 28, status=400, version="old"),
        ])), [])

    def test_one_witness_per_key_and_exact_different_version_predecessor(self) -> None:
        rows = [
            cloud("old-fail", 0, status=400, version="old"),
            cloud("new-fail", 10, status=400, version="new"),
            cloud("first-success", 20, status=200, version="new"),
            cloud("later-fail", 30, status=400, version="old"),
            cloud("later-success", 40, status=200, version="new"),
        ]
        findings = detect_microsoft(parsed(rows))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["evidence_event_ids"], ["old-fail", "first-success"])


if __name__ == "__main__":
    unittest.main()
