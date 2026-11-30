"""Read-only sharded case view retains ownership and uncertainty boundaries."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from counterchain.core import CounterChain
from counterchain.enterprise.read_router import ReadRouterError, ShardedReadRouter


def _web_burst(prefix: str, target: str, start: datetime) -> list[dict]:
    return [
        {
            "event_id": f"{prefix}-{number}",
            "timestamp": (start + timedelta(seconds=number)).isoformat(),
            "event_type": "web_request", "target": target,
            "source_ip": "192.0.2.60", "path": f"/path/{number % 8}",
            "source": "synthetic-web", "source_index": "web",
            "source_type": "access",
        }
        for number in range(10)
    ]


class ShardedReadRouterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.paths = (root / "a.sqlite", root / "b.sqlite")
        start = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)
        for path, prefix, target, at in (
            (self.paths[0], "a", "a.demo.invalid", start),
            (self.paths[1], "b", "b.demo.invalid", start + timedelta(hours=1)),
        ):
            writer = CounterChain(path, security_domain="enterprise-test")
            self.assertEqual(writer.ingest_events(_web_burst(prefix, target, at))["accepted"], 10)
        self.a = CounterChain(self.paths[0], security_domain="enterprise-test", read_only=True)
        self.b = CounterChain(self.paths[1], security_domain="enterprise-test", read_only=True)
        self.router = ShardedReadRouter(
            {"a": self.a, "b": self.b}, security_domain="enterprise-test"
        )
        self.a_id = self.a.list_incidents()["incidents"][0]["incident_id"]
        self.b_id = self.b.list_incidents()["incidents"][0]["incident_id"]

    def test_list_merges_orders_and_marks_best_effort_pagination(self) -> None:
        first = self.router.list_incidents(limit=1)
        second = self.router.list_incidents(offset=1, limit=1)
        self.assertEqual(first["total"], 2)
        self.assertEqual(first["incidents"][0]["incident_id"], self.b_id)
        self.assertEqual(first["incidents"][0]["shard_id"], "b")
        self.assertEqual(first["next_offset"], 1)
        self.assertEqual(second["incidents"][0]["incident_id"], self.a_id)
        self.assertIsNone(second["next_offset"])
        self.assertFalse(first["partial"])
        self.assertEqual(first["pagination_consistency"],
                         "best_effort_no_cross_shard_snapshot")

    def test_case_reads_remain_cited_and_forecast_has_no_local_statistics(self) -> None:
        case = self.router.dispatch("counterchain_get_incident",
                                    {"incident_id": self.a_id})
        self.assertEqual(case["incident_id"], self.a_id)
        self.assertEqual(case["security_domain"], "enterprise-test")
        brief = self.router.get_model_case_brief(self.a_id)
        self.assertEqual(brief["incident_id"], self.a_id)
        cited = case["findings"][0]["evidence_event_ids"][0]
        evidence = self.router.get_evidence(self.a_id, [cited])
        self.assertEqual(evidence["events"][0]["event_id"], cited)
        with self.assertRaisesRegex(Exception, "not cited"):
            self.router.get_evidence(self.b_id, [cited])
        forecast = self.router.get_behavior_forecast(self.a_id)
        self.assertEqual(forecast["cross_shard_reference_status"], "unavailable")
        self.assertEqual(forecast["conditional_next_stage_estimates"], [])
        self.assertEqual(forecast["reference_summary"]["cases_examined"], 0)

    def test_coverage_aggregates_counts_but_never_claims_feed_health(self) -> None:
        coverage = self.router.get_coverage()
        self.assertEqual(coverage["status"], "unknown")
        self.assertEqual(coverage["events_total"], 20)
        self.assertEqual(coverage["event_type_counts"]["web_request"], 20)
        self.assertEqual(coverage["source_counts"]["synthetic-web"], 20)
        self.assertEqual(coverage["expected_feed_scope"],
                         "per_shard_unverified_not_merged")
        self.assertEqual(len(coverage["shards"]), 2)

    def test_coverage_caps_source_labels_without_losing_total(self) -> None:
        fabricated = self.a.get_coverage()
        fabricated["events_total"] = 300
        fabricated["event_type_counts"] = {"web_request": 300}
        fabricated["source_counts"] = {f"feed-{number:03d}": 1
                                       for number in range(300)}
        with patch.object(self.a, "get_coverage", return_value=fabricated):
            coverage = self.router.get_coverage()
        self.assertEqual(coverage["events_total"], 310)
        self.assertEqual(len(coverage["source_counts"]), 256)
        self.assertTrue(coverage["source_counts_truncated"])
        self.assertIn("feed-000", coverage["source_counts"])
        self.assertNotIn("feed-299", coverage["source_counts"])

    def test_partial_list_and_coverage_are_explicit(self) -> None:
        with patch.object(self.b, "list_incidents", side_effect=RuntimeError("offline")):
            result = self.router.list_incidents()
        self.assertTrue(result["partial"])
        self.assertIsNone(result["total"])
        self.assertIsNone(result["next_offset"])
        self.assertEqual(result["failed_shards"], ["b"])
        self.assertEqual(result["visible_shard_total"], 1)
        with patch.object(self.b, "get_coverage", side_effect=RuntimeError("offline")):
            coverage = self.router.get_coverage()
        self.assertTrue(coverage["partial"])
        self.assertIsNone(coverage["events_total"])
        self.assertEqual(coverage["visible_shard_events_total"], 10)
        self.assertEqual(coverage["failed_shards"], ["b"])

    def test_case_resolution_fails_closed_on_shard_failure_or_duplicate(self) -> None:
        with patch.object(self.b, "get_incident", side_effect=RuntimeError("offline")):
            with self.assertRaises(ReadRouterError) as failure:
                self.router.get_incident(self.a_id)
        self.assertEqual(failure.exception.code, "unavailable")
        duplicate = self.a.get_incident(self.a_id)
        with patch.object(self.b, "get_incident", return_value=duplicate):
            with self.assertRaises(ReadRouterError) as ambiguous:
                self.router.get_incident(self.a_id)
        self.assertEqual(ambiguous.exception.code, "ambiguous_case")
        with self.assertRaises(ReadRouterError) as missing:
            self.router.get_incident("cc_absent")
        self.assertEqual(missing.exception.code, "not_found")

    def test_constructor_and_dispatch_reject_unsafe_scope(self) -> None:
        with self.assertRaises(ReadRouterError):
            ShardedReadRouter({"writer": CounterChain(
                self.paths[0], security_domain="enterprise-test"
            )}, security_domain="enterprise-test")
        with self.assertRaises(ReadRouterError):
            ShardedReadRouter({"a": self.a, "copy": CounterChain(
                self.paths[0], security_domain="enterprise-test", read_only=True
            )}, security_domain="enterprise-test")
        hardlink = self.paths[0].with_name("same-inode.sqlite")
        os.link(self.paths[0], hardlink)
        with self.assertRaises(ReadRouterError):
            ShardedReadRouter({"a": self.a, "hardlink": CounterChain(
                hardlink, security_domain="enterprise-test", read_only=True
            )}, security_domain="enterprise-test")
        with self.assertRaises(ReadRouterError):
            ShardedReadRouter({"a": self.a}, security_domain="another-domain")
        with self.assertRaises(ReadRouterError):
            self.router.list_incidents(offset=1_001)
        with self.assertRaises(ReadRouterError):
            self.router.dispatch("counterchain_get_defense_playbook", {})
        with self.assertRaises(ReadRouterError):
            self.router.dispatch("counterchain_get_evidence", {
                "incident_id": self.a_id, "event_ids": [],
            })


if __name__ == "__main__":
    unittest.main()
