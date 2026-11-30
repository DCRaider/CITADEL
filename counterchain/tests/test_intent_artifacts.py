"""Contextual intent markers are case-local, cited leads only."""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import unittest

from counterchain.intent_artifacts import build_intent_artifact_trace


START = datetime(2026, 11, 29, tzinfo=timezone.utc)


def iso(at: datetime) -> str:
    return at.isoformat().replace("+00:00", "Z")


def sample(values: list[tuple[str, str]]) -> dict:
    timeline = []
    evidence = []
    for index, (field, value) in enumerate(values):
        event_id = f"e{index}"
        at = iso(START + timedelta(seconds=index))
        row = {"event_id": event_id, "timestamp": at,
               "event_type": "web_request"}
        row[field] = value
        timeline.append(row)
        evidence.append({"event_id": event_id, "timestamp": at})
    return {
        "incident_id": "cc_case_1",
        "timeline": timeline,
        "findings": [{
            "rule_id": "WEB_PATH_DIVERSITY",
            "evidence_event_ids": [row["event_id"] for row in timeline],
            "evidence": evidence,
        }],
        "timeline_truncated": False, "findings_truncated": False,
    }


class IntentArtifactTraceTests(unittest.TestCase):
    def test_contextual_markers_and_case_local_rising_gaps(self) -> None:
        case = sample([
            ("path", "/tasks/mission-a/i19"),
            ("user_agent", "artex-verify-i23"),
            ("actor", "i31canary"),
        ])
        actual = build_intent_artifact_trace(case)
        self.assertEqual(actual["status"], "contextual_markers_observed")
        self.assertEqual([x["marker"] for x in actual["hits"]],
                         ["i19", "i23", "i31"])
        self.assertEqual([x["anchor_kind"] for x in actual["hits"]],
                         ["task_path", "anchored_prefix", "anchored_suffix"])
        self.assertEqual(actual["sequence"]["status"], "rising_observed_order")
        self.assertEqual(actual["sequence"]["max_intervening_sequence_values"], 7)
        self.assertEqual(actual["evidence_event_ids"], ["e0", "e1", "e2"])
        self.assertTrue(actual["source"].startswith("https://www.wiz.io/"))
        self.assertEqual(actual["attribution"]["artex_use"], "unproven")
        self.assertFalse(actual["cross_case_or_ip_correlation_performed"])

    def test_bare_id_and_query_only_id_are_not_matches(self) -> None:
        actual = build_intent_artifact_trace(sample([
            ("path", "/i123?name=artex-i444"),
            ("actor", "i999"),
            ("target", "ordinary-i88"),
            ("user_agent", "notartex-i42"),
        ]))
        self.assertEqual(actual["hits"], [])
        self.assertEqual(actual["status"], "no_contextual_marker_in_cited_events")

    def test_prefix_suffix_and_task_path_accept_only_bounded_normalized_markers(self) -> None:
        actual = build_intent_artifact_trace(sample([
            ("target", "pentest-i804759"),
            ("session_id", "probe-i7"),
            ("object_id", "canary_probe_i18"),
            ("path", "/safe/tasks/task-2/i0042/notes"),
        ]))
        self.assertEqual([x["marker"] for x in actual["hits"]],
                         ["i804759", "i7", "i18", "i0042"])
        self.assertTrue(all(set(row) == {"marker", "intent_number", "anchor_kind",
                                         "field", "event_id", "observed_at",
                                         "provenance_status"}
                            for row in actual["hits"]))
        self.assertEqual(actual["sequence"]["status"],
                         "non_monotonic_observed_order")

    def test_unreviewed_or_uncited_event_does_not_contribute(self) -> None:
        case = sample([("actor", "artex-i123")])
        case["findings"][0]["rule_id"] = "not_a_reviewed_rule"
        self.assertEqual(build_intent_artifact_trace(case)["hits"], [])
        case = sample([("actor", "artex-i123")])
        case["findings"][0]["evidence"][0]["timestamp"] = iso(START + timedelta(days=1))
        actual = build_intent_artifact_trace(case)
        self.assertEqual(actual["hits"], [])
        self.assertEqual(actual["status"], "partial")
        case = sample([("actor", "artex-i123")])
        case["findings"][0]["evidence_event_ids"] = ["other"]
        self.assertEqual(build_intent_artifact_trace(case)["hits"], [])

    def test_duplicate_and_same_timestamp_ids_do_not_make_a_pacing_claim(self) -> None:
        case = sample([
            ("actor", "artex-i20"),
            ("target", "artex-i20"),
            ("user_agent", "artex-i22"),
            ("path", "/artex-i23"),
        ])
        actual = build_intent_artifact_trace(case)
        self.assertEqual(actual["sequence"]["status"], "rising_observed_order")
        self.assertEqual(actual["sequence"]["repeated_sighting_count"], 1)
        tied = deepcopy(case)
        tied["timeline"][3]["timestamp"] = tied["timeline"][2]["timestamp"]
        tied["findings"][0]["evidence"][3]["timestamp"] = tied["timeline"][3]["timestamp"]
        self.assertEqual(build_intent_artifact_trace(tied)["sequence"]["status"],
                         "unavailable_same_timestamp")

    def test_truncation_preserves_hits_but_disables_sequence(self) -> None:
        case = sample([
            ("actor", "artex-i20"), ("actor", "artex-i22"),
            ("actor", "artex-i26"),
        ])
        case["timeline_truncated"] = True
        actual = build_intent_artifact_trace(case)
        self.assertEqual(len(actual["hits"]), 3)
        self.assertEqual(actual["status"], "partial")
        self.assertEqual(actual["sequence"]["status"],
                         "unavailable_partial_citations")

    def test_oversize_field_and_mixed_numeric_formats_disable_pacing(self) -> None:
        long = sample([("actor", "artex-i12" + "x" * 600)])
        actual = build_intent_artifact_trace(long)
        self.assertEqual(actual["status"], "partial")
        self.assertEqual(actual["citation_status"], "field_limit_exceeded")
        self.assertEqual(actual["oversize_fields_skipped"], 1)
        mixed = sample([
            ("actor", "artex-i001"),
            ("actor", "artex-i1"),
            ("actor", "artex-i2"),
            ("actor", "artex-i3"),
        ])
        trace = build_intent_artifact_trace(mixed)
        self.assertEqual(trace["sequence"]["status"],
                         "unavailable_mixed_marker_formats")
        self.assertEqual(trace["sequence"]["first_observed_marker"], "i001")
        self.assertEqual(trace["source_published_on"], "2026-11-25")
        self.assertEqual(trace["source_integrity"],
                         "mutable_web_article_not_pinned_snapshot")

    def test_duplicate_cited_id_is_excluded_as_ambiguous(self) -> None:
        case = sample([("actor", "artex-i123")])
        case["timeline"].append({
            "event_id": "e0", "timestamp": iso(START + timedelta(seconds=1)),
            "event_type": "web_request", "actor": "artex-i999",
        })
        actual = build_intent_artifact_trace(case)
        self.assertEqual(actual["hits"], [])
        self.assertEqual(actual["status"], "partial")
        case = sample([("actor", "artex-i123")])
        case["findings"][0]["evidence"].append({
            "event_id": "e0", "timestamp": iso(START + timedelta(seconds=1)),
        })
        actual = build_intent_artifact_trace(case)
        self.assertEqual(actual["hits"], [])
        self.assertEqual(actual["status"], "partial")


if __name__ == "__main__":
    unittest.main()
