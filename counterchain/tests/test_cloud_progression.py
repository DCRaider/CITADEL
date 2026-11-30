"""Behavioral cloud progression tests with benign and join-boundary controls."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from counterchain.ai_assessment import build_ai_assessment
from counterchain.core import CounterChain
from counterchain.detector import RULE_VERSION, _parse_event
import counterchain.extra_rules as extra_rules
from counterchain.extra_rules import detect_extra


RULE = "CLOUD_CAPABILITY_PRIVILEGE_SECRET_SEQUENCE"
PRIVILEGE_RULE = "PRIVILEGE_CHANGE_THEN_DISCOVERY"
START = datetime(2026, 11, 28, 21, tzinfo=timezone.utc)


def _time(seconds: float) -> str:
    return (START + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def _rows() -> list[dict]:
    common = {
        "target": "audit.example.invalid", "actor": "operator-1",
        "source": "approved_cloud_collector", "source_index": "cloud-operations",
    }
    capabilities = (
        ("dry_run", "DryRunInstances", "failure"),
        ("arm_validate", "Microsoft.Resources/deployments/validate/action", "success"),
        ("blob_test_write", "PutBlob", "success"),
        ("kudu_check", "KuduCheck", "failure"),
    )
    rows = [{
        **common, "event_id": f"cap-{number}", "timestamp": _time(number),
        "event_type": "cloud_capability_check", "check_kind": kind,
        "action": action, "outcome": outcome,
        "source_type": "control_audit",
        **({"object_id": "probe/check"} if kind == "blob_test_write" else {}),
    } for number, (kind, action, outcome) in enumerate(capabilities)]
    rows.extend(({
        **common, "event_id": "change", "timestamp": _time(20),
        "event_type": "sensitive_action", "action": "CreateAccessKey",
        "outcome": "success", "source_type": "control_audit",
    }, {
        **common, "event_id": "read", "timestamp": _time(25),
        "event_type": "cloud_api", "action": "GetSecretValue",
        "outcome": "success", "source_type": "data_audit",
    }))
    return rows


def _findings(rows: list[dict]) -> list[dict]:
    parsed = [_parse_event(row, number) for number, row in enumerate(rows, 1)]
    return [finding for finding in detect_extra(parsed)
            if finding["rule_id"] == RULE]


def _privilege_findings(rows: list[dict]) -> list[dict]:
    parsed = [_parse_event(row, number) for number, row in enumerate(rows, 1)]
    return [finding for finding in detect_extra(parsed)
            if finding["rule_id"] == PRIVILEGE_RULE]


class CloudProgressionTests(unittest.TestCase):
    def test_cited_sequence_across_control_and_data_audit(self) -> None:
        rows = _rows()
        finding, = _findings(list(reversed(rows)))
        self.assertEqual(finding["rule_version"], RULE_VERSION)
        self.assertEqual(finding["review_priority"], "high")
        self.assertEqual(finding["evidence_event_ids"],
                         ["cap-0", "cap-1", "cap-2", "cap-3", "change", "read"])
        self.assertEqual(finding["entities"], {
            "actor": "operator-1", "target": "audit.example.invalid",
            "source": "approved_cloud_collector", "source_index": "cloud-operations",
        })
        self.assertIn("does not establish ARTEX, AI use", finding["caveat"])
        self.assertEqual({item["source_type"] for item in finding["evidence"]},
                         {"control_audit", "data_audit"})

    def test_identical_authorized_workflow_is_indistinguishable(self) -> None:
        suspect = _findings(_rows())
        approved = _findings(_rows())  # Approval exists outside these audit records.
        self.assertEqual(suspect, approved)

    def test_missing_stage_window_status_and_mapping_do_not_match(self) -> None:
        base = _rows()
        variants = {
            "three_checks": base[:3] + base[4:],
            "unsupported_operation": [
                {**row, "action": "LooksLikeDryRun"} if row["event_id"] == "cap-0" else row
                for row in base
            ],
            "wide_check_window": [
                {**row, "timestamp": _time(124)} if row["event_id"] == "cap-3" else row
                for row in base
            ],
            "late_change": [
                {**row, "timestamp": _time(1804)} if row["event_id"] == "change" else
                {**row, "timestamp": _time(1805)} if row["event_id"] == "read" else row
                for row in base
            ],
            "late_read": [
                {**row, "timestamp": _time(921)} if row["event_id"] == "read" else row
                for row in base
            ],
            "same_time_read": [
                {**row, "timestamp": _time(20)} if row["event_id"] == "read" else row
                for row in base
            ],
            "failed_change": [
                {**row, "outcome": "failure"} if row["event_id"] == "change" else row
                for row in base
            ],
            "failed_read": [
                {**row, "outcome": "failure"} if row["event_id"] == "read" else row
                for row in base
            ],
            "non_secret_parameter": [
                {**row, "action": "GetParameter"} if row["event_id"] == "read" else row
                for row in base
            ],
        }
        for name, rows in variants.items():
            with self.subTest(name=name):
                self.assertEqual(_findings(rows), [])

    def test_source_index_actor_and_target_splits_do_not_join(self) -> None:
        base = _rows()
        for field, value in (
            ("source", "separate_collector"),
            ("source_index", "other_index"),
            ("actor", "operator-2"),
            ("target", "other.example.invalid"),
        ):
            changed = [{**row, field: value} if row["event_id"] in {"change", "read"}
                       else row for row in base]
            with self.subTest(field=field):
                self.assertEqual(_findings(changed), [])
        for field in ("source", "source_index"):
            changed = [{**row, field: ""} for row in base]
            with self.subTest(missing=field):
                self.assertEqual(_findings(changed), [])

    def test_expired_check_heads_select_current_earliest_witness(self) -> None:
        rows = _rows()[:4]
        rows.extend({
            **row, "event_id": f"current-{index}", "timestamp": _time(121 + index),
        } for index, row in enumerate(rows[:4]))
        rows.extend(({
            **_rows()[4], "timestamp": _time(125),
        }, {
            **_rows()[5], "timestamp": _time(126),
        }))
        finding, = _findings(list(reversed(rows)))
        self.assertEqual(
            finding["evidence_event_ids"],
            ["current-0", "current-1", "current-2", "current-3", "change", "read"],
        )

    def test_interleaved_hot_checks_use_fixed_size_witness_index(self) -> None:
        common = {
            "target": "hot.audit.invalid", "actor": "operator-1",
            "source": "approved_cloud_collector", "source_index": "cloud-operations",
        }
        kinds = (
            ("dry_run", "DryRunInstances"),
            ("arm_validate", "Microsoft.Resources/deployments/validate/action"),
            ("blob_test_write", "PutBlob"),
            ("kudu_check", "KuduCheck"),
        )

        def check(number: int, seconds: float) -> dict:
            kind, action = kinds[number % len(kinds)]
            return {
                **common, "event_id": f"check-{number}", "timestamp": _time(seconds),
                "event_type": "cloud_capability_check", "check_kind": kind,
                "action": action, "outcome": "success",
                **({"object_id": "probe/check"} if kind == "blob_test_write" else {}),
            }

        rows = [check(number, number * 0.024) for number in range(5_000)]
        for number in range(2_500):
            seconds = 120 + number * 0.024
            rows.append(check(5_000 + number, seconds))
            rows.append({
                **common, "event_id": f"change-{number}",
                "timestamp": _time(seconds + 0.001),
                "event_type": "sensitive_action", "action": "CreateAccessKey",
                "outcome": "success",
            })
        parsed = [_parse_event(row, index) for index, row in enumerate(rows, 1)]
        observed_sizes: list[int] = []
        original = extra_rules._capability_witness

        def trace(pair_events):
            observed_sizes.append(len(pair_events))
            return original(pair_events)

        with patch.object(extra_rules, "_capability_witness", side_effect=trace):
            self.assertEqual(detect_extra(parsed), [])
        self.assertEqual(len(observed_sizes), 2_500)
        self.assertLessEqual(max(observed_sizes), sum(map(len, extra_rules.CAPABILITY_ACTIONS_BY_KIND.values())))

    def test_dense_privilege_changes_aggregate_all_first_read_pairs(self) -> None:
        common = {
            "target": "dense.audit.invalid", "actor": "operator-1",
            "source": "approved_cloud_collector", "source_index": "cloud-operations",
        }
        rows = [{
            **common, "event_id": f"change-{number}",
            "timestamp": _time(number / 1_000),
            "event_type": "sensitive_action", "action": "CreateAccessKey",
            "outcome": "success",
        } for number in range(50_000)]
        rows.append({
            **common, "event_id": "shared-read", "timestamp": _time(60),
            "event_type": "cloud_api", "action": "GetSecretValue",
            "outcome": "success",
        })
        findings = _privilege_findings(rows)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["evidence_event_ids"],
                         ["change-0", "shared-read", "change-49999"])
        followups = finding["observed_followups"]
        self.assertEqual(followups["matched_privilege_first_read_pairs"], 50_000)
        self.assertEqual(followups["cited_pair_count"], 2)
        self.assertEqual(followups["pairs_omitted_from_witness"], 49_998)
        self.assertTrue(followups["pair_witness_is_subset"])
        self.assertEqual(followups["first_pair"], {
            "privilege_event_id": "change-0", "read_event_id": "shared-read",
        })
        self.assertEqual(followups["last_pair"], {
            "privilege_event_id": "change-49999", "read_event_id": "shared-read",
        })

    def test_privilege_read_episode_gap_and_timestamp_tie(self) -> None:
        common = {
            "target": "episode.audit.invalid", "actor": "operator-1",
            "source": "approved_cloud_collector", "source_index": "cloud-operations",
        }
        rows = [
            {**common, "event_id": "first-change", "timestamp": _time(0),
             "event_type": "sensitive_action", "action": "CreateAccessKey",
             "outcome": "success"},
            {**common, "event_id": "tied-read", "timestamp": _time(0),
             "event_type": "cloud_api", "action": "GetSecretValue",
             "outcome": "success"},
            {**common, "event_id": "first-read", "timestamp": _time(1),
             "event_type": "cloud_api", "action": "GetSecretValue",
             "outcome": "success"},
            {**common, "event_id": "second-change", "timestamp": _time(1_000),
             "event_type": "sensitive_action", "action": "CreateAccessKey",
             "outcome": "success"},
            {**common, "event_id": "second-read", "timestamp": _time(1_001),
             "event_type": "cloud_api", "action": "GetSecretValue",
             "outcome": "success"},
        ]
        findings = _privilege_findings(list(reversed(rows)))
        self.assertEqual(len(findings), 2)
        self.assertEqual([finding["evidence_event_ids"] for finding in findings], [
            ["first-change", "first-read"], ["second-change", "second-read"],
        ])
        self.assertEqual([finding["observed_followups"]["matched_privilege_first_read_pairs"]
                          for finding in findings], [1, 1])

    def test_aggregated_privilege_read_keeps_lens_stage_citations(self) -> None:
        common = {
            "target": "lens.audit.invalid", "actor": "operator-1",
            "source": "approved_cloud_collector", "source_index": "cloud-operations",
        }
        rows = [{
            **common, "event_id": f"change-{number}", "timestamp": _time(number),
            "event_type": "sensitive_action", "action": "CreateAccessKey",
            "outcome": "success",
        } for number in range(2)]
        rows.append({
            **common, "event_id": "shared-read", "timestamp": _time(2),
            "event_type": "cloud_api", "action": "GetSecretValue",
            "outcome": "success",
        })
        with tempfile.TemporaryDirectory() as directory:
            chain = CounterChain(Path(directory) / "cases.sqlite",
                                 security_domain="aggregated-progression-test")
            self.assertEqual(chain.ingest_events(rows)["accepted"], 3)
            incident_id = chain.list_incidents()["incidents"][0]["incident_id"]
            case = chain.get_incident(incident_id)
        finding, = (finding for finding in case["findings"]
                    if finding["rule_id"] == PRIVILEGE_RULE)
        self.assertEqual(finding["evidence_event_ids"],
                         ["change-0", "shared-read", "change-1"])
        stages = {stage["stage_id"]: stage for stage in case["artex_lens"]["stages"]}
        self.assertIn("change-0", stages["privilege_or_credential_change"]["evidence_event_ids"])
        self.assertIn("shared-read", stages["sensitive_access"]["evidence_event_ids"])

    def test_store_replay_lens_and_ai_assessment_remain_unproven(self) -> None:
        rows = _rows()
        with tempfile.TemporaryDirectory() as directory:
            chain = CounterChain(Path(directory) / "cases.sqlite",
                                 security_domain="progression-test")
            self.assertEqual(chain.ingest_events(rows[:3])["accepted"], 3)
            self.assertEqual(chain.ingest_events(rows[3:])["accepted"], 3)
            self.assertEqual(chain.ingest_events(rows)["duplicates"], 6)
            summary, = chain.list_incidents()["incidents"]
            case = chain.get_incident(summary["incident_id"])
            self.assertIn(RULE, {finding["rule_id"] for finding in case["findings"]})
            stages = {stage["stage_id"]: stage["status"]
                      for stage in case["artex_lens"]["stages"]}
            self.assertEqual(stages["adaptive_retries"], "observed")
            self.assertEqual(stages["privilege_or_credential_change"], "observed")
            self.assertEqual(stages["sensitive_access"], "observed")
            self.assertEqual(case["artex_lens"]["attribution"], "unproven")
            assessment = build_ai_assessment(case)
            self.assertIn(RULE, assessment["stage_progression"]["rule_ids"])
            self.assertEqual(assessment["attribution"]["ai_use"], "unproven")
            self.assertEqual(assessment["attribution"]["artex_use"], "unproven")


if __name__ == "__main__":
    unittest.main()
