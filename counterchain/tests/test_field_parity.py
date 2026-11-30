"""Field parity reports score only pinned, bounded claims from local telemetry."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from counterchain.field_parity import evaluate_manifest, write_report


BASE = datetime(2026, 11, 28, 12, tzinfo=timezone.utc)


def _stamp(seconds: int) -> str:
    return (BASE + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def _source_fields(index: int) -> dict:
    return {
        "source": "operator-supplied-waf",
        "raw_ref": f"capture:record:{index}",
        "source_record_sha256": hashlib.sha256(
            f"original-{index}".encode()
        ).hexdigest(),
    }


def _web(index: int) -> dict:
    return {
        **_source_fields(index),
        "event_id": f"web-{index:03d}",
        "timestamp": _stamp(index // 2),
        "event_type": "web_request",
        "source_ip": "192.0.2.20", "target": "portal.example.test",
        "path": f"/path/{index}",
        "http_status": 404 if index < 50 else 200,
    }


def _auth(index: int) -> dict:
    return {
        **_source_fields(index),
        "event_id": f"auth-{index:03d}", "timestamp": _stamp(index),
        "event_type": "auth", "source_ip": "192.0.2.25",
        "target": "identity.example.test", "actor": f"account-{index}",
        "outcome": "failure",
    }


class FieldParityTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.root.chmod(0o700)
        self.manifest_path = self.root / "manifest.json"

    def _capture(self, rows: list[dict], labels: list[dict],
                 clock_basis: str = "none") -> str:
        telemetry = b"".join(
            json.dumps(row, sort_keys=True, separators=(",", ":")).encode() + b"\n"
            for row in rows
        )
        telemetry_path = self.root / "events.jsonl"
        telemetry_path.write_bytes(telemetry)
        telemetry_path.chmod(0o600)
        manifest = {
            "schema_version": "1.0", "capture_id": "operator-capture-1",
            "security_domain": "parity-test", "telemetry_file": "events.jsonl",
            "telemetry_sha256": hashlib.sha256(telemetry).hexdigest(),
            "event_count": len(rows),
            "collection": {
                "source_system": "operator-export", "collector_id": "collector-a",
                "mapping_version": "test-v1", "collection_ref": "operator-claim-1",
                "clock_basis": clock_basis,
            },
            "labels": labels,
        }
        raw = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        self.manifest_path.write_bytes(raw)
        self.manifest_path.chmod(0o600)
        return hashlib.sha256(raw).hexdigest()

    def _run(self, digest: str) -> dict:
        return evaluate_manifest(
            self.manifest_path,
            expected_security_domain="parity-test",
            expected_manifest_sha256=digest,
        )

    def test_web_episode_scores_both_engines_without_claiming_artex_identity(self) -> None:
        web = [_web(index) for index in range(100)]
        control = {
            **_source_fields(500), "event_id": "control-1",
            "timestamp": _stamp(120), "event_type": "sensitive_action",
            "target": "other.example.test", "actor": "approved-admin",
            "action": "ReviewChange", "outcome": "success",
        }
        labels = [{
            "label_id": "operator-claimed-episode", "kind": "artex_activity",
            "event_ids": [row["event_id"] for row in web],
            "expected_rule_ids": ["MSFT_WEB_PATH_4XX_BURST"],
            "basis_ref": "operator:unsigned-note",
        }, {
            "label_id": "approved-control", "kind": "authorized_control",
            "event_ids": ["control-1"], "expected_rule_ids": [],
            "basis_ref": "operator:change-ticket",
        }]
        report = self._run(self._capture(web + [control], labels))
        self.assertEqual(report["schema_version"], "field-parity/1.0")
        self.assertEqual(report["capture"]["artex_identity_status"], "unverified")
        self.assertEqual(report["parity"]["status"], "not_established")
        self.assertEqual(report["replay"]["event_order"], "supplied_event_time_order")
        self.assertEqual(report["metrics"]["rapid"]["eligible_events"], 100)
        self.assertEqual(report["metrics"]["rapid"]["excluded_events"], 1)
        self.assertEqual(report["metrics"]["rapid"]["lead_count"], 1)
        self.assertEqual(report["metrics"]["rapid"]["first_lead_after_input_event"], 100)
        self.assertIs(report["labels"][0]["rapid_lead_before_episode_end"], False)
        self.assertEqual(report["metrics"]["case_engine"]["status"], "evaluated")
        self.assertIn("MSFT_WEB_PATH_4XX_BURST",
                      report["labels"][0]["detected_expected_rule_ids"]["rapid"])
        self.assertIn("MSFT_WEB_PATH_4XX_BURST",
                      report["labels"][0]["detected_expected_rule_ids"]["case_engine"])
        self.assertEqual(report["parity"]["claimed_activity_engine_rule_pairs_scored"], 2)
        self.assertEqual(report["parity"]["claimed_activity_engine_rule_pairs_detected"], 2)
        self.assertEqual(report["parity"]
                         ["claimed_activity_engine_rule_pair_detection_ratio"], 1.0)
        self.assertEqual(report["misses"], [])
        self.assertIsNone(report["metrics"]["capture_timing"]
                          ["field_source_to_lead_seconds"])
        self.assertEqual(len(report["report_sha256"]), 64)
        destination = self.root / "report.json"
        file_digest = write_report(report, destination)
        self.assertEqual(file_digest, hashlib.sha256(destination.read_bytes()).hexdigest())

    def test_new_auth_rapid_rule_is_scored_and_case_unsupported_is_unscored(self) -> None:
        rows = [_auth(index) for index in range(5)]
        labels = [{
            "label_id": "auth-episode", "kind": "artex_activity",
            "event_ids": [row["event_id"] for row in rows],
            "expected_rule_ids": ["RAPID_AUTH_ACCOUNT_SPREAD"],
            "basis_ref": "operator:unsigned-auth-note",
        }]
        report = self._run(self._capture(rows, labels))
        self.assertEqual(report["metrics"]["rapid"]["lead_count"], 1)
        self.assertEqual(report["metrics"]["rapid"]["rule_counts"],
                         {"RAPID_AUTH_ACCOUNT_SPREAD": 1})
        self.assertEqual(report["labels"][0]["detected_expected_rule_ids"]["rapid"],
                         ["RAPID_AUTH_ACCOUNT_SPREAD"])
        self.assertIs(report["labels"][0]["rapid_lead_before_episode_end"], False)
        self.assertEqual(report["labels"][0]["unscored_expected_rule_ids"]["case_engine"],
                         ["RAPID_AUTH_ACCOUNT_SPREAD"])
        self.assertEqual(report["parity"]["status"], "not_established")
        self.assertEqual(report["misses"], [])
        self.assertEqual(report["unscored"][0]["reason"], "case_rule_unsupported")

    def test_collector_receipt_replay_order_is_explicitly_unverified(self) -> None:
        rows = [_auth(index) for index in range(5)]
        envelope = [{"event": row, "received_at": _stamp(index + 10)}
                    for index, row in enumerate(rows)]
        labels = [{
            "label_id": "auth-episode", "kind": "artex_activity",
            "event_ids": [row["event_id"] for row in rows],
            "expected_rule_ids": ["RAPID_AUTH_ACCOUNT_SPREAD"],
            "basis_ref": "operator:unsigned-auth-note",
        }]
        digest = self._capture(envelope, labels, "collector_receipt_utc")
        report = self._run(digest)
        self.assertEqual(report["replay"]["event_order"],
                         "supplied_collector_arrival_order")
        self.assertEqual(report["metrics"]["capture_timing"]["status"],
                         "collector_receipts_unverified")
        self.assertEqual(report["metrics"]["capture_timing"]
                         ["source_to_collector_observed_lag_seconds"]["min"], 10)
        self.assertIsNone(report["metrics"]["capture_timing"]
                          ["field_source_to_lead_seconds"])

    def test_hot_capture_keeps_rapid_result_and_explicitly_skips_full_replay(self) -> None:
        rows = [_auth(index) for index in range(10_001)]
        for index, row in enumerate(rows):
            row["actor"] = f"account-{index}" if index < 5 else "account-repeat"
        labels = [{
            "label_id": "hot-auth-claim", "kind": "artex_activity",
            "event_ids": [row["event_id"] for row in rows],
            "expected_rule_ids": ["RAPID_AUTH_ACCOUNT_SPREAD"],
            "basis_ref": "operator:unverified-hot-capture",
        }]
        report = self._run(self._capture(rows, labels))
        self.assertEqual(report["metrics"]["rapid"]["accepted_events"], 10_001)
        self.assertEqual(report["metrics"]["rapid"]["lead_count"], 1)
        self.assertEqual(report["metrics"]["case_engine"]["status"],
                         "not_evaluated_over_limit")
        self.assertEqual(report["metrics"]["case_engine"]["accepted_events"], 0)
        self.assertEqual(report["parity"]["status"], "not_established")
        self.assertEqual(report["labels"][0]["detected_expected_rule_ids"]["rapid"],
                         ["RAPID_AUTH_ACCOUNT_SPREAD"])
        self.assertIs(report["labels"][0]["rapid_lead_before_episode_end"], True)
        self.assertEqual(report["parity"]["claimed_activity_labels_with_early_rapid_lead"], 1)


if __name__ == "__main__":
    unittest.main()
