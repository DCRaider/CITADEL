"""Focused contract and evidence checks for passive FBI-derived rules."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import unittest

from counterchain.detector import RULE_VERSION, _parse_event, analyze
from counterchain.fbi_rules import detect_fbi
from counterchain.schema import SchemaError, normalize_event


START = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)


def stamp(seconds: float) -> str:
    return (START + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def api(number: int, seconds: float | None = None, **changes: object) -> dict:
    row: dict = {
        "event_id": f"api-{number}", "timestamp": stamp(number if seconds is None else seconds),
        "event_type": "api_request", "source_ip": "192.0.2.10",
        "target": "portal.example.test", "path": "/records", "session_id": "session-a",
        "record_sequence": number, "outcome": "success", "source": "api_audit",
        "raw_ref": f"splunk:api:{number}", "source_record_sha256": "a" * 64,
    }
    row.update(changes)
    return row


def check(number: int, seconds: float, kind: str, action: str,
          **changes: object) -> dict:
    row: dict = {
        "event_id": f"check-{number}", "timestamp": stamp(seconds),
        "event_type": "cloud_capability_check", "target": "storage-account-1",
        "actor": "role/demo", "action": action, "check_kind": kind,
        "outcome": "failure", "source": "cloud_audit",
        "raw_ref": f"cloud:event:{number}",
    }
    if kind in {"blob_test_write", "blob_test_delete"}:
        row["object_id"] = "container/demo/object-1"
    row.update(changes)
    return row


def parsed(rows: list[dict]) -> list:
    return [_parse_event(row, index) for index, row in enumerate(rows, 1)]


class FBIRuleTests(unittest.TestCase):
    def test_new_event_contracts_and_hash(self) -> None:
        normalized = normalize_event(api(0))
        self.assertEqual(normalized["record_sequence"], 0)
        self.assertEqual(normalized["session_id"], "session-a")
        self.assertEqual(normalized["source_record_sha256"], "a" * 64)
        self.assertEqual(normalize_event(check(1, 0.5, "dry_run", "iam:List"))["check_kind"],
                         "dry_run")
        self.assertEqual(
            normalize_event(api(0, user_agent="artex-enrich/1.0"))["user_agent"],
            "artex-enrich/1.0",
        )
        self.assertNotIn("user_agent", normalize_event(api(0)))
        cloud_retry = normalize_event({
            "event_id": "api-version-retry", "timestamp": stamp(0),
            "event_type": "cloud_api", "target": "vault-1", "actor": "app/demo",
            "action": "VaultRead", "outcome": "failure", "source": "cloud_audit",
            "api_version": "2025-01-01", "http_status": 400,
        })
        self.assertEqual((cloud_retry["api_version"], cloud_retry["http_status"]),
                         ("2025-01-01", 400))
        self.assertEqual(
            normalize_event(check(2, 0.5, "blob_test_write", "blob:Write"))["object_id"],
            "container/demo/object-1",
        )
        self.assertEqual(
            normalize_event(check(3, 0.5, "dry_run", "iam:List", object_id="optional/id"))["object_id"],
            "optional/id",
        )
        for bad in (
            api(0, record_sequence=True), api(0, record_sequence=-1),
            api(0, record_sequence=1.5), api(0, session_id=""),
            api(0, outcome="other"), api(0, path="records"),
            api(0, source_record_sha256="A" * 64),
            check(1, 0, "unlisted", "iam:List"),
            check(1, 0, "dry_run", "iam:List", user_agent="artex-enrich/1.0"),
            api(0, user_agent="x" * 513),
            api(0, api_version="2025-01-01"),
            api(0, http_status=200, outcome="failure"),
            api(0, http_status=True),
            check(1, 0, "blob_test_write", "blob:Write", object_id=""),
            check(1, 0, "blob_test_delete", "blob:Delete", object_id="x" * 513),
            check(1, 0, "blob_test_write", "blob:Write", object_id="bad\nvalue"),
            api(0, object_id="container/demo/object-1"),
        ):
            with self.subTest(bad=bad), self.assertRaises(SchemaError):
                normalize_event(bad)

    def test_rapid_consecutive_records_cite_exact_events(self) -> None:
        findings = detect_fbi(parsed([api(number) for number in range(8)]))
        self.assertEqual([finding["rule_id"] for finding in findings],
                         ["FBI_API_RECORD_SEQUENCE"])
        finding = findings[0]
        self.assertEqual(finding["rule_version"], RULE_VERSION)
        self.assertEqual(finding["evidence_event_ids"],
                         [f"api-{number}" for number in range(8)])
        self.assertEqual(finding["entities"]["session_id"], "session-a")
        self.assertEqual(finding["evidence"][0]["source_record_sha256"], "a" * 64)
        self.assertIn("does not establish ARTEX", finding["caveat"])

    def test_record_sequence_requires_same_session_target_path_and_time(self) -> None:
        gap = [api(number) for number in range(7)] + [api(8)]
        split = [api(number, session_id="session-b" if number == 7 else "session-a")
                 for number in range(8)]
        slow = [api(number, seconds=number * 10) for number in range(8)]
        different_path = [api(number, path="/other" if number == 7 else "/records")
                          for number in range(8)]
        different_ip = [api(number, source_ip="192.0.2.11" if number == 7 else "192.0.2.10")
                        for number in range(8)]
        for rows in (gap, split, slow, different_path, different_ip):
            with self.subTest(rows=rows):
                self.assertEqual(detect_fbi(parsed(rows)), [])

    def test_distinct_cloud_checks_and_blob_pair(self) -> None:
        rows = [
            check(1, 0, "dry_run", "iam:List"),
            check(2, 20, "dry_run", "iam:Read"),
            check(3, 40, "arm_validate", "deploy:Validate"),
            check(4, 60, "kudu_check", "scm:Inspect"),
            check(5, 70, "blob_test_write", "blob:Write", outcome="success"),
            check(6, 70.5, "blob_test_delete", "blob:Delete", outcome="success"),
        ]
        findings = detect_fbi(parsed(rows))
        by_rule = {finding["rule_id"]: finding for finding in findings}
        self.assertEqual(set(by_rule), {"FBI_CLOUD_CAPABILITY_SPREAD",
                                        "FBI_BLOB_TEST_WRITE_DELETE"})
        self.assertEqual(by_rule["FBI_CLOUD_CAPABILITY_SPREAD"]["evidence_event_ids"],
                         [f"check-{number}" for number in range(1, 5)])
        self.assertEqual(by_rule["FBI_BLOB_TEST_WRITE_DELETE"]["evidence_event_ids"],
                         ["check-5", "check-6"])
        self.assertEqual(by_rule["FBI_BLOB_TEST_WRITE_DELETE"]["entities"]["object_id"],
                         "container/demo/object-1")
        self.assertEqual(by_rule["FBI_BLOB_TEST_WRITE_DELETE"]["evidence"][0]["object_id"],
                         "container/demo/object-1")

    def test_cloud_checks_require_distinct_pairs_kinds_and_actor(self) -> None:
        duplicate = [check(number, number, "dry_run", "iam:List")
                     for number in range(1, 5)]
        one_kind = [check(number, number, "dry_run", f"iam:{number}")
                    for number in range(1, 5)]
        split_actor = [check(number, number, "dry_run" if number < 4 else "arm_validate",
                             f"op:{number}", actor="role/other" if number == 4 else "role/demo")
                       for number in range(1, 5)]
        slow = [check(number, (number - 1) * 45,
                      "dry_run" if number < 4 else "arm_validate", f"op:{number}")
                for number in range(1, 5)]
        for rows in (duplicate, one_kind, split_actor, slow):
            with self.subTest(rows=rows):
                self.assertEqual(detect_fbi(parsed(rows)), [])
        exact_second = parsed([
            check(1, 0, "blob_test_write", "blob:Write"),
            check(2, 1, "blob_test_delete", "blob:Delete"),
        ])
        self.assertEqual(detect_fbi(exact_second), [])
        failed_delete = parsed([
            check(1, 0, "blob_test_write", "blob:Write", outcome="success"),
            check(2, 0.5, "blob_test_delete", "blob:Delete", outcome="failure"),
        ])
        self.assertEqual(detect_fbi(failed_delete), [])

    def test_blob_pair_requires_exact_same_object(self) -> None:
        different = parsed([
            check(1, 0, "blob_test_write", "blob:Write", outcome="success",
                  object_id="container/demo/object-A"),
            check(2, 0.5, "blob_test_delete", "blob:Delete", outcome="success",
                  object_id="container/demo/object-B"),
        ])
        self.assertEqual(detect_fbi(different), [])
        interleaved = parsed([
            check(1, 0, "blob_test_write", "blob:Write", outcome="success",
                  object_id="container/demo/object-A"),
            check(2, 0.1, "blob_test_write", "blob:Write", outcome="success",
                  object_id="container/demo/object-B"),
            check(3, 0.5, "blob_test_delete", "blob:Delete", outcome="success",
                  object_id="container/demo/object-A"),
        ])
        finding = detect_fbi(interleaved)[0]
        self.assertEqual(finding["rule_id"], "FBI_BLOB_TEST_WRITE_DELETE")
        self.assertEqual(finding["evidence_event_ids"], ["check-1", "check-3"])

    def test_blob_pair_requires_observable_time_order(self) -> None:
        equal_time = parsed([
            check(1, 0.5, "blob_test_write", "blob:Write", outcome="success",
                  event_id="a-write"),
            check(2, 0.5, "blob_test_delete", "blob:Delete", outcome="success",
                  event_id="z-delete"),
        ])
        self.assertEqual(detect_fbi(equal_time), [])
        reversed_time = parsed([
            check(1, 0.5, "blob_test_write", "blob:Write", outcome="success"),
            check(2, 0.4, "blob_test_delete", "blob:Delete", outcome="success"),
        ])
        self.assertEqual(detect_fbi(reversed_time), [])

    def test_baseline_coverage_warnings_do_not_expand(self) -> None:
        report = analyze(parsed([api(0)]))
        self.assertEqual(len(report["coverage_warnings"]), 4)
        self.assertFalse(any("api_request" in warning for warning in report["coverage_warnings"]))
        baseline = normalize_event({
            "event_id": "legacy-auth", "timestamp": stamp(0), "event_type": "auth",
            "source_ip": "192.0.2.10", "target": "portal.example.test",
            "actor": "user", "outcome": "failure",
        })
        self.assertFalse({"session_id", "record_sequence", "check_kind", "object_id",
                          "source_record_sha256"} & baseline.keys())


if __name__ == "__main__":
    unittest.main()
