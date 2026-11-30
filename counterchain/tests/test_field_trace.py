"""Field captures are admitted as pinned private data, never as attribution."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from counterchain.field_trace import (
    FieldTraceError, RAPID_RULE_IDS, load_field_trace,
)


BASE = datetime(2026, 11, 28, 12, tzinfo=timezone.utc)


def stamp(seconds: int) -> str:
    return (BASE + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def event(number: int, seconds: int) -> dict:
    return {
        "event_id": f"captured-{number}", "timestamp": stamp(seconds),
        "event_type": "web_request", "source_ip": "192.0.2.20",
        "target": "lab.example.test", "path": f"/path/{number}",
        "http_status": 404, "source": "private-waf-export",
        "raw_ref": f"waf:record:{number}",
        "source_record_sha256": hashlib.sha256(
            f"raw-record-{number}".encode()).hexdigest(),
    }


class FieldTraceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.root.chmod(0o700)
        self.manifest_path = self.root / "manifest.json"
        self.telemetry_path = self.root / "events.jsonl"

    def write_capture(self, rows: list[dict], *, clock_basis: str = "none",
                      labels: list[dict] | None = None) -> str:
        telemetry = b"".join(
            json.dumps(item, separators=(",", ":"), sort_keys=True).encode() + b"\n"
            for item in rows
        )
        self.telemetry_path.write_bytes(telemetry)
        self.telemetry_path.chmod(0o600)
        if labels is None:
            labels = [{
                "label_id": "episode-1", "kind": "artex_activity",
                "event_ids": [
                    item["event"]["event_id"] if clock_basis != "none"
                    else item["event_id"] for item in rows
                ],
                "expected_rule_ids": ["WEB_PATH_DIVERSITY"],
                "basis_ref": "operator:review-record-1",
            }]
        manifest = {
            "schema_version": "1.0", "capture_id": "capture-1",
            "security_domain": "field-test", "telemetry_file": "events.jsonl",
            "telemetry_sha256": hashlib.sha256(telemetry).hexdigest(),
            "event_count": len(rows),
            "collection": {
                "source_system": "WAF", "collector_id": "collector-test",
                "mapping_version": "v1", "collection_ref": "reviewed-export-1",
                "clock_basis": clock_basis,
            },
            "labels": labels,
        }
        encoded = json.dumps(manifest, sort_keys=True,
                             separators=(",", ":")).encode()
        self.manifest_path.write_bytes(encoded)
        self.manifest_path.chmod(0o600)
        return hashlib.sha256(encoded).hexdigest()

    def load(self, digest: str):
        capture = load_field_trace(
            self.manifest_path, expected_manifest_sha256=digest,
            security_domain="field-test",
        )
        self.addCleanup(capture.close)
        return capture

    def test_pinned_sorted_capture_is_read_only_and_label_is_only_a_claim(self) -> None:
        digest = self.write_capture([event(1, 0), event(2, 1), event(3, 2)])
        capture = self.load(digest)
        self.assertEqual(capture.event_count, 3)
        self.assertEqual(capture.provenance_status, "digest_pinned_operator_claim")
        self.assertEqual(capture.received_at, (None, None, None))
        self.assertEqual(capture.labels[0]["provenance_status"],
                         "digest_pinned_operator_claim")
        self.assertEqual(capture.labels[0]["membership_status"],
                         "operator_asserted_complete")
        first = capture.events[0]
        first["path"] = "/mutated"
        self.assertEqual(capture.events[0]["path"], "/path/1")
        batches = list(capture.replay_batches(1))
        self.assertEqual([batch[0]["event_id"] for batch in batches],
                         ["captured-1", "captured-2", "captured-3"])
        self.assertEqual([len(batch) for batch in capture.replay_batches(2)], [2, 1])
        self.assertEqual(capture.event_position("captured-3"), 3)

    def test_arrival_clock_allows_late_event_but_requires_ordered_receipts(self) -> None:
        rows = [
            {"event": event(1, 20), "received_at": stamp(30)},
            {"event": event(2, 10), "received_at": stamp(31)},
        ]
        digest = self.write_capture(rows, clock_basis="collector_receipt_utc")
        capture = self.load(digest)
        self.assertEqual(capture.late_event_count, 1)
        self.assertEqual(capture.received_at, (
            "2026-11-28T12:00:30.000000Z", "2026-11-28T12:00:31.000000Z",
        ))
        rows[1]["received_at"] = stamp(29)
        with self.assertRaisesRegex(FieldTraceError, "receipt time"):
            self.load(self.write_capture(rows, clock_basis="collector_receipt_utc"))

    def test_large_capture_cannot_materialize_events(self) -> None:
        rows = [event(index, index) for index in range(10_001)]
        capture = self.load(self.write_capture(rows))
        with self.assertRaisesRegex(FieldTraceError, "streamed replay"):
            _ = capture.events
        self.assertEqual(len(next(capture.replay_batches(100))), 100)
        self.assertEqual(capture.event_position("captured-10000"), 10_001)

    def test_bare_late_order_and_source_gaps_fail_closed(self) -> None:
        # Equal event times do not require an artificial event-ID sort. The
        # JSONL line order remains the capture's replay order.
        tied = self.load(self.write_capture([event(9, 0), event(1, 0)]))
        self.assertEqual([item["event_id"] for item in tied.events],
                         ["captured-9", "captured-1"])
        with self.assertRaisesRegex(FieldTraceError, "event-time order"):
            self.load(self.write_capture([event(1, 20), event(2, 10)]))
        missing = event(1, 0)
        missing.pop("source_record_sha256")
        with self.assertRaisesRegex(FieldTraceError, "source evidence"):
            self.load(self.write_capture([missing]))

    def test_pin_and_telemetry_mismatch_are_rejected(self) -> None:
        digest = self.write_capture([event(1, 0)])
        with self.assertRaisesRegex(FieldTraceError, "independent pin"):
            self.load("0" * 64)
        self.telemetry_path.write_bytes(self.telemetry_path.read_bytes() + b" ")
        with self.assertRaises(FieldTraceError):
            self.load(digest)

    def test_duplicate_or_overlapping_labels_fail_closed(self) -> None:
        rows = [event(1, 0), event(2, 1)]
        labels = [{
            "label_id": "one", "kind": "artex_activity",
            "event_ids": ["captured-1"],
            "expected_rule_ids": ["WEB_PATH_DIVERSITY"],
            "basis_ref": "operator:one",
        }, {
            "label_id": "two", "kind": "authorized_control",
            "event_ids": ["captured-1", "captured-2"],
            "expected_rule_ids": [], "basis_ref": "operator:two",
        }]
        with self.assertRaisesRegex(FieldTraceError, "overlap"):
            self.load(self.write_capture(rows, labels=labels))
        labels[1]["event_ids"] = ["nonexistent"]
        with self.assertRaisesRegex(FieldTraceError, "unknown event"):
            self.load(self.write_capture(rows, labels=labels))
        labels = [{
            "label_id": "one", "kind": "artex_activity",
            "event_ids": ["captured-1"],
            "expected_rule_ids": ["WEB_PATH_DIVERSITY"],
            "basis_ref": "operator:one",
        }]
        with self.assertRaisesRegex(FieldTraceError, "cover every"):
            self.load(self.write_capture(rows, labels=labels))

    def test_unknown_rule_and_domain_fail_closed(self) -> None:
        labels = [{
            "label_id": "one", "kind": "artex_activity",
            "event_ids": ["captured-1"],
            "expected_rule_ids": ["INVENTED_ARTEX_SIGNATURE"],
            "basis_ref": "operator:one",
        }]
        with self.assertRaisesRegex(FieldTraceError, "unsupported rules"):
            self.load(self.write_capture([event(1, 0)], labels=labels))
        digest = self.write_capture([event(1, 0)])
        with self.assertRaisesRegex(FieldTraceError, "another security domain"):
            load_field_trace(self.manifest_path,
                             expected_manifest_sha256=digest,
                             security_domain="different")
        self.assertIn("RAPID_AUTH_ACCOUNT_SPREAD", RAPID_RULE_IDS)
        self.assertIn("RAPID_API_SESSION_IP_SPREAD", RAPID_RULE_IDS)

    def test_symlink_and_broad_permissions_are_rejected(self) -> None:
        digest = self.write_capture([event(1, 0)])
        self.telemetry_path.rename(self.root / "original.jsonl")
        self.telemetry_path.symlink_to(self.root / "original.jsonl")
        with self.assertRaises(FieldTraceError):
            self.load(digest)
        self.telemetry_path.unlink()
        (self.root / "original.jsonl").rename(self.telemetry_path)
        self.root.chmod(0o755)
        with self.assertRaisesRegex(FieldTraceError, "directory"):
            self.load(digest)
        self.root.chmod(0o700)
        link = self.root.parent / (self.root.name + "-link")
        link.symlink_to(self.root, target_is_directory=True)
        self.addCleanup(link.unlink)
        with self.assertRaisesRegex(FieldTraceError, "directory"):
            load_field_trace(link / "manifest.json",
                             expected_manifest_sha256=digest,
                             security_domain="field-test")

    def test_duplicate_json_keys_are_rejected_after_correct_pin(self) -> None:
        row = event(1, 0)
        raw = json.dumps(row).encode().removesuffix(b"}") + b',"event_id":"shadow"}\n'
        self.telemetry_path.write_bytes(raw)
        self.telemetry_path.chmod(0o600)
        digest = self.write_capture([row])
        # Preserve a valid manifest pin for the intentionally invalid bytes.
        manifest = json.loads(self.manifest_path.read_text())
        self.telemetry_path.write_bytes(raw)
        manifest["telemetry_sha256"] = hashlib.sha256(raw).hexdigest()
        encoded = json.dumps(manifest, sort_keys=True,
                             separators=(",", ":")).encode()
        self.manifest_path.write_bytes(encoded)
        with self.assertRaisesRegex(FieldTraceError, "strict UTF-8 JSON"):
            self.load(hashlib.sha256(encoded).hexdigest())


if __name__ == "__main__":
    unittest.main()
