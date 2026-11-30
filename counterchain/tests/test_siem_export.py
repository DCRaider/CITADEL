"""Offline SIEM mapping, failure, and detector integration checks."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import io
import csv
import json
from pathlib import Path
import tempfile
import unittest

from counterchain.core import CounterChain
from counterchain.siem_export import ExportError, preview_export


class SIEMExportTests(unittest.TestCase):
    def test_splunk_web_export_reaches_cited_detector_and_replays(self) -> None:
        start = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
        rows = [
            {
                "_time": (start + timedelta(seconds=number / 2)).isoformat(),
                "src_ip": "192.0.2.10", "target": "portal.example.test",
                "uri_path": f"/resource/{number}",
                "status": 404 if number < 50 else 200,
                "index": "edge", "sourcetype": "access_combined",
                "_cd": f"edge:{number}",
            }
            for number in range(100)
        ]
        raw = b"\n".join(json.dumps({"result": row}).encode() for row in rows)
        preview = preview_export(raw, format="jsonl", profile="splunk_web",
                                 feed_id="edge_a")
        self.assertEqual((preview["row_count"], preview["rejected_count"]), (100, 0))
        self.assertEqual(len(preview["events"]), 100)
        self.assertTrue(all(event["source"] == "edge_a" and
                            event["source_index"] == "edge" and
                            event["source_type"] == "access_combined"
                            for event in preview["events"]))
        with tempfile.TemporaryDirectory() as directory:
            chain = CounterChain(Path(directory) / "cases.sqlite",
                                 security_domain="siem-test")
            first = chain.ingest_events(preview["events"])
            second = chain.ingest_events(preview["events"])
            self.assertEqual((first["accepted"], second["duplicates"]), (100, 100))
            case_ids = [item["incident_id"] for item in
                        chain.list_incidents(limit=100)["incidents"]]
            findings = [finding for incident_id in case_ids
                        for finding in chain.get_incident(incident_id)["findings"]]
            self.assertIn("MSFT_WEB_PATH_4XX_BURST",
                          {finding["rule_id"] for finding in findings})

    def test_csv_auth_and_cloudtrail_mapping_are_explicit(self) -> None:
        buffer = io.StringIO(newline="")
        writer = csv.DictWriter(buffer, fieldnames=(
            "_time", "src_ip", "target", "user", "result", "_cd"))
        writer.writeheader()
        writer.writerow({"_time": "2026-11-30T12:00:00Z", "src_ip": "192.0.2.11",
                         "target": "vpn.example.test", "user": "analyst@example.test",
                         "result": "allowed", "_cd": "auth:1"})
        auth = preview_export(buffer.getvalue().encode(), format="csv",
                              profile="splunk_auth", feed_id="idp_a")
        self.assertEqual(auth["events"][0]["outcome"], "success")
        self.assertEqual(auth["events"][0]["event_type"], "auth")

        cloud = {
            "eventTime": "2026-11-30T12:00:00Z", "eventID": "opaque-1",
            "eventName": "GetSecretValue", "recipientAccountId": "123456789012",
            "awsRegion": "us-east-1", "userIdentity": {
                "arn": "arn:aws:iam::123456789012:role/analyst",
                "principalId": "opaque-principal",
            },
            "sourceIPAddress": "AWS Internal",
        }
        result = preview_export(json.dumps(cloud).encode(), format="json",
                                profile="aws_cloudtrail", feed_id="aws_a")
        event = result["events"][0]
        self.assertTrue(event["target"].startswith(
            "aws-account:123456789012:unresolved:"))
        self.assertEqual(event["action"], "GetSecretValue")
        self.assertEqual(event["source_ip"], "")
        self.assertTrue(any("record-specific unresolved targets" in item
                            for item in result["caveats"]))
        self.assertTrue(any("sourceIPAddress" in item for item in result["caveats"]))
        other = {**cloud, "eventID": "opaque-2", "eventName": "ListSecrets"}
        separate = preview_export(json.dumps(other).encode(), format="json",
                                  profile="aws_cloudtrail", feed_id="aws_a")
        self.assertNotEqual(event["target"], separate["events"][0]["target"])

    def test_normalized_rows_are_bound_to_selected_feed(self) -> None:
        row = {
            "event_id": "web-1", "timestamp": "2026-11-30T12:00:00Z",
            "event_type": "web_request", "source_ip": "192.0.2.15",
            "target": "portal.example.test", "path": "/home",
        }
        filled = preview_export(json.dumps(row).encode(), format="json",
                                profile="normalized", feed_id="edge_a")
        self.assertEqual(filled["events"][0]["source"], "edge_a")
        matching = preview_export(json.dumps({**row, "source": "edge_a"}).encode(),
                                  format="json", profile="normalized",
                                  feed_id="edge_a")
        self.assertEqual(matching["events"][0]["source"], "edge_a")
        mismatch = preview_export(json.dumps({**row, "source": "other"}).encode(),
                                  format="json", profile="normalized",
                                  feed_id="edge_a")
        self.assertEqual(mismatch["events"], [])
        self.assertEqual(mismatch["errors"][0]["code"], "source_mismatch")

    def test_bad_row_blocks_entire_preview_without_leaking_values(self) -> None:
        good = {"_time": "2026-11-30T12:00:00Z", "src_ip": "192.0.2.12",
                "target": "portal.example.test", "uri_path": "/ok", "status": 200,
                "index": "edge", "sourcetype": "access", "_cd": "1"}
        bad = {**good, "target": "", "_cd": "2", "password": "TOP_SECRET_VALUE"}
        raw = b"\n".join(json.dumps(row).encode() for row in (good, bad))
        result = preview_export(raw, format="jsonl", profile="splunk_web",
                                feed_id="edge_b")
        self.assertEqual((result["row_count"], result["rejected_count"]), (2, 1))
        self.assertEqual(result["events"], [])
        self.assertEqual(result["errors"][0]["row"], 2)
        self.assertNotIn("TOP_SECRET_VALUE", json.dumps(result))

    def test_duplicate_keys_and_bad_envelopes_fail_bounded(self) -> None:
        raw = b'{"event_id":"one","event_id":"two"}\n'
        result = preview_export(raw, format="jsonl", profile="normalized",
                                feed_id="feed_a")
        self.assertEqual(result["events"], [])
        self.assertEqual(result["errors"][0]["code"], "invalid_json")
        for raw_bytes, fmt, profile, feed in (
            (b"", "jsonl", "splunk_web", "good"),
            (b"{}", "xml", "splunk_web", "good"),
            (b"{}", "json", "splunk_web", "../../bad"),
        ):
            with self.subTest(fmt=fmt, feed=feed):
                with self.assertRaises(ExportError):
                    preview_export(raw_bytes, format=fmt, profile=profile,
                                   feed_id=feed)

    def test_size_row_and_error_caps(self) -> None:
        with self.assertRaisesRegex(ExportError, "8 MiB"):
            preview_export(b"x" * (8 * 1024 * 1024 + 1), format="jsonl",
                           profile="normalized", feed_id="feed_a")
        bad = b'{"unexpected":1}\n' * 21
        result = preview_export(bad, format="jsonl", profile="normalized",
                                feed_id="feed_a")
        self.assertEqual(result["rejected_count"], 21)
        self.assertEqual(len(result["errors"]), 20)
        self.assertTrue(result["errors_truncated"])
        self.assertEqual(result["events"], [])
        with self.assertRaisesRegex(ExportError, "10,000 rows"):
            preview_export(b'{"unexpected":1}\n' * 10_001, format="jsonl",
                           profile="normalized", feed_id="feed_a")


if __name__ == "__main__":
    unittest.main()
