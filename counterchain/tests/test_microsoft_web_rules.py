"""Evidence and boundary tests for the passive Microsoft web hunt."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import unittest

from counterchain.detector import _parse_event
from counterchain.microsoft_web_rules import (
    MAX_WITNESS_EVENTS, RULE_ID, detect_microsoft_web,
)


START = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)


def request(number: int, seconds: float, *, path: str | None = None,
            status: int | None = 200, **changes: object) -> dict:
    row: dict = {
        "event_id": f"web-{number:04d}",
        "timestamp": (START + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z"),
        "event_type": "web_request",
        "source_ip": "192.0.2.10",
        "target": "portal.example.test",
        "path": f"/resource/{number}" if path is None else path,
        "source": "proxy_audit",
        "raw_ref": f"splunk:web:{number}",
    }
    if status is not None:
        row["http_status"] = status
    row.update(changes)
    return row


def detect(rows: list[dict]) -> list[dict]:
    return detect_microsoft_web([_parse_event(row, index)
                                 for index, row in enumerate(rows, 1)])


class MicrosoftWebRuleTests(unittest.TestCase):
    def test_exact_threshold_and_cited_witness(self) -> None:
        rows = [request(number, number / 2, status=404 if number < 50 else 200)
                for number in range(100)]
        finding, = detect(rows)
        self.assertEqual(finding["rule_id"], RULE_ID)
        self.assertEqual(finding["observed_window"]["distinct_path_count"], 100)
        self.assertEqual(finding["observed_window"]["http_4xx_count"], 50)
        self.assertEqual(finding["witness_counts"], {
            "request_count": 100, "distinct_path_count": 100, "http_4xx_count": 50,
        })
        self.assertEqual(finding["evidence_event_ids"],
                         [f"web-{number:04d}" for number in range(100)])
        self.assertEqual(finding["evidence"][0]["http_status"], 404)
        self.assertIn("does not establish ARTEX or AI use", finding["caveat"])
        self.assertEqual(finding["entities"], {
            "source_ip": "192.0.2.10", "target": "portal.example.test",
            "source": "proxy_audit", "source_index": "", "source_type": "",
        })

    def test_both_thresholds_are_required(self) -> None:
        ninety_nine_paths = [request(number, number / 2, path=f"/p/{number % 99}",
                                     status=404 if number < 50 else 200)
                             for number in range(100)]
        forty_nine_errors = [request(number, number / 2,
                                     status=404 if number < 49 else 200)
                             for number in range(100)]
        query_variants = [request(number, number / 2,
                                  path=f"/same?nonce={number}", status=404)
                          for number in range(100)]
        for rows in (ninety_nine_paths, forty_nine_errors, query_variants):
            with self.subTest(rows=rows[0]["path"]):
                self.assertEqual(detect(rows), [])

    def test_explicit_status_and_web_event_required(self) -> None:
        missing = [request(number, number / 2,
                           status=None if number < 50 else 404)
                   for number in range(100)]
        # Only 50 status-bearing requests and paths remain eligible.
        self.assertEqual(detect(missing), [])

    def test_source_ip_target_and_feed_are_stable(self) -> None:
        base = [request(number, number / 2, status=404 if number < 50 else 200)
                for number in range(100)]
        for field, value in (("source_ip", "192.0.2.11"),
                             ("target", "other.example.test"),
                             ("source", "other_audit"),
                             ("source_index", "other_index"),
                             ("source_type", "other_type")):
            rows = [dict(row, **({field: value} if number >= 50 else {}))
                    for number, row in enumerate(base)]
            with self.subTest(field=field):
                self.assertEqual(detect(rows), [])
        self.assertEqual(detect([dict(row, source="") for row in base]), [])

    def test_window_is_inclusive_and_bounded(self) -> None:
        rows = [request(number, 0 if number < 99 else 60,
                        status=404 if number < 50 else 200)
                for number in range(100)]
        self.assertEqual(len(detect(rows)), 1)
        rows[-1]["timestamp"] = (START + timedelta(seconds=60.001)).isoformat().replace(
            "+00:00", "Z")
        self.assertEqual(detect(rows), [])

    def test_witness_remains_bounded_when_errors_repeat_one_path(self) -> None:
        rows = [request(number, number / 5, path="/denied", status=404)
                for number in range(50)]
        rows += [request(number, number / 5, path=f"/ok/{number}", status=200)
                 for number in range(50, 149)]
        finding, = detect(rows)
        ids = finding["evidence_event_ids"]
        self.assertEqual(len(ids), 149)
        self.assertLessEqual(len(ids), MAX_WITNESS_EVENTS)
        self.assertEqual(finding["witness_counts"]["distinct_path_count"], 100)
        self.assertEqual(finding["witness_counts"]["http_4xx_count"], 50)
        self.assertEqual(ids, sorted(ids))
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(finding["observed_window"]["request_count"], 149)


if __name__ == "__main__":
    unittest.main()
