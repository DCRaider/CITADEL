"""Capacity warnings surface before the reference store rejects new ingest."""

from __future__ import annotations

import unittest

from counterchain.core import CounterChain, MAX_STORED_EVENTS


class _Rows:
    def __init__(self, rows):
        self.rows = rows

    def fetchall(self):
        return self.rows

    def fetchone(self):
        return self.rows[0]


class _CoverageConnection:
    def __init__(self, count: int):
        self.count = count

    def execute(self, sql: str):
        if "GROUP BY event_type" in sql:
            return _Rows([{"event_type": "web_request", "count": self.count}])
        if "GROUP BY source" in sql:
            return _Rows([{"source": "synthetic", "count": self.count}])
        if "MIN(timestamp)" in sql:
            return _Rows([("2026-11-28T12:00:00Z", "2026-11-28T12:00:00Z")])
        if "FROM expected_feeds" in sql:
            return _Rows([])
        raise AssertionError(f"Unexpected coverage query: {sql}")


class CapacityWarningTests(unittest.TestCase):
    def test_warning_boundary_and_full_store(self) -> None:
        threshold = MAX_STORED_EVENTS * 9 // 10
        for count, state, warning in (
            (threshold - 1, "normal", False),
            (threshold, "near_limit", True),
            (MAX_STORED_EVENTS, "full", True),
        ):
            with self.subTest(count=count):
                coverage = CounterChain._coverage(_CoverageConnection(count))
                self.assertEqual(coverage["events_total"], count)
                self.assertEqual(coverage["storage_capacity"], {
                    "limit_events": MAX_STORED_EVENTS,
                    "remaining_events": MAX_STORED_EVENTS - count,
                    "state": state,
                })
                capacity_warnings = [
                    item for item in coverage["warnings"]
                    if "Event store" in item
                ]
                self.assertEqual(bool(capacity_warnings), warning)
                if state == "full":
                    self.assertIn("rejected", capacity_warnings[0])


if __name__ == "__main__":
    unittest.main()
