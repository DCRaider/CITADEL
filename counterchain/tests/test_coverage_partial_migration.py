"""Read-only coverage must ignore a partial aggregate-cache migration."""

from __future__ import annotations

from pathlib import Path
import sqlite3
import tempfile
import unittest

from counterchain.core import CounterChain


class PartialCoverageMigrationTests(unittest.TestCase):
    def test_read_only_falls_back_when_cache_version_missing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="counterchain-partial-cache-") as directory:
            path = Path(directory) / "cases.sqlite"
            chain = CounterChain(path, security_domain="partial-cache-test")
            rows = [
                {"event_id": "web-1", "timestamp": "2026-11-28T12:00:00Z",
                 "event_type": "web_request", "source_ip": "192.0.2.31",
                 "target": "cache.demo.invalid", "path": "/one",
                 "source": "synthetic-cache"},
                {"event_id": "web-2", "timestamp": "2026-11-28T12:00:01Z",
                 "event_type": "web_request", "source_ip": "192.0.2.31",
                 "target": "cache.demo.invalid", "path": "/two",
                 "source": "synthetic-cache"},
                {"event_id": "auth-1", "timestamp": "2026-11-28T12:00:02Z",
                 "event_type": "auth", "source_ip": "192.0.2.31",
                 "target": "cache.demo.invalid", "actor": "synthetic/user",
                 "outcome": "failure", "source": "synthetic-cache"},
            ]
            self.assertEqual(chain.ingest_events(rows)["accepted"], 3)
            with sqlite3.connect(path) as connection:
                connection.execute(
                    "DELETE FROM metadata WHERE key='coverage_counts_version'"
                )
                # Both cache tables still exist, but contain deliberately
                # wrong values. Version absence must prevent their use.
                connection.execute(
                    "UPDATE coverage_type_counts SET count=999"
                )
                connection.execute(
                    "UPDATE coverage_source_counts SET count=999"
                )

            read_only = CounterChain(path, read_only=True,
                                     security_domain="partial-cache-test")
            coverage = read_only.get_coverage()
            self.assertEqual(coverage["events_total"], 3)
            self.assertEqual(coverage["event_type_counts"],
                             {"auth": 1, "web_request": 2})
            self.assertEqual(coverage["source_counts"], {"synthetic-cache": 3})
            self.assertEqual(coverage["storage_capacity"]["remaining_events"],
                             99_997)

            # A later authorized write-side opening completes the backfill.
            reopened = CounterChain(path, security_domain="partial-cache-test")
            self.assertEqual(reopened.get_coverage()["events_total"], 3)
            with sqlite3.connect(path) as connection:
                version = connection.execute(
                    "SELECT value FROM metadata WHERE key='coverage_counts_version'"
                ).fetchone()
            self.assertEqual(version, ("1",))


if __name__ == "__main__":
    unittest.main()
