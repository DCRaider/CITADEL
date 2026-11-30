"""CounterChain reads retain a committed view during target reconciliation."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
from threading import Event, Thread
import unittest

from counterchain.core import CounterChain


START = datetime(2026, 11, 30, tzinfo=timezone.utc)


def _web(number: int) -> dict:
    return {
        "event_id": f"concurrent-web-{number}",
        "timestamp": (START + timedelta(seconds=number))
        .isoformat().replace("+00:00", "Z"),
        "event_type": "web_request", "source_ip": "192.0.2.30",
        "target": "concurrent.example.invalid", "path": f"/path/{number}",
        "source": "synthetic-waf", "http_status": 200,
    }


class CoreConcurrentReadTests(unittest.TestCase):
    def test_same_instance_reads_committed_snapshot_during_held_reconcile(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "cases.sqlite"
            chain = CounterChain(path, security_domain="concurrent-test")
            self.assertEqual(chain.ingest_events([_web(i) for i in range(10)])["accepted"], 10)
            reader = CounterChain(path, read_only=True,
                                  security_domain="concurrent-test")
            entered, release, read_done = Event(), Event(), Event()
            original = chain._reconcile_scope
            result: dict = {}

            def held(connection, target):
                entered.set()
                if not release.wait(10):
                    raise AssertionError("Held reconciliation was not released")
                return original(connection, target)

            def write() -> None:
                try:
                    result["write"] = chain.ingest_events([_web(10)])
                except Exception as exc:
                    result["write_error"] = exc

            def read() -> None:
                try:
                    result["same_instance_coverage"] = chain.get_coverage()
                    result["same_instance_cases"] = chain.list_incidents()
                except Exception as exc:
                    result["read_error"] = exc
                finally:
                    read_done.set()

            chain._reconcile_scope = held
            writer = Thread(target=write, daemon=True)
            same_instance_reader = Thread(target=read, daemon=True)
            writer.start()
            try:
                self.assertTrue(entered.wait(5), "Writer did not reach reconciliation")
                same_instance_reader.start()
                self.assertTrue(
                    read_done.wait(2),
                    "Same-instance read waited for a held target reconciliation",
                )
                self.assertNotIn("read_error", result)
                self.assertEqual(result["same_instance_coverage"]["events_total"], 10)
                self.assertEqual(result["same_instance_cases"]["total"], 1)
                self.assertEqual(reader.get_coverage()["events_total"], 10)
            finally:
                release.set()
                writer.join(12)
                if same_instance_reader.ident is not None:
                    same_instance_reader.join(12)
                chain._reconcile_scope = original
            self.assertFalse(writer.is_alive())
            self.assertFalse(same_instance_reader.is_alive())
            self.assertNotIn("write_error", result)
            self.assertEqual(result["write"]["accepted"], 1)
            self.assertEqual(chain.get_coverage()["events_total"], 11)
            self.assertEqual(reader.get_coverage()["events_total"], 11)


if __name__ == "__main__":
    unittest.main()
