"""Rapid Guard reads must see committed pending state during operator repair."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
from threading import Event, Thread
from time import perf_counter
import unittest

from counterchain.rapid_guard import RapidGuardStore


BASE = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)


def web(number: int, seconds: float) -> dict:
    return {
        "event_id": f"concurrent-{number:04d}",
        "timestamp": (BASE + timedelta(seconds=seconds)).isoformat(
            timespec="microseconds").replace("+00:00", "Z"),
        "event_type": "web_request", "source_ip": "192.0.2.10",
        "target": "concurrent.example.test", "source": "synthetic-waf",
        "path": f"/path/{number}", "http_status": 404 if number < 50 else 200,
    }


class RapidGuardConcurrentReadTests(unittest.TestCase):
    def test_snapshot_returns_committed_pending_during_held_repair(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "rapid.sqlite"
            writer = RapidGuardStore(path, security_domain="concurrent-test")
            writer.ingest_events([web(index, index / 2) for index in range(100)])
            self.assertEqual(writer.get_snapshot()["lead_total"], 1)
            writer.ingest_events([web(100, 20)])
            self.assertEqual(writer.get_snapshot()["status"], "repair_pending")
            reader = RapidGuardStore(path, security_domain="concurrent-test",
                                     read_only=True)

            entered = Event()
            release = Event()
            original = writer._process_event
            result: dict = {}

            def paused(*args, **kwargs):
                if not entered.is_set():
                    entered.set()
                    if not release.wait(10):
                        raise AssertionError("Repair pause was not released")
                return original(*args, **kwargs)

            def repair() -> None:
                try:
                    result["repair"] = writer.rebuild_pending()
                except Exception as exc:  # Surface worker failures on the test thread.
                    result["error"] = exc

            writer._process_event = paused
            worker = Thread(target=repair, daemon=True)
            worker.start()
            try:
                self.assertTrue(entered.wait(5), "Repair did not reach held transaction")
                for store in (writer, reader):
                    started = perf_counter()
                    snapshot = store.get_snapshot()
                    elapsed = perf_counter() - started
                    self.assertLess(elapsed, 1.0)
                    self.assertEqual(snapshot["status"], "repair_pending")
                    self.assertEqual(snapshot["lead_total"], 0)
            finally:
                release.set()
                worker.join(12)
                writer._process_event = original
            self.assertFalse(worker.is_alive())
            self.assertNotIn("error", result)
            self.assertEqual(result["repair"]["repaired_keys"], 1)
            self.assertEqual(reader.get_snapshot()["status"], "current")


if __name__ == "__main__":
    unittest.main()
