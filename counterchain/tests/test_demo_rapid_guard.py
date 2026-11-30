"""The GUI's Rapid Guard exercise stays synthetic, cited, and separate."""

from __future__ import annotations

from pathlib import Path
import sqlite3
import stat
import tempfile
import unittest

from counterchain.demo_app import rapid_guard_text, replay_rapid_guard
from counterchain.rapid_guard import RapidGuardStore


class RapidGuardDemoTests(unittest.TestCase):
    def test_fixed_twin_replay_creates_keyed_leads_in_separate_private_store(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            db_path = root / "rapid_guard_demo.sqlite"
            store = RapidGuardStore(db_path, security_domain="local-demo")
            first = replay_rapid_guard(store)
            snapshot = first["snapshot"]
            rendered = rapid_guard_text(snapshot, first)
            self.assertEqual(first["twin_events"], 117)
            self.assertEqual(first["auth_fixture_events"], 5)
            self.assertEqual(first["synthetic_events"], 122)
            self.assertEqual(first["eligible_events"], 112)
            self.assertEqual(first["excluded_events"], 10)
            self.assertEqual(first["accepted"], 112)
            self.assertEqual(first["duplicates"], 0)
            self.assertEqual(snapshot["status"], "current")
            self.assertEqual(snapshot["scope"], "rapid_passive_leads_not_cases")
            self.assertEqual(
                {lead["rule_id"] for lead in snapshot["leads"]},
                {
                    "MSFT_WEB_PATH_4XX_BURST",
                    "MICROSOFT_CLOUD_API_VERSION_RETRY",
                    "FBI_CLOUD_CAPABILITY_SPREAD",
                    "RAPID_AUTH_ACCOUNT_SPREAD",
                },
            )
            self.assertIn("twin-defensive-twin-demo-001", rendered)
            self.assertIn("distinct_path_count=100", rendered)
            self.assertIn("http_4xx_count=50", rendered)
            self.assertIn("distinct_check_action_pairs=4", rendered)
            self.assertIn("NOT CounterChain incident cases", rendered)
            self.assertIn("112 eligible, 10 excluded", rendered)
            self.assertIn("117 fixed twin + 5 invented auth", rendered)
            self.assertIn("distinct_account_count=5", rendered)
            self.assertIn("AI use: unproven; ARTEX use: unproven", rendered)
            self.assertFalse((root / "cases.sqlite").exists())
            self.assertEqual(stat.S_IMODE(db_path.stat().st_mode), 0o600)
            second = replay_rapid_guard(store)
            self.assertEqual(second["accepted"], 0)
            self.assertEqual(second["duplicates"], 112)
            self.assertEqual(second["snapshot"]["lead_total"], snapshot["lead_total"])

    def test_synthetic_replay_repairs_old_version_keys_without_clearing_leads(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            db_path = Path(directory) / "rapid.sqlite"
            store = RapidGuardStore(db_path, security_domain="local-demo")
            replay_rapid_guard(store)
            with sqlite3.connect(db_path) as connection:
                connection.execute(
                    "UPDATE metadata SET value=? WHERE key='rule_version'",
                    ("rapid-2026-11-28.1",),
                )
            reopened = RapidGuardStore(db_path, security_domain="local-demo")
            self.assertEqual(reopened.get_snapshot()["status"], "repair_pending")
            result = replay_rapid_guard(reopened)
            self.assertEqual(result["accepted"], 0)
            self.assertEqual(result["duplicates"], 112)
            self.assertEqual(result["synthetic_repaired_keys"], 4)
            self.assertEqual(result["snapshot"]["status"], "current")
            self.assertEqual(result["snapshot"]["lead_total"], 4)

    def test_pending_repair_is_not_displayed_as_a_clear_result(self) -> None:
        text = rapid_guard_text({
            "status": "repair_pending", "security_domain": "local-demo",
            "rule_version": "test", "lead_total": 0,
            "pending_repair_keys": 1, "coverage_status": "unknown", "leads": [],
            "next_offset": None,
        })
        self.assertIn("REPAIR PENDING", text)
        self.assertIn("Do not interpret a missing lead as cleared activity", text)


if __name__ == "__main__":
    unittest.main()
