"""Public incident IOC overlaps remain exact, cited and separate from cases."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from counterchain import public_iocs
from counterchain.public_ioc_match import IOCMatchError, match_public_iocs


class PublicIOCMatchTests(unittest.TestCase):
    def test_exact_fields_and_published_time_windows_only(self) -> None:
        rows = [
            {"event_id": "edge:1", "timestamp": "2026-11-13T11:00:00Z",
             "source_ip": "74.211.97.67", "user_agent": "Mozilla/5.0"},
            {"event_id": "identity:2", "timestamp": "2026-11-13T11:00:00Z",
             "actor": "wanyyj999@gmail.com"},
            {"event_id": "edge:3", "timestamp": "2026-11-13T11:00:00Z",
             "source_ip": "74.211.97.67-extra"},
            {"event_id": "edge:4", "timestamp": "2026-11-20T11:00:00Z",
             "source_ip": "74.211.97.67"},
            {"event_id": "edge:5", "timestamp": "2026-10-25T01:43:00Z",
             "user_agent": "pentest-probe-i5938/1.0"},
        ]
        result = match_public_iocs(rows)
        self.assertEqual(result["status"], "public_ioc_overlap_for_review")
        self.assertEqual(result["match_count"], 3)
        self.assertEqual({item["event_id"] for item in result["matches"]},
                         {"edge:1", "identity:2", "edge:5"})
        self.assertEqual({item["indicator_id"] for item in result["matches"]},
                         {"bitrise-001", "bitrise-022", "bitrise-006"})
        self.assertEqual({item["field"] for item in result["matches"]},
                         {"source_ip", "actor", "user_agent"})
        self.assertIs(result["automatic_response"], False)
        self.assertEqual(result["artex_attribution"], "not_established")
        self.assertFalse(any("indicator" in item and item["indicator"]
                             for item in result["matches"]))

    def test_bounded_result_and_invalid_event_rejection(self) -> None:
        rows = [
            {"event_id": f"edge:{number}",
             "timestamp": "2026-11-13T11:00:00Z",
             "source_ip": "74.211.97.67"}
            for number in range(105)
        ]
        result = match_public_iocs(rows)
        self.assertEqual((result["match_count"], len(result["matches"])),
                         (105, 100))
        self.assertTrue(result["truncated"])
        for bad in (rows + rows * 100, [{"event_id": "x", "timestamp": "invalid"}],
                    [{"event_id": "x", "timestamp": "2026-11-13T11:00:00Z",
                      "actor": ["wanyyj999@gmail.com"]}]):
            with self.subTest(size=len(bad)):
                with self.assertRaises(IOCMatchError):
                    match_public_iocs(bad)

    def test_catalog_tamper_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            changed = Path(directory) / "public.csv"
            changed.write_bytes(public_iocs.ASSET_PATH.read_bytes() + b" ")
            with patch.object(public_iocs, "ASSET_PATH", changed):
                with self.assertRaisesRegex(public_iocs.PublicIOCError,
                                            "pinned digest"):
                    match_public_iocs([])


if __name__ == "__main__":
    unittest.main()
