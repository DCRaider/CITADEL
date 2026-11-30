"""Pinned public intelligence remains bounded and cannot claim attribution."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from counterchain import public_iocs


class PublicIOCTests(unittest.TestCase):
    def test_first_party_index_and_detail_are_bounded(self) -> None:
        first = public_iocs.get_public_iocs(limit=5)
        self.assertEqual(first["total"], 48)
        self.assertEqual(first["next_offset"], 5)
        self.assertEqual(len(first["indicators"]), 5)
        self.assertEqual(first["indicators"][0]["indicator_id"], "bitrise-001")
        self.assertEqual(first["indicators"][0]["indicator_type"], "ipv4")
        self.assertEqual(first["indicators"][0]["siem_use"], "match")
        self.assertEqual(first["source_publisher"], "Bitrise")
        self.assertEqual(first["tlp"], "CLEAR")
        self.assertFalse(first["raw_telemetry_included"])
        self.assertEqual(first["artex_attribution_from_match"], "not_established")
        self.assertEqual(public_iocs.get_public_iocs(offset=45)["next_offset"], None)
        self.assertEqual(len(public_iocs.get_public_iocs(offset=45)["indicators"]), 3)

        item = public_iocs.get_public_iocs("bitrise-013")["indicator"]
        self.assertEqual(item["indicator_type"], "user_agent_substring")
        self.assertEqual(item["indicator"], "norma/0.4")
        self.assertEqual(item["advisory_version"], "1.0")

    def test_bad_lookup_or_changed_asset_fails_closed(self) -> None:
        for bad in ("../capture", "bitrise-000", "bitrise-049", "http://x"):
            with self.subTest(bad=bad):
                with self.assertRaises(public_iocs.PublicIOCError):
                    public_iocs.get_public_iocs(bad)
        for bad in (-1, True, 49):
            with self.assertRaises(public_iocs.PublicIOCError):
                public_iocs.get_public_iocs(offset=bad)
        for bad in (0, True, 26):
            with self.assertRaises(public_iocs.PublicIOCError):
                public_iocs.get_public_iocs(limit=bad)
        with tempfile.TemporaryDirectory() as temporary:
            changed = Path(temporary) / "iocs.csv"
            changed.write_bytes(public_iocs.ASSET_PATH.read_bytes() + b" ")
            with patch.object(public_iocs, "ASSET_PATH", changed):
                with self.assertRaisesRegex(public_iocs.PublicIOCError,
                                            "pinned digest"):
                    public_iocs.get_public_iocs()


if __name__ == "__main__":
    unittest.main()
