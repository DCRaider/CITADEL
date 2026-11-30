"""The newer Bitrise catalog stays separate from the preliminary IOC API."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from counterchain import public_iocs, public_iocs_v16


class BitriseV16CatalogTests(unittest.TestCase):
    def test_pinned_report_index_and_detail(self) -> None:
        first = public_iocs_v16.get_bitrise_v16_indicators(limit=5)
        self.assertEqual(first["total"], 77)
        self.assertEqual(first["next_offset"], 5)
        self.assertEqual(len(first["indicators"]), 5)
        self.assertEqual(first["indicators"][0]["indicator_id"], "bitrise-v16-001")
        self.assertEqual(first["report_version"], "1.6")
        self.assertEqual(first["source_publisher"], "Bitrise")
        self.assertEqual(first["tlp"], "CLEAR")
        self.assertFalse(first["raw_telemetry_included"])
        self.assertEqual(first["artex_attribution_from_match"], "not_established")
        self.assertEqual(public_iocs_v16.get_bitrise_v16_indicators(offset=75)["next_offset"], None)
        self.assertEqual(len(public_iocs_v16.get_bitrise_v16_indicators(offset=75)["indicators"]), 2)

        detail = public_iocs_v16.get_bitrise_v16_indicators("bitrise-v16-042")["indicator"]
        self.assertEqual(detail["type"], "log_string")
        self.assertEqual(detail["value"], "=== I871C START")

        self.assertEqual(public_iocs.get_public_iocs()["total"], 48)
        self.assertEqual(public_iocs.get_public_iocs()["advisory_version"], "1.0")

    def test_bad_lookup_and_changed_asset_fail_closed(self) -> None:
        for bad in ("../capture", "bitrise-v16-000", "bitrise-v16-078", "bitrise-001"):
            with self.subTest(bad=bad):
                with self.assertRaises(public_iocs_v16.PublicIOCV16Error):
                    public_iocs_v16.get_bitrise_v16_indicators(bad)
        for bad in (-1, True, 78):
            with self.assertRaises(public_iocs_v16.PublicIOCV16Error):
                public_iocs_v16.get_bitrise_v16_indicators(offset=bad)
        for bad in (0, True, 26):
            with self.assertRaises(public_iocs_v16.PublicIOCV16Error):
                public_iocs_v16.get_bitrise_v16_indicators(limit=bad)
        with tempfile.TemporaryDirectory() as temporary:
            changed = Path(temporary) / "iocs.json"
            changed.write_bytes(public_iocs_v16.ASSET_PATH.read_bytes() + b" ")
            with patch.object(public_iocs_v16, "ASSET_PATH", changed):
                with self.assertRaises(public_iocs_v16.PublicIOCV16Error):
                    public_iocs_v16.get_bitrise_v16_indicators()
            changed.unlink()
            changed.symlink_to(public_iocs_v16.ASSET_PATH)
            with patch.object(public_iocs_v16, "ASSET_PATH", changed):
                with self.assertRaisesRegex(public_iocs_v16.PublicIOCV16Error,
                                            "regular file"):
                    public_iocs_v16.get_bitrise_v16_indicators()


if __name__ == "__main__":
    unittest.main()
