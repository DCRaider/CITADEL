"""Public case evidence is cited and cannot be promoted to field parity."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from counterchain import real_incidents


class RealIncidentCasebookTests(unittest.TestCase):
    def test_index_and_detail_keep_provenance_and_parity_boundary(self) -> None:
        index = real_incidents.get_casebook()
        self.assertEqual(index["case_count"], 4)
        self.assertEqual(
            {item["case_id"] for item in index["cases"]},
            real_incidents.CASE_IDS,
        )
        self.assertEqual(index["real_artex_parity_status"], "not_established")
        for item in index["cases"]:
            self.assertIs(item["direct_replay_eligible"], False)
            result = real_incidents.get_casebook(item["case_id"])
            self.assertEqual(result["status"], "public_derived_evidence_only")
            self.assertEqual(result["real_artex_parity_status"], "not_established")
            case = result["case"]
            self.assertIs(case["direct_replay_eligible"], False)
            self.assertTrue(case["attribution"]["limit"])
            source_urls = {source["url"] for source in case["sources"]}
            self.assertTrue(all(observation["source_url"] in source_urls
                                for observation in case["observations"]))
            self.assertLess(len(str(result).encode()), 16_384)

    def test_unknown_id_and_modified_asset_fail_closed(self) -> None:
        with self.assertRaisesRegex(real_incidents.CasebookError,
                                    "Unknown real-incident"):
            real_incidents.get_casebook("other_case")
        with tempfile.TemporaryDirectory() as directory:
            changed = Path(directory) / "casebook.json"
            changed.write_bytes(
                real_incidents.CASEBOOK_FILE.read_bytes() + b" ")
            with patch.object(real_incidents, "CASEBOOK_FILE", changed):
                with self.assertRaisesRegex(real_incidents.CasebookError,
                                            "pinned digest"):
                    real_incidents.get_casebook()


if __name__ == "__main__":
    unittest.main()
