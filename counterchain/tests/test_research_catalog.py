"""The ARTEX research catalog is bounded, pinned, and never fetched online."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from counterchain import research_catalog


class ResearchCatalogTests(unittest.TestCase):
    def test_index_and_detail_preserve_provenance_and_limits(self) -> None:
        first = research_catalog.get_research_catalog(limit=3)
        self.assertEqual(first["total"], 14)
        self.assertEqual(first["next_offset"], 3)
        self.assertEqual(len(first["sources"]), 3)
        self.assertEqual(first["sources"][0]["id"], "pinned_artex_source_snapshots")
        self.assertEqual(first["sources"][0]["evidence_plane"], "source_code")
        self.assertFalse(first["external_fetch_performed"])
        self.assertEqual(first["asset_sha256"], research_catalog.ASSET_SHA256)
        self.assertEqual(len(research_catalog.get_research_catalog(offset=13)["sources"]), 1)
        self.assertEqual(len(research_catalog.get_research_catalog(limit=14)["sources"]), 14)

        madpot = research_catalog.get_research_catalog(
            "amazon_madpot_model_api_2026_11_13")["source"]
        self.assertEqual(madpot["publisher"], "Amazon Threat Intelligence")
        self.assertEqual(madpot["evidence_plane"], "model_endpoint_context")
        self.assertFalse(madpot["raw_operator_trace_export_public"])
        self.assertIn("not a readout of hidden model activations",
                      madpot["artex_process_evidence"])
        wiz = research_catalog.get_research_catalog("wiz_intent_ids_2026_11_25")["source"]
        self.assertEqual(wiz["evidence_plane"], "operator_context")
        self.assertFalse(wiz["raw_operator_trace_export_public"])
        self.assertIn("539 ARTEX worker transcripts", wiz["public_evidence"])

    def test_request_bounds_and_digest_failure(self) -> None:
        for bad in ("../file", "", "no_such_source", "https://example.test"):
            with self.subTest(bad=bad):
                with self.assertRaises(research_catalog.ResearchCatalogError):
                    research_catalog.get_research_catalog(bad)
        for bad in (-1, True, 15):
            with self.assertRaises(research_catalog.ResearchCatalogError):
                research_catalog.get_research_catalog(offset=bad)
        for bad in (0, True, 15):
            with self.assertRaises(research_catalog.ResearchCatalogError):
                research_catalog.get_research_catalog(limit=bad)
        with tempfile.TemporaryDirectory() as temporary:
            changed = Path(temporary) / "catalog.json"
            changed.write_bytes(research_catalog.ASSET_PATH.read_bytes() + b" ")
            with patch.object(research_catalog, "ASSET_PATH", changed):
                with self.assertRaises(research_catalog.ResearchCatalogError):
                    research_catalog.get_research_catalog()
            changed.unlink()
            changed.symlink_to(research_catalog.ASSET_PATH)
            with patch.object(research_catalog, "ASSET_PATH", changed):
                with self.assertRaisesRegex(research_catalog.ResearchCatalogError,
                                            "regular file"):
                    research_catalog.get_research_catalog()

    def test_schema_rejected_even_if_a_changed_asset_is_re_pinned(self) -> None:
        document = json.loads(research_catalog.ASSET_PATH.read_text())
        document["sources"][0]["raw_operator_trace_export_public"] = "no"
        with tempfile.TemporaryDirectory() as temporary:
            changed = Path(temporary) / "catalog.json"
            raw = json.dumps(document, ensure_ascii=False).encode()
            changed.write_bytes(raw)
            with (patch.object(research_catalog, "ASSET_PATH", changed),
                  patch.object(research_catalog, "ASSET_BYTES", len(raw)),
                  patch.object(research_catalog, "ASSET_SHA256",
                               hashlib.sha256(raw).hexdigest())):
                with self.assertRaisesRegex(research_catalog.ResearchCatalogError,
                                            "raw export status"):
                    research_catalog.get_research_catalog()

        document = json.loads(research_catalog.ASSET_PATH.read_text())
        document["sources"][0]["evidence_plane"] = "victim_and_operator_proven"
        with tempfile.TemporaryDirectory() as temporary:
            changed = Path(temporary) / "catalog.json"
            raw = json.dumps(document, ensure_ascii=False).encode()
            changed.write_bytes(raw)
            with (patch.object(research_catalog, "ASSET_PATH", changed),
                  patch.object(research_catalog, "ASSET_BYTES", len(raw)),
                  patch.object(research_catalog, "ASSET_SHA256",
                               hashlib.sha256(raw).hexdigest())):
                with self.assertRaisesRegex(research_catalog.ResearchCatalogError,
                                            "evidence plane"):
                    research_catalog.get_research_catalog()


if __name__ == "__main__":
    unittest.main()
