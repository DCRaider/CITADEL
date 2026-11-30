"""Read-only, domain-bound case envelopes across two independent products."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from counterchain.case_envelope import (
    CaseEnvelopeError, boundarywatch_case_envelope,
    counterchain_case_envelope,
)
from counterchain.core import CounterChain


ROOT = Path(__file__).resolve().parents[2]
DOMAIN = "mission-demo"


class CaseEnvelopeTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.chain = CounterChain(self.base / "incidents.db", security_domain=DOMAIN)

    def _incident(self) -> dict:
        rows = [
            json.loads(line) for line in
            (ROOT / "counterchain" / "demo_fbi_events.jsonl").read_text(
                encoding="utf-8").splitlines()
        ]
        self.chain.ingest_events(rows)
        case_id = self.chain.list_incidents()["incidents"][0]["incident_id"]
        return self.chain.get_incident(case_id)

    def _finding(self) -> dict:
        # BoundaryWatch get_finding's public dict shape, with separate source
        # citations from the observed and inventory snapshots. CounterChain's
        # standalone test suite does not require BoundaryWatch to be installed.
        return {
            "finding_id": "bw_example_01", "security_domain": DOMAIN,
            "asset_id": "ollama-01", "lane": "synthetic",
            "observed_at": "2026-11-28T14:00:00Z",
            "review_priority": "high", "active": True,
            "evidence_record_ids": ["obs:01"],
            "evidence": [{
                "snapshot_id": "bw-observed-01", "record_id": "obs:01",
                "asset_id": "ollama-01", "record_type": "listener",
                "source_ref": "synthetic:obs:01",
                "source_record_sha256": "a" * 64,
                "provenance_status": "source_supplied_unverified",
            }],
            "inventory_evidence": [{
                "snapshot_id": "bw-inventory-01", "record_id": "inv:01",
                "asset_id": "ollama-01", "record_type": "asset",
                "source_ref": "synthetic:inv:01",
                "source_record_sha256": "b" * 64,
                "provenance_status": "source_supplied_unverified",
            }],
        }

    def test_product_read_shapes_keep_distinct_ids_and_source_citations(self) -> None:
        incident = self._incident()
        posture = self._finding()
        left = counterchain_case_envelope(incident, security_domain=DOMAIN)
        right = boundarywatch_case_envelope(posture, security_domain=DOMAIN)
        self.assertEqual(left["schema_version"], "1.0")
        self.assertEqual(left["case_ref"], {
            "security_domain": DOMAIN, "product": "counterchain",
            "case_id": incident["incident_id"],
        })
        self.assertEqual(right["case_ref"], {
            "security_domain": DOMAIN, "product": "boundarywatch",
            "case_id": posture["finding_id"],
        })
        self.assertIsNone(left["asset_ref"])
        self.assertIsNone(right["asset_ref"])
        self.assertEqual(left["authority"], "read_only_no_case_merge")
        self.assertEqual(right["authority"], "read_only_no_case_merge")
        cited_ids = {
            event_id for finding in incident["findings"]
            for event_id in finding["evidence_event_ids"]
        }
        self.assertEqual(
            {ref["event_id"] for ref in left["evidence_refs"]}, cited_ids
        )
        self.assertTrue(all(
            ref["citation_status"] == "source_reference_supplied"
            for ref in left["evidence_refs"]
        ))
        self.assertEqual(
            {ref["record_id"] for ref in right["evidence_refs"]
             if ref["evidence_role"] == "observed"},
            set(posture["evidence_record_ids"]),
        )
        self.assertTrue(any(
            ref["evidence_role"] == "inventory"
            for ref in right["evidence_refs"]
        ))
        self.assertEqual(left["attribution_status"], "unproven")
        self.assertEqual(right["attribution_status"], "not_inferred")

    def test_explicit_mapping_must_be_bound_to_case_and_domain(self) -> None:
        incident = self._incident()
        mapping = {
            "product": "counterchain", "security_domain": DOMAIN,
            "case_id": incident["incident_id"],
            "asset_ref": "asset:approved-portal-1",
            "mapping_ref": "cmdb:reviewed-map-v1",
        }
        envelope = counterchain_case_envelope(
            incident, security_domain=DOMAIN,
            trusted_asset_mapping=mapping,
        )
        self.assertEqual(envelope["asset_ref"], mapping["asset_ref"])
        self.assertEqual(envelope["asset_mapping_ref"], mapping["mapping_ref"])
        with self.assertRaises(CaseEnvelopeError):
            counterchain_case_envelope(
                incident, security_domain=DOMAIN,
                trusted_asset_mapping={**mapping, "case_id": "other-case"},
            )
        with self.assertRaises(CaseEnvelopeError):
            counterchain_case_envelope(incident, security_domain="other-domain")
        with self.assertRaises(CaseEnvelopeError):
            boundarywatch_case_envelope(incident, security_domain=DOMAIN)

    def test_missing_source_row_is_disclosed_and_output_is_bounded(self) -> None:
        incident = self._incident()
        finding = incident["findings"][0]
        finding["evidence"] = []
        envelope = counterchain_case_envelope(incident, security_domain=DOMAIN)
        self.assertTrue(envelope["evidence_refs_truncated"])
        self.assertTrue(any(
            ref["citation_status"] == "id_only"
            for ref in envelope["evidence_refs"]
        ))
        incident["findings"] = [finding]
        finding["evidence_event_ids"] = [
            f"synthetic-{index:04d}" for index in range(300)
        ]
        bounded = counterchain_case_envelope(incident, security_domain=DOMAIN)
        self.assertEqual(len(bounded["evidence_refs"]), 256)
        self.assertTrue(bounded["evidence_refs_truncated"])


if __name__ == "__main__":
    unittest.main()
