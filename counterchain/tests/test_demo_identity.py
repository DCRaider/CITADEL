"""Synthetic GUI dossier fixture stays isolated and replayable."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from counterchain.artex_attribution import AttributionDossierStore
from counterchain.demo_app import (
    IDENTITY_FIXTURE, identity_text, prepare_synthetic_identity_fixture,
)


class DemoIdentityTests(unittest.TestCase):
    def test_fixture_is_synthetic_case_bound_and_idempotent(self) -> None:
        fixture = json.loads(Path(IDENTITY_FIXTURE).read_text(encoding="utf-8"))
        case_id = "cc_demo_identity_1"
        observations, reviews = prepare_synthetic_identity_fixture(
            fixture, case_id, "2026-11-12T10:00:00Z"
        )
        with tempfile.TemporaryDirectory() as directory:
            store = AttributionDossierStore(
                Path(directory) / "identity.sqlite", security_domain="synthetic-lab"
            )
            for item in observations:
                self.assertTrue(store.ingest_observation(
                    item["record"], item["collector_id"]
                )["accepted"])
            for review in reviews:
                self.assertTrue(store.review_observation(**review)["accepted"])
            for item in observations:
                self.assertTrue(store.ingest_observation(
                    item["record"], item["collector_id"]
                )["idempotent_replay"])
            for review in reviews:
                self.assertTrue(store.review_observation(**review)["idempotent_replay"])

            dossier = store.get_dossier(case_id)
            self.assertEqual(dossier["observation_count"], 3)
            self.assertEqual(dossier["attribution"]["original_artex"], "unproven")
            self.assertEqual(dossier["attribution"]["ai_use"], "unproven")
            self.assertEqual(dossier["attribution"]["baarai_fork"],
                             "reviewer_attested_lineage")
            self.assertEqual(store.get_dossier("different-case")["observation_count"], 0)
            self.assertTrue(all(item["observed_at"].startswith("2026-11-12T10:00:00")
                                for item in dossier["observations"]))
            self.assertTrue(all(item["evidence_id"].startswith(case_id + ":")
                                for item in dossier["observations"]))
            summary = identity_text({"incident_id": case_id}, dossier)
            self.assertIn("SYNTHETIC LAB ONLY", summary)
            self.assertIn("SIMULATED reviewer attestation", summary)

    def test_fixture_rejects_wrong_domain(self) -> None:
        fixture = json.loads(Path(IDENTITY_FIXTURE).read_text(encoding="utf-8"))
        fixture["security_domain"] = "local-demo"
        with self.assertRaises(ValueError):
            prepare_synthetic_identity_fixture(
                fixture, "cc_demo_identity_1", "2026-11-12T10:00:00Z"
            )


if __name__ == "__main__":
    unittest.main()
