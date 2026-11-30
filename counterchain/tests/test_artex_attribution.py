"""Store boundaries for passive ARTEX attribution metadata."""

from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

from counterchain.artex_attribution import AttributionDossierStore, AttributionError


SHA = "a" * 64
OBSERVED = "2026-11-28T12:00:00Z"
COLLECTED = "2026-11-28T12:01:00Z"
REVIEWED = "2026-11-28T12:02:00Z"
CHECKS = ["record_hash_matched", "custody_checked"]


def record(evidence_id: str, *, case_id: str = "cc-case-1",
           kind: str = "http_header", family: str = "original_artex",
           source: str = "waf-a", digest: str | None = None,
           run_id: str | None = None) -> dict:
    return {
        "evidence_id": evidence_id,
        "case_id": case_id,
        "observed_at": OBSERVED,
        "collected_at": COLLECTED,
        "artifact_kind": kind,
        "claimed_family": family,
        "source_system_id": source,
        "source_record_id": f"record:{evidence_id}",
        "source_record_sha256": SHA,
        "custody_ref": f"custody:{evidence_id}",
        "artifact_sha256": digest,
        "run_id": run_id,
    }


class AttributionStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "dossier.sqlite"
        self.store = AttributionDossierStore(self.path, security_domain="mission-a")

    def test_raw_content_and_malformed_metadata_are_rejected(self) -> None:
        for field, value in (
            ("payload", "raw artifact bytes"),
            ("command", "program invocation"),
            ("url", "https://example.invalid"),
        ):
            candidate = record(f"extra-{field}")
            candidate[field] = value
            with self.subTest(field=field), self.assertRaises(AttributionError):
                self.store.ingest_observation(candidate, "collector-a")
        bad = record("bad-clock")
        bad["collected_at"] = "2026-11-28T11:59:59Z"
        with self.assertRaises(AttributionError):
            self.store.ingest_observation(bad, "collector-a")
        bad = record("bad-hash")
        bad["source_record_sha256"] = "not-a-digest"
        with self.assertRaises(AttributionError):
            self.store.ingest_observation(bad, "collector-a")
        self.assertEqual(self.store.list_dossiers()["total"], 0)

    def test_published_marker_categories_are_context_only(self) -> None:
        for kind in ("http_header", "filesystem_marker", "account_marker",
                     "vendor_detection", "version_tag"):
            evidence_id = f"weak-{kind}"
            self.store.ingest_observation(record(evidence_id, kind=kind),
                                          f"collector-{kind}")
            self.store.review_observation(evidence_id, f"reviewer-{kind}",
                                          "accept", CHECKS, f"review:{kind}", REVIEWED)
        dossier = self.store.get_dossier("cc-case-1")
        self.assertEqual(dossier["attribution"]["original_artex"], "unproven")
        self.assertEqual(dossier["attribution"]["ai_use"], "unproven")
        self.assertEqual(dossier["attribution"]["baarai_fork"], "unproven")
        self.assertEqual(dossier["observation_count"], 5)
        self.assertEqual({item["artifact_kind"] for item in dossier["published_context"]},
                         {"http_header", "filesystem_marker", "account_marker",
                          "vendor_detection", "version_tag"})
        self.assertTrue(all(item["source"].startswith("https://")
                            for item in dossier["published_context"]))
        dossier["published_context"][0]["reported_examples"].clear()
        self.assertTrue(self.store.get_dossier("cc-case-1")
                        ["published_context"][0]["reported_examples"])

    def test_idempotence_immutable_review_and_domain_boundary(self) -> None:
        sample = record("header-a")
        self.assertTrue(self.store.ingest_observation(sample, "collector-a")["accepted"])
        self.assertTrue(self.store.ingest_observation(sample, "collector-a")
                        ["idempotent_replay"])
        changed = deepcopy(sample)
        changed["source_system_id"] = "waf-b"
        with self.assertRaises(AttributionError) as conflict:
            self.store.ingest_observation(changed, "collector-a")
        self.assertEqual(conflict.exception.code, "evidence_conflict")
        self.store.review_observation("header-a", "reviewer-a", "accept", CHECKS,
                                      "review:header-a", REVIEWED)
        self.assertTrue(self.store.review_observation(
            "header-a", "reviewer-a", "accept", CHECKS[::-1],
            "review:header-a", REVIEWED,
        )["idempotent_replay"])
        with self.assertRaises(AttributionError) as conflict:
            self.store.review_observation("header-a", "reviewer-b", "reject", [],
                                          "review:header-b", REVIEWED)
        self.assertEqual(conflict.exception.code, "review_conflict")
        with self.assertRaises(AttributionError) as mismatch:
            AttributionDossierStore(self.path, security_domain="mission-b")
        self.assertEqual(mismatch.exception.code, "domain_mismatch")
        self.assertEqual(self.store.list_dossiers()["total"], 1)

    def test_read_only_store_cannot_ingest_or_review(self) -> None:
        self.store.ingest_observation(record("header-a"), "collector-a")
        reader = AttributionDossierStore(self.path, security_domain="mission-a",
                                         read_only=True)
        self.assertEqual(reader.get_dossier("cc-case-1")["observation_count"], 1)
        for operation in (
            lambda: reader.ingest_observation(record("header-b"), "collector-b"),
            lambda: reader.review_observation("header-a", "reviewer-a", "accept",
                                              CHECKS, "review:header-a", REVIEWED),
        ):
            with self.assertRaises(AttributionError) as denied:
                operation()
            self.assertEqual(denied.exception.code, "read_only")

    def test_review_checks_are_assertions_and_required_for_accept(self) -> None:
        self.store.ingest_observation(record("build-a", kind="build_attestation",
                                             family="baarai_fork", digest=SHA),
                                      "collector-a")
        with self.assertRaises(AttributionError) as incomplete:
            self.store.review_observation("build-a", "reviewer-a", "accept", CHECKS,
                                          "review:build-a", REVIEWED)
        self.assertEqual(incomplete.exception.code, "invalid_review")
        self.store.review_observation(
            "build-a", "reviewer-a", "accept",
            CHECKS + ["supplier_attestation_verified"], "review:build-a", REVIEWED,
        )
        dossier = self.store.get_dossier("cc-case-1")
        self.assertEqual(dossier["attribution"]["baarai_fork"], "unproven")
        self.assertEqual(dossier["observations"][0]["review"]["basis"],
                         "reviewer_attestation_not_service_verified")
        self.assertEqual(dossier["observations"][0]["record_provenance"],
                         "source_supplied_unverified")

    def test_synthetic_fixture_shows_header_vs_attested_fork_lineage(self) -> None:
        fixture_path = Path(__file__).resolve().parents[1] / "demo_attribution.json"
        fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
        self.assertIn("Synthetic evidence only", fixture["scenario"])
        for item in fixture["observations"]:
            self.store.ingest_observation(item["record"], item["collector_id"])
        for review in fixture["simulated_reviews"]:
            self.store.review_observation(**review)
        actual = self.store.get_dossier("demo-case-1")
        self.assertEqual({key: actual["attribution"][key]
                          for key in fixture["expected_attribution"]},
                         fixture["expected_attribution"])
        self.assertEqual(actual["basis"]["baarai_fork_evidence_ids"],
                         ["demo-fork-artifact-1", "demo-fork-attestation-1"])
        self.assertEqual(actual["basis"]["original_artex_evidence_ids"], [])


if __name__ == "__main__":
    unittest.main()
