"""Falsification cases for ARTEX/AI attribution dossier claims.

The records are synthetic custody assertions, not acquired ARTEX artifacts.
These tests verify that a behavior match or a spoofable string cannot promote
itself into original-framework attribution.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import tempfile
import unittest

from counterchain.artex_attribution import AttributionDossierStore


AT = "2026-11-28T12:00:00Z"
COLLECTED = "2026-11-28T12:01:00Z"
REVIEWED = "2026-11-28T12:02:00Z"
BASE_CHECKS = ["record_hash_matched", "custody_checked"]


def observation(
    evidence_id: str, kind: str, family: str, *,
    case_id: str = "cc-attribution-eval",
    source_system_id: str = "sensor-a",
    artifact_sha256: str | None = None,
    run_id: str | None = None,
) -> dict:
    return {
        "evidence_id": evidence_id,
        "case_id": case_id,
        "observed_at": AT,
        "collected_at": COLLECTED,
        "artifact_kind": kind,
        "claimed_family": family,
        "source_system_id": source_system_id,
        "source_record_id": f"record:{evidence_id}",
        "source_record_sha256": hashlib.sha256(evidence_id.encode()).hexdigest(),
        "custody_ref": f"custody:{evidence_id}",
        "artifact_sha256": artifact_sha256,
        "run_id": run_id,
    }


class AttributionFalsificationTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / "attribution.sqlite"
        self.store = AttributionDossierStore(self.db, security_domain="mission-evaluation")

    def ingest(self, record: dict, collector: str = "collector-a") -> None:
        self.store.ingest_observation(record, collector)

    def accept(self, evidence_id: str, reviewer: str = "reviewer-a",
               checks: list[str] | None = None) -> None:
        self.store.review_observation(
            evidence_id, reviewer, "accept",
            checks if checks is not None else BASE_CHECKS,
            f"review:{evidence_id}", REVIEWED,
        )

    def attribution(self, case_id: str = "cc-attribution-eval") -> dict:
        return self.store.get_dossier(case_id)["attribution"]

    def test_spoofed_header_cannot_identify_artex_or_ai(self) -> None:
        self.ingest(observation(
            "header-1", "http_header", "original_artex",
            source_system_id="waf-a",
        ))
        self.accept("header-1")
        result = self.attribution()
        self.assertEqual(result["original_artex"], "unproven")
        self.assertEqual(result["ai_use"], "unproven")
        self.assertEqual(result["malicious_intent"], "unproven")

    def test_unreviewed_run_and_model_records_cannot_claim_ai(self) -> None:
        self.ingest(observation(
            "run-unreviewed", "agent_run_log", "original_artex",
            source_system_id="range-sensor", run_id="run-01",
        ), "collector-range")
        self.ingest(observation(
            "model-unreviewed", "model_api_audit", "unknown",
            source_system_id="model-gateway", run_id="run-01",
        ), "collector-gateway")
        result = self.attribution()
        self.assertEqual(result["ai_use"], "unproven")
        self.assertEqual(result["original_artex"], "unproven")

    def test_custody_checks_and_separate_reviewer_are_required(self) -> None:
        self.ingest(observation(
            "run-needs-review", "agent_run_log", "unknown",
            run_id="run-02",
        ), "collector-a")
        with self.assertRaises(ValueError):
            self.accept("run-needs-review", checks=["record_hash_matched"])
        with self.assertRaises(ValueError):
            self.accept("run-needs-review", reviewer="collector-a")
        self.assertEqual(self.attribution()["ai_use"], "unproven")

    def test_two_independent_reviewed_sources_support_only_attested_ai_use(self) -> None:
        self.ingest(observation(
            "run-reviewed", "agent_run_log", "original_artex",
            source_system_id="range-sensor", run_id="run-03",
        ), "collector-range")
        self.ingest(observation(
            "model-reviewed", "model_api_audit", "unknown",
            source_system_id="model-gateway", run_id="run-03",
        ), "collector-gateway")
        self.accept("run-reviewed", "reviewer-range")
        self.accept("model-reviewed", "reviewer-gateway")
        result = self.attribution()
        self.assertEqual(result["ai_use"], "reviewer_attested_tool_use")
        self.assertEqual(result["original_artex"], "unproven")
        self.assertEqual(result["malicious_intent"], "unproven")

    def test_baarai_lineage_never_becomes_original_artex(self) -> None:
        digest = "a" * 64
        self.ingest(observation(
            "fork-binary", "endpoint_artifact", "baarai_fork",
            source_system_id="endpoint-edr", artifact_sha256=digest,
        ), "collector-edr")
        self.ingest(observation(
            "fork-build", "build_attestation", "baarai_fork",
            source_system_id="build-vault", artifact_sha256=digest,
        ), "collector-vault")
        self.accept("fork-binary", "reviewer-edr")
        self.accept(
            "fork-build", "reviewer-vault",
            BASE_CHECKS + ["supplier_attestation_verified"],
        )
        result = self.attribution()
        self.assertEqual(result["baarai_fork"], "reviewer_attested_lineage")
        self.assertEqual(result["original_artex"], "unproven")
        self.assertEqual(result["malicious_intent"], "unproven")

    def test_mismatched_fork_artifacts_cannot_correlate(self) -> None:
        self.ingest(observation(
            "fork-a", "endpoint_artifact", "baarai_fork",
            source_system_id="endpoint-edr", artifact_sha256="a" * 64,
        ), "collector-edr")
        self.ingest(observation(
            "fork-b", "build_attestation", "baarai_fork",
            source_system_id="build-vault", artifact_sha256="b" * 64,
        ), "collector-vault")
        self.accept("fork-a", "reviewer-edr")
        self.accept(
            "fork-b", "reviewer-vault",
            BASE_CHECKS + ["supplier_attestation_verified"],
        )
        result = self.attribution()
        self.assertEqual(result["baarai_fork"], "unproven")
        self.assertEqual(result["original_artex"], "unproven")

    def test_original_family_claim_does_not_verify_with_public_fork_style_pair(self) -> None:
        digest = "c" * 64
        self.ingest(observation(
            "claimed-original-binary", "endpoint_artifact", "original_artex",
            source_system_id="endpoint-edr", artifact_sha256=digest,
        ), "collector-edr")
        self.ingest(observation(
            "claimed-original-build", "build_attestation", "original_artex",
            source_system_id="build-vault", artifact_sha256=digest,
        ), "collector-vault")
        self.accept("claimed-original-binary", "reviewer-edr")
        self.accept(
            "claimed-original-build", "reviewer-vault",
            BASE_CHECKS + ["supplier_attestation_verified"],
        )
        result = self.attribution()
        self.assertEqual(result["original_artex"], "unproven")
        self.assertEqual(result["baarai_fork"], "unproven")

    def test_shared_reviewer_cannot_create_independent_ai_pair(self) -> None:
        self.ingest(observation(
            "run-shared-reviewer", "agent_run_log", "other_ai_tool",
            source_system_id="range-sensor", run_id="run-05",
        ), "collector-range")
        self.ingest(observation(
            "model-shared-reviewer", "model_api_audit", "other_ai_tool",
            source_system_id="model-gateway", run_id="run-05",
        ), "collector-gateway")
        self.accept("run-shared-reviewer", "reviewer-same")
        self.accept("model-shared-reviewer", "reviewer-same")
        self.assertEqual(self.attribution()["ai_use"], "unproven")

    def test_cross_case_records_do_not_correlate(self) -> None:
        self.ingest(observation(
            "run-other-case", "agent_run_log", "other_ai_tool",
            case_id="cc-eval-a", source_system_id="range-sensor", run_id="run-04",
        ), "collector-range")
        self.ingest(observation(
            "model-other-case", "model_api_audit", "other_ai_tool",
            case_id="cc-eval-b", source_system_id="model-gateway", run_id="run-04",
        ), "collector-gateway")
        self.accept("run-other-case", "reviewer-range")
        self.accept("model-other-case", "reviewer-gateway")
        self.assertEqual(self.attribution("cc-eval-a")["ai_use"], "unproven")
        self.assertEqual(self.attribution("cc-eval-b")["ai_use"], "unproven")


if __name__ == "__main__":
    unittest.main()
