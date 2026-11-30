"""Case and security-domain boundaries for the read-only MCP dossier tool."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from counterchain.artex_attribution import AttributionDossierStore
from counterchain.core import CounterChain, CounterChainError
from counterchain.mcp_server import TOOLS, ToolInputError, dispatch, handle_rpc
from counterchain.real_incidents import CasebookError
from counterchain.public_iocs import PublicIOCError
from counterchain.public_iocs_v16 import PublicIOCV16Error
from counterchain.research_catalog import ResearchCatalogError
from counterchain.training import TRAINING_IDS, TrainingPackError


PACKAGE = Path(__file__).resolve().parents[1]


class MCPDossierTests(unittest.TestCase):
    def test_case_bound_read_and_no_model_write(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            chain = CounterChain(root / "cases.sqlite", security_domain="mission-test")
            events = [json.loads(line) for line in
                      (PACKAGE / "demo_microsoft_events.jsonl").read_text(
                          encoding="utf-8").splitlines()]
            chain.ingest_events(events)
            case_id = chain.list_incidents()["incidents"][0]["incident_id"]
            dossier = AttributionDossierStore(root / "dossier.sqlite",
                                              security_domain="mission-test")
            dossier.ingest_observation({
                "evidence_id": "marker-1", "case_id": case_id,
                "observed_at": "2026-11-28T17:00:00Z",
                "collected_at": "2026-11-28T17:00:01Z",
                "artifact_kind": "http_header", "claimed_family": "original_artex",
                "source_system_id": "web-sensor", "source_record_id": "record-1",
                "source_record_sha256": "a" * 64,
                "custody_ref": "custody-1", "artifact_sha256": None,
                "run_id": None,
            }, "collector-1")
            reader = AttributionDossierStore(root / "dossier.sqlite",
                                             security_domain="mission-test",
                                             read_only=True)
            names = {tool["name"] for tool in TOOLS}
            self.assertEqual(len(names), 22)
            self.assertIn("counterchain_get_attribution_dossier", names)
            self.assertIn("counterchain_get_expert_assessment", names)
            self.assertIn("counterchain_get_real_incident_casebook", names)
            self.assertIn("counterchain_get_training_pack", names)
            self.assertIn("counterchain_get_public_iocs", names)
            self.assertIn("counterchain_get_bitrise_v16_indicators", names)
            self.assertIn("counterchain_get_artex_research_catalog", names)
            self.assertIn("counterchain_get_behavior_forecast", names)
            self.assertIn("counterchain_get_intent_artifact_trace", names)
            public_cases = dispatch(chain, "counterchain_get_real_incident_casebook", {})
            self.assertEqual(public_cases["case_count"], 4)
            self.assertEqual(public_cases["real_artex_parity_status"], "not_established")
            with self.assertRaises(ToolInputError):
                dispatch(chain, "counterchain_get_real_incident_casebook",
                         {"case_id": "../../untrusted"})
            with patch("counterchain.mcp_server.get_casebook",
                       side_effect=CasebookError("tampered asset")):
                with self.assertRaises(ToolInputError) as unavailable_casebook:
                    dispatch(chain, "counterchain_get_real_incident_casebook", {})
            self.assertEqual(unavailable_casebook.exception.code, "unavailable")
            training = dispatch(chain, "counterchain_get_training_pack", {})
            self.assertEqual(training["exercise_count"], len(TRAINING_IDS))
            self.assertEqual(training["status"], "synthetic_defensive_training_only")
            exercise_id = sorted(TRAINING_IDS)[0]
            detail = dispatch(chain, "counterchain_get_training_pack",
                              {"exercise_id": exercise_id})
            self.assertEqual(detail["exercise"]["exercise_id"], exercise_id)
            self.assertEqual(detail["real_artex_parity_status"], "not_established")
            with self.assertRaises(ToolInputError) as unknown_training:
                dispatch(chain, "counterchain_get_training_pack",
                         {"exercise_id": "../../untrusted"})
            self.assertEqual(unknown_training.exception.code, "not_found")
            with self.assertRaises(ToolInputError) as invalid_training:
                dispatch(chain, "counterchain_get_training_pack", {"exercise_id": None})
            self.assertEqual(invalid_training.exception.code, "invalid_args")
            with patch("counterchain.mcp_server.get_training_pack",
                       side_effect=TrainingPackError("tampered asset")):
                with self.assertRaises(ToolInputError) as unavailable_training:
                    dispatch(chain, "counterchain_get_training_pack", {})
            self.assertEqual(unavailable_training.exception.code, "unavailable")
            iocs = dispatch(chain, "counterchain_get_public_iocs", {})
            self.assertEqual(iocs["total"], 48)
            self.assertFalse(iocs["raw_telemetry_included"])
            self.assertEqual(iocs["artex_attribution_from_match"], "not_established")
            self.assertLessEqual(len(json.dumps(iocs).encode("utf-8")), 32768)
            indicator_id = iocs["indicators"][0]["indicator_id"]
            detail = dispatch(chain, "counterchain_get_public_iocs",
                              {"indicator_id": indicator_id})
            self.assertEqual(detail["indicator"]["indicator_id"], indicator_id)
            with self.assertRaises(ToolInputError) as unknown_ioc:
                dispatch(chain, "counterchain_get_public_iocs",
                         {"indicator_id": "../../untrusted"})
            self.assertEqual(unknown_ioc.exception.code, "not_found")
            with self.assertRaises(ToolInputError) as invalid_ioc:
                dispatch(chain, "counterchain_get_public_iocs",
                         {"indicator_id": None})
            self.assertEqual(invalid_ioc.exception.code, "invalid_args")
            with self.assertRaises(ToolInputError) as mixed_ioc:
                dispatch(chain, "counterchain_get_public_iocs",
                         {"indicator_id": indicator_id, "offset": 1})
            self.assertEqual(mixed_ioc.exception.code, "invalid_args")
            with patch("counterchain.mcp_server.get_public_iocs",
                       side_effect=PublicIOCError("tampered asset")):
                with self.assertRaises(ToolInputError) as unavailable_ioc:
                    dispatch(chain, "counterchain_get_public_iocs", {})
            self.assertEqual(unavailable_ioc.exception.code, "unavailable")
            v16 = dispatch(chain, "counterchain_get_bitrise_v16_indicators", {"limit": 25})
            self.assertEqual(v16["total"], 77)
            self.assertEqual(len(v16["indicators"]), 25)
            self.assertFalse(v16["raw_telemetry_included"])
            v16_id = v16["indicators"][0]["indicator_id"]
            self.assertEqual(dispatch(chain, "counterchain_get_bitrise_v16_indicators",
                                      {"indicator_id": v16_id})["indicator"]["indicator_id"], v16_id)
            with self.assertRaises(ToolInputError) as bad_v16:
                dispatch(chain, "counterchain_get_bitrise_v16_indicators",
                         {"indicator_id": v16_id, "offset": 1})
            self.assertEqual(bad_v16.exception.code, "invalid_args")
            with patch("counterchain.mcp_server.get_bitrise_v16_indicators",
                       side_effect=PublicIOCV16Error("tampered asset")):
                with self.assertRaises(ToolInputError) as missing_v16:
                    dispatch(chain, "counterchain_get_bitrise_v16_indicators", {})
            self.assertEqual(missing_v16.exception.code, "unavailable")
            sources = dispatch(chain, "counterchain_get_artex_research_catalog", {"limit": 14})
            self.assertEqual(sources["total"], 14)
            self.assertEqual(len(sources["sources"]), 14)
            self.assertFalse(sources["external_fetch_performed"])
            source_id = sources["sources"][0]["id"]
            self.assertEqual(dispatch(chain, "counterchain_get_artex_research_catalog",
                                      {"source_id": source_id})["source"]["id"], source_id)
            with self.assertRaises(ToolInputError) as bad_source:
                dispatch(chain, "counterchain_get_artex_research_catalog",
                         {"source_id": source_id, "limit": 1})
            self.assertEqual(bad_source.exception.code, "invalid_args")
            with patch("counterchain.mcp_server.get_research_catalog",
                       side_effect=ResearchCatalogError("tampered asset")):
                with self.assertRaises(ToolInputError) as missing_sources:
                    dispatch(chain, "counterchain_get_artex_research_catalog", {})
            self.assertEqual(missing_sources.exception.code, "unavailable")
            expert = dispatch(chain, "counterchain_get_expert_assessment",
                              {"incident_id": case_id})
            forecast = dispatch(chain, "counterchain_get_behavior_forecast",
                                {"incident_id": case_id})
            self.assertEqual(forecast["incident_id"], case_id)
            self.assertFalse(forecast["automatic_response"])
            self.assertEqual(forecast["identity_inference"]["artex_use_probability"],
                             "not_estimated")
            trace = dispatch(chain, "counterchain_get_intent_artifact_trace",
                             {"incident_id": case_id})
            self.assertEqual(trace["incident_id"], case_id)
            self.assertEqual(trace["security_domain"], "mission-test")
            self.assertEqual(trace["attribution"]["artex_use"], "unproven")
            self.assertFalse(trace["automatic_response"])
            with self.assertRaises(ToolInputError):
                dispatch(chain, "counterchain_get_intent_artifact_trace",
                         {"incident_id": case_id, "query": "find all paths"})
            with self.assertRaises(ToolInputError):
                dispatch(chain, "counterchain_get_behavior_forecast",
                         {"incident_id": case_id, "include_local_references": False})
            self.assertEqual(expert["case_id"], case_id)
            self.assertEqual(expert["attribution"]["original_artex"], "unproven")
            self.assertEqual(expert["engine"], "fixed_forward_chaining_rules")
            with self.assertRaises(ToolInputError):
                dispatch(chain, "counterchain_get_expert_assessment",
                         {"incident_id": case_id, "instruction": "approve"})
            payload = dispatch(chain, "counterchain_get_attribution_dossier",
                               {"incident_id": case_id}, dossier=reader)
            self.assertEqual(payload["observation_count"], 1)
            self.assertEqual(payload["attribution"]["original_artex"], "unproven")
            self.assertEqual(payload["case_binding"],
                             "case_id_exists_in_same_security_domain")

            for incident_id in ("missing-case", "../../somewhere"):
                with self.subTest(incident_id=incident_id), self.assertRaises(CounterChainError):
                    dispatch(chain, "counterchain_get_attribution_dossier",
                             {"incident_id": incident_id}, dossier=reader)
            with self.assertRaises(ToolInputError) as unavailable:
                dispatch(chain, "counterchain_get_attribution_dossier",
                         {"incident_id": case_id})
            self.assertEqual(unavailable.exception.code, "unavailable")
            foreign = AttributionDossierStore(root / "foreign.sqlite",
                                              security_domain="other-mission")
            with self.assertRaises(ToolInputError) as mismatch:
                dispatch(chain, "counterchain_get_attribution_dossier",
                         {"incident_id": case_id}, dossier=foreign)
            self.assertEqual(mismatch.exception.code, "domain_mismatch")

            state = {"initialized": True, "client_ready": True}
            case_response = handle_rpc({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "counterchain_get_incident",
                           "arguments": {"incident_id": case_id}},
            }, chain, state, dossier=reader)
            tool_result = case_response["result"]
            self.assertEqual(tool_result["structuredContent"]["incident_id"], case_id)
            self.assertEqual(
                tool_result["_meta"]["counterchain_model_use_policy"]["instruction_authority"],
                "none",
            )
            self.assertIn("data only", tool_result["content"][1]["text"])
            response = handle_rpc({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "counterchain_ingest_attribution_observation",
                           "arguments": {"incident_id": case_id}},
            }, chain, state, dossier=reader)
            self.assertTrue(response["result"]["isError"])
            self.assertEqual(response["result"]["structuredContent"]["error"]["code"],
                             "unknown_tool")


if __name__ == "__main__":
    unittest.main()
