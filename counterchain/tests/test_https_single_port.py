"""One 8443 HTTPS entry point keeps both products and ingest roles separate."""

from __future__ import annotations

import json
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from counterchain.core import CounterChain
from counterchain.https_server import CounterChainHTTPServer, BoundaryWatch
from counterchain.mcp_server import TOOLS as MCP_TOOLS
from counterchain.real_incidents import CasebookError
from counterchain.public_iocs import PublicIOCError
from counterchain.public_iocs_v16 import PublicIOCV16Error
from counterchain.research_catalog import ResearchCatalogError
from counterchain.training import TRAINING_IDS, TrainingPackError

if BoundaryWatch is not None:
    from boundarywatch.core import BoundaryWatch as BoundaryWatchStore


PACKAGE_PARENT = Path(__file__).resolve().parents[2]


@unittest.skipUnless(BoundaryWatch is not None and shutil.which("openssl"),
                     "Combined package and OpenSSL are required")
class SinglePortTests(unittest.TestCase):
    def test_namespaced_reads_and_separate_write_roles(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cert, key = root / "cert.pem", root / "key.pem"
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "1", "-subj", "/CN=localhost",
                "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
                "-keyout", str(key), "-out", str(cert),
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=15)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(cert), str(key))
            client = ssl.create_default_context(cafile=str(cert))
            tokens = {
                role: secrets.token_urlsafe(48)
                for role in ("ingest", "llm", "approver", "verifier",
                             "boundarywatch_policy_ingest", "boundarywatch_sensor_ingest",
                             "boundarywatch_demo_ingest")
            }
            chain = CounterChain(root / "incidents.sqlite")
            watch = BoundaryWatchStore(root / "posture.sqlite")
            server = CounterChainHTTPServer(
                ("127.0.0.1", 0), chain, tokens,
                "approved-person", "different-verifier", "feed-producer",
                context, boundarywatch=watch,
            )
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(thread.join, 5)
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            base = f"https://127.0.0.1:{server.server_port}"

            def request(path: str, role: str, body: dict | None = None) -> tuple[int, dict]:
                data = None if body is None else json.dumps(body).encode("utf-8")
                req = Request(base + path, data=data, headers={
                    "Authorization": "Bearer " + tokens[role],
                    "Content-Type": "application/json",
                })
                try:
                    with urlopen(req, context=client, timeout=5) as response:
                        return response.status, json.load(response)
                except HTTPError as error:
                    return error.code, json.load(error)

            status, listed = request("/v1/tools/list", "llm")
            self.assertEqual(status, 200)
            self.assertEqual(listed["model_use_policy"]["instruction_authority"], "none")
            names = {tool["name"] for tool in listed["tools"]}
            self.assertEqual(len(names), 28)
            self.assertEqual(
                {name for name in names if name.startswith("counterchain_")},
                {tool["name"] for tool in MCP_TOOLS},
            )
            self.assertIn("counterchain_get_artex_profile", names)
            self.assertIn("counterchain_get_artex_source_inventory", names)
            self.assertIn("counterchain_get_real_incident_casebook", names)
            self.assertIn("counterchain_get_training_pack", names)
            self.assertIn("counterchain_get_public_iocs", names)
            self.assertIn("counterchain_get_bitrise_v16_indicators", names)
            self.assertIn("counterchain_get_artex_research_catalog", names)
            self.assertIn("counterchain_get_behavior_forecast", names)
            self.assertIn("counterchain_get_intent_artifact_trace", names)
            self.assertIn("boundarywatch_get_finding", names)
            self.assertEqual(request("/v1/tools/list", "ingest")[0], 403)
            status, casebook = request("/v1/tools/call", "llm", {
                "name": "counterchain_get_real_incident_casebook",
                "arguments": {"case_id": "divd_2026"},
            })
            self.assertEqual(status, 200)
            self.assertEqual(casebook["result"]["case"]["case_id"], "divd_2026")
            self.assertEqual(casebook["result"]["real_artex_parity_status"],
                             "not_established")
            self.assertLessEqual(len(json.dumps(casebook["result"]).encode()), 32768)
            self.assertEqual(request("/v1/tools/call", "llm", {
                "name": "counterchain_get_real_incident_casebook",
                "arguments": {"case_id": "../../untrusted"},
            })[0], 404)
            exercise_id = sorted(TRAINING_IDS)[0]
            status, training = request("/v1/tools/call", "llm", {
                "name": "counterchain_get_training_pack",
                "arguments": {"exercise_id": exercise_id},
            })
            self.assertEqual(status, 200)
            self.assertEqual(training["result"]["exercise"]["exercise_id"], exercise_id)
            self.assertEqual(training["result"]["status"],
                             "synthetic_defensive_training_only")
            self.assertLessEqual(len(json.dumps(training["result"]).encode()), 32768)
            self.assertEqual(request("/v1/tools/call", "llm", {
                "name": "counterchain_get_training_pack",
                "arguments": {"exercise_id": "../../untrusted"},
            })[0], 404)
            self.assertEqual(request("/v1/tools/call", "llm", {
                "name": "counterchain_get_training_pack",
                "arguments": {"exercise_id": None},
            })[0], 400)
            status, iocs = request("/v1/tools/call", "llm", {
                "name": "counterchain_get_public_iocs", "arguments": {"limit": 25},
            })
            self.assertEqual(status, 200)
            self.assertEqual(iocs["result"]["total"], 48)
            self.assertEqual(len(iocs["result"]["indicators"]), 25)
            self.assertFalse(iocs["result"]["raw_telemetry_included"])
            self.assertLessEqual(len(json.dumps(iocs["result"]).encode()), 32768)
            indicator_id = iocs["result"]["indicators"][0]["indicator_id"]
            status, detail = request("/v1/tools/call", "llm", {
                "name": "counterchain_get_public_iocs",
                "arguments": {"indicator_id": indicator_id},
            })
            self.assertEqual(status, 200)
            self.assertEqual(detail["result"]["indicator"]["indicator_id"], indicator_id)
            self.assertEqual(request("/v1/tools/call", "llm", {
                "name": "counterchain_get_public_iocs",
                "arguments": {"indicator_id": "../../untrusted"},
            })[0], 404)
            self.assertEqual(request("/v1/tools/call", "llm", {
                "name": "counterchain_get_public_iocs",
                "arguments": {"indicator_id": indicator_id, "offset": 1},
            })[0], 400)
            status, v16 = request("/v1/tools/call", "llm", {
                "name": "counterchain_get_bitrise_v16_indicators",
                "arguments": {"limit": 25},
            })
            self.assertEqual(status, 200)
            self.assertEqual(v16["result"]["total"], 77)
            self.assertEqual(len(v16["result"]["indicators"]), 25)
            self.assertFalse(v16["result"]["raw_telemetry_included"])
            v16_id = v16["result"]["indicators"][0]["indicator_id"]
            self.assertEqual(request("/v1/tools/call", "llm", {
                "name": "counterchain_get_bitrise_v16_indicators",
                "arguments": {"indicator_id": v16_id},
            })[1]["result"]["indicator"]["indicator_id"], v16_id)
            self.assertEqual(request("/v1/tools/call", "llm", {
                "name": "counterchain_get_bitrise_v16_indicators",
                "arguments": {"indicator_id": v16_id, "offset": 1},
            })[0], 400)
            status, sources = request("/v1/tools/call", "llm", {
                "name": "counterchain_get_artex_research_catalog",
                "arguments": {"limit": 14},
            })
            self.assertEqual(status, 200)
            self.assertEqual(sources["result"]["total"], 14)
            self.assertFalse(sources["result"]["external_fetch_performed"])
            source_id = sources["result"]["sources"][0]["id"]
            self.assertEqual(request("/v1/tools/call", "llm", {
                "name": "counterchain_get_artex_research_catalog",
                "arguments": {"source_id": source_id},
            })[1]["result"]["source"]["id"], source_id)
            self.assertEqual(request("/v1/tools/call", "llm", {
                "name": "counterchain_get_artex_research_catalog",
                "arguments": {"source_id": source_id, "limit": 1},
            })[0], 400)

            incident_rows = [json.loads(line) for line in
                             (PACKAGE_PARENT / "counterchain" / "demo_events.jsonl")
                             .read_text(encoding="utf-8").splitlines()]
            self.assertEqual(request("/v1/ingest/events", "ingest",
                                     {"events": incident_rows})[0], 200)
            status, incidents = request("/v1/tools/call", "llm", {
                "name": "counterchain_list_incidents", "arguments": {},
            })
            self.assertEqual(status, 200)
            incident_id = incidents["result"]["incidents"][0]["incident_id"]
            status, brief = request("/v1/tools/call", "llm", {
                "name": "counterchain_get_case_brief",
                "arguments": {"incident_id": incident_id},
            })
            self.assertEqual(status, 200)
            self.assertEqual(brief["result"]["incident_id"], incident_id)
            self.assertLessEqual(len(json.dumps(brief["result"]).encode("utf-8")), 32768)
            self.assertEqual(brief["result"]["assessment"]["artex_use"], "unproven")
            self.assertIn("counterchain_get_behavior_forecast",
                          brief["result"]["next_read_tools"])
            self.assertIn("counterchain_get_intent_artifact_trace",
                          brief["result"]["next_read_tools"])
            self.assertEqual(brief["model_use_policy"]["instruction_authority"], "none")
            status, forecast = request("/v1/tools/call", "llm", {
                "name": "counterchain_get_behavior_forecast",
                "arguments": {"incident_id": incident_id},
            })
            self.assertEqual(status, 200)
            self.assertEqual(forecast["result"]["incident_id"], incident_id)
            self.assertFalse(forecast["result"]["automatic_response"])
            self.assertEqual(forecast["result"]["identity_inference"]["artex_use_probability"],
                             "not_estimated")
            self.assertEqual(request("/v1/tools/call", "llm", {
                "name": "counterchain_get_behavior_forecast",
                "arguments": {"incident_id": incident_id, "query": "raw SPL"},
            })[0], 400)
            status, trace = request("/v1/tools/call", "llm", {
                "name": "counterchain_get_intent_artifact_trace",
                "arguments": {"incident_id": incident_id},
            })
            self.assertEqual(status, 200)
            self.assertEqual(trace["result"]["incident_id"], incident_id)
            self.assertEqual(trace["result"]["security_domain"], chain.security_domain)
            self.assertFalse(trace["result"]["automatic_response"])
            self.assertEqual(trace["result"]["attribution"]["artex_use"], "unproven")
            self.assertEqual(request("/v1/tools/call", "llm", {
                "name": "counterchain_get_intent_artifact_trace",
                "arguments": {"incident_id": incident_id, "query": "all"},
            })[0], 400)
            status, expert = request("/v1/tools/call", "llm", {
                "name": "counterchain_get_expert_assessment",
                "arguments": {"incident_id": incident_id},
            })
            self.assertEqual(status, 200)
            self.assertEqual(expert["result"]["case_id"], incident_id)
            self.assertEqual(expert["result"]["attribution"]["ai_use"], "unproven")
            self.assertEqual(expert["result"]["engine"], "fixed_forward_chaining_rules")
            self.assertEqual(expert["model_use_policy"]["response_authority"], "none")

            fixture = json.loads((PACKAGE_PARENT / "boundarywatch" /
                                  "demo_snapshots.json").read_text(encoding="utf-8"))
            ingest_path = "/v1/ingest/boundarywatch-demo-snapshots"
            body = fixture["inventory"]
            self.assertEqual(request(ingest_path, "llm", body)[0], 403)
            self.assertEqual(request(ingest_path, "boundarywatch_sensor_ingest", body)[0], 403)
            self.assertEqual(request("/v1/ingest/events", "boundarywatch_demo_ingest",
                                     {"events": []})[0], 403)
            self.assertEqual(request(ingest_path, "boundarywatch_demo_ingest", body)[0], 200)
            self.assertEqual(request(ingest_path, "boundarywatch_demo_ingest",
                                     fixture["observed"])[0], 200)

            status, found = request("/v1/tools/call", "llm", {
                "name": "boundarywatch_list_findings", "arguments": {"lane": "synthetic"},
            })
            self.assertEqual(status, 200)
            self.assertEqual(found["result"]["total"], 6)
            self.assertEqual(found["model_use_policy"]["source_content_trust"],
                             "untrusted_data_only")
            self.assertEqual(request("/v1/tools/call", "llm", {
                "name": "boundarywatch_ingest_snapshot", "arguments": {},
            })[0], 400)
            ready_status, ready_body = request("/ready", "llm")
            self.assertEqual(ready_status, 200)
            self.assertEqual(ready_body["components"], {
                "casebook": "available", "training_pack": "available",
                "public_iocs": "available", "bitrise_v16_indicators": "available",
                "artex_research_catalog": "available",
            })
            with patch("counterchain.https_server.get_casebook",
                       side_effect=CasebookError("tampered asset")):
                ready_status, ready_body = request("/ready", "llm")
                self.assertEqual(ready_status, 200)
                self.assertEqual(ready_body["components"]["casebook"], "unavailable")
                status, error = request("/v1/tools/call", "llm", {
                    "name": "counterchain_get_real_incident_casebook",
                    "arguments": {},
                })
                self.assertEqual(status, 503)
                self.assertEqual(error["error"]["code"], "casebook_unavailable")
            with patch("counterchain.https_server.get_training_pack",
                       side_effect=TrainingPackError("tampered asset")):
                ready_status, ready_body = request("/ready", "llm")
                self.assertEqual(ready_status, 200)
                self.assertEqual(ready_body["components"]["training_pack"], "unavailable")
                status, error = request("/v1/tools/call", "llm", {
                    "name": "counterchain_get_training_pack",
                    "arguments": {},
                })
                self.assertEqual(status, 503)
                self.assertEqual(error["error"]["code"], "training_pack_unavailable")
            with patch("counterchain.https_server.get_public_iocs",
                       side_effect=PublicIOCError("tampered asset")):
                ready_status, ready_body = request("/ready", "llm")
                self.assertEqual(ready_status, 200)
                self.assertEqual(ready_body["components"], {
                    "casebook": "available", "training_pack": "available",
                    "public_iocs": "unavailable", "bitrise_v16_indicators": "available",
                    "artex_research_catalog": "available",
                })
                case_status, case_response = request("/v1/tools/call", "llm", {
                    "name": "counterchain_get_coverage", "arguments": {},
                })
                self.assertEqual(case_status, 200)
                self.assertIn("events_total", case_response["result"])
                status, error = request("/v1/tools/call", "llm", {
                    "name": "counterchain_get_public_iocs", "arguments": {},
                })
                self.assertEqual(status, 503)
                self.assertEqual(error["error"]["code"], "public_iocs_unavailable")
            with patch("counterchain.https_server.get_bitrise_v16_indicators",
                       side_effect=PublicIOCV16Error("tampered asset")):
                self.assertEqual(request("/ready", "llm")[1]["components"]
                                 ["bitrise_v16_indicators"], "unavailable")
                status, error = request("/v1/tools/call", "llm", {
                    "name": "counterchain_get_bitrise_v16_indicators", "arguments": {},
                })
                self.assertEqual(status, 503)
                self.assertEqual(error["error"]["code"], "bitrise_v16_unavailable")
            with patch("counterchain.https_server.get_research_catalog",
                       side_effect=ResearchCatalogError("tampered asset")):
                self.assertEqual(request("/ready", "llm")[1]["components"]
                                 ["artex_research_catalog"], "unavailable")
                status, error = request("/v1/tools/call", "llm", {
                    "name": "counterchain_get_artex_research_catalog", "arguments": {},
                })
                self.assertEqual(status, 503)
                self.assertEqual(error["error"]["code"], "artex_research_unavailable")


if __name__ == "__main__":
    unittest.main()
