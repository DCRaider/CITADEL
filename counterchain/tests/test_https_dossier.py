"""HTTPS role and case-binding checks for the optional attribution dossier."""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from counterchain.artex_attribution import AttributionDossierStore


PACKAGE_PARENT = Path(__file__).resolve().parents[2]
PACKAGE_DIR = Path(__file__).resolve().parents[1]


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required for local TLS")
class HTTPSDossierBoundaryTests(unittest.TestCase):
    @staticmethod
    def _stop(process: subprocess.Popen) -> None:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        if process.stderr is not None:
            process.stderr.close()

    def test_dossier_roles_case_binding_and_model_read_only(self) -> None:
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

            tokens: dict[str, str] = {}
            token_files: dict[str, Path] = {}
            for role in ("ingest", "llm", "approver", "verifier",
                         "dossier_ingest", "dossier_reviewer"):
                token = secrets.token_urlsafe(48)
                file = root / f"{role}.token"
                file.write_text(token + "\n", encoding="utf-8")
                file.chmod(0o600)
                tokens[role], token_files[role] = token, file

            port = _free_port()
            command = [
                sys.executable, "-m", "counterchain.https_server",
                "--db", str(root / "incident.db"),
                "--dossier-db", str(root / "dossier.db"),
                "--certfile", str(cert), "--keyfile", str(key),
                "--ingest-token-file", str(token_files["ingest"]),
                "--llm-token-file", str(token_files["llm"]),
                "--approver-token-file", str(token_files["approver"]),
                "--verifier-token-file", str(token_files["verifier"]),
                "--dossier-ingest-token-file", str(token_files["dossier_ingest"]),
                "--dossier-reviewer-token-file", str(token_files["dossier_reviewer"]),
                "--dossier-collector-id", "test-collector",
                "--dossier-reviewer-id", "test-reviewer",
                "--port", str(port),
            ]
            missing_reviewer = subprocess.run(
                [item for item in command if item not in
                 ("--dossier-reviewer-token-file", str(token_files["dossier_reviewer"]))],
                cwd=PACKAGE_PARENT, capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(missing_reviewer.returncode, 2)
            self.assertIn("dossier", missing_reviewer.stderr.lower())

            process = subprocess.Popen(command, cwd=PACKAGE_PARENT,
                                       stdout=subprocess.DEVNULL,
                                       stderr=subprocess.PIPE, text=True)
            self.addCleanup(self._stop, process)
            context = ssl.create_default_context(cafile=str(cert))
            base = f"https://127.0.0.1:{port}"
            for _ in range(40):
                if process.poll() is not None:
                    self.fail(f"HTTPS server exited: {process.stderr.read()}")
                try:
                    with urlopen(base + "/health", context=context, timeout=1):
                        break
                except (OSError, URLError):
                    time.sleep(0.1)
            else:
                self.fail("HTTPS server did not become ready")

            def post(path: str, role: str, body: dict) -> tuple[int, dict]:
                request = Request(
                    base + path, data=json.dumps(body).encode("utf-8"),
                    headers={"Content-Type": "application/json",
                             "Authorization": "Bearer " + tokens[role]},
                )
                try:
                    with urlopen(request, context=context, timeout=3) as response:
                        return response.status, json.load(response)
                except HTTPError as error:
                    return error.code, json.load(error)

            incident_rows = [
                json.loads(line) for line in
                (PACKAGE_DIR / "demo_microsoft_events.jsonl").read_text(
                    encoding="utf-8").splitlines()
            ]
            self.assertEqual(
                post("/v1/ingest/events", "ingest", {"events": incident_rows})[0],
                200,
            )
            status, listed = post("/v1/tools/call", "llm", {
                "name": "counterchain_list_incidents", "arguments": {},
            })
            self.assertEqual(status, 200)
            self.assertEqual(listed["result"]["total"], 1)
            incident_id = listed["result"]["incidents"][0]["incident_id"]
            api_rows = [
                json.loads(line) for line in
                (PACKAGE_DIR / "demo_fbi_events.jsonl").read_text(
                    encoding="utf-8").splitlines()[:8]
            ]
            self.assertEqual(
                post("/v1/ingest/events", "ingest", {"events": api_rows})[0], 200
            )
            status, listed = post("/v1/tools/call", "llm", {
                "name": "counterchain_list_incidents", "arguments": {},
            })
            self.assertEqual(status, 200)
            other_ids = {item["incident_id"] for item in listed["result"]["incidents"]}
            other_ids.remove(incident_id)
            self.assertEqual(len(other_ids), 1)
            other_incident_id = other_ids.pop()

            tool_request = {
                "name": "counterchain_get_attribution_dossier",
                "arguments": {"incident_id": incident_id},
            }
            self.assertEqual(post("/v1/tools/call", "dossier_reviewer", tool_request)[0], 403)
            self.assertEqual(post("/v1/tools/call", "llm", {
                **tool_request, "arguments": {"incident_id": "missing-case"},
            })[0], 404)

            record = {
                "evidence_id": "dossier-evidence-1",
                "case_id": incident_id,
                "observed_at": "2026-11-28T17:00:00Z",
                "collected_at": "2026-11-28T17:00:01Z",
                "artifact_kind": "agent_run_log",
                "claimed_family": "unknown",
                "source_system_id": "sensor-one",
                "source_record_id": "source-record-one",
                "source_record_sha256": "1" * 64,
                "custody_ref": "custody-one",
                "artifact_sha256": None,
                "run_id": "agent-run-one",
            }
            ingest_path = "/v1/ingest/attribution-observations"
            review_path = "/v1/operator/attribution-reviews"
            body = {"record": record}
            self.assertEqual(post(ingest_path, "llm", body)[0], 403)
            self.assertEqual(post(ingest_path, "ingest", body)[0], 403)
            self.assertEqual(post(ingest_path, "dossier_reviewer", body)[0], 403)
            self.assertEqual(post(ingest_path, "dossier_ingest", {
                "record": {**record, "case_id": "missing-case"},
            })[0], 404)
            status, ingested = post(ingest_path, "dossier_ingest", body)
            self.assertEqual(status, 200)
            self.assertTrue(ingested["result"]["accepted"])

            review = {
                "incident_id": incident_id,
                "evidence_id": record["evidence_id"],
                "decision": "accept",
                "checks": ["record_hash_matched", "custody_checked"],
                "review_ref": "review-one",
            }
            self.assertEqual(post(review_path, "llm", review)[0], 403)
            self.assertEqual(post(review_path, "dossier_ingest", review)[0], 403)
            self.assertEqual(post(review_path, "dossier_reviewer", {
                **review, "incident_id": "missing-case",
            })[0], 404)
            self.assertEqual(post(review_path, "dossier_reviewer", {
                **review, "incident_id": other_incident_id,
            })[0], 404)
            status, reviewed = post(review_path, "dossier_reviewer", review)
            self.assertEqual(status, 200)
            self.assertTrue(reviewed["result"]["accepted"])

            status, dossier = post("/v1/tools/call", "llm", tool_request)
            self.assertEqual(status, 200)
            result = dossier["result"]
            self.assertEqual(result["case_id"], incident_id)
            self.assertEqual(result["security_domain"], "local-demo")
            self.assertEqual(result["observation_count"], 1)
            self.assertEqual(result["observations"][0]["collector_id"], "test-collector")
            self.assertEqual(result["observations"][0]["review"]["reviewer_id"], "test-reviewer")
            self.assertEqual(result["attribution"]["ai_use"], "unproven")
            self.assertEqual(result["attribution"]["original_artex"], "unproven")
            foreign_db = root / "foreign-dossier.db"
            AttributionDossierStore(foreign_db, security_domain="other-mission")
            os.replace(foreign_db, root / "dossier.db")
            with self.assertRaises(HTTPError) as unavailable:
                urlopen(base + "/ready", context=context, timeout=3)
            self.assertEqual(unavailable.exception.code, 503)
            self._stop(process)


if __name__ == "__main__":
    unittest.main()
