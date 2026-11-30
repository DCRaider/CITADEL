"""HTTPS role boundary for incident ingest and ARTEX Mirror lab ingest."""

from __future__ import annotations

import hashlib
import http.client
import json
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


PACKAGE_PARENT = Path(__file__).resolve().parents[2]
PACKAGE_DIR = Path(__file__).resolve().parents[1]


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required for the local TLS test")
class HTTPSRoleBoundaryTests(unittest.TestCase):
    def test_separate_incident_and_lab_ingest_credentials(self) -> None:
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
            for role in ("ingest", "lab_ingest", "llm", "approver", "verifier"):
                token = secrets.token_urlsafe(48)
                token_file = root / f"{role}.token"
                token_file.write_text(token + "\n", encoding="utf-8")
                token_file.chmod(0o600)
                tokens[role], token_files[role] = token, token_file

            port = _free_port()
            command = [
                sys.executable, "-m", "counterchain.https_server",
                "--db", str(root / "incident.db"),
                "--lab-db", str(root / "lab.db"),
                "--certfile", str(cert), "--keyfile", str(key),
                "--ingest-token-file", str(token_files["ingest"]),
                "--lab-ingest-token-file", str(token_files["lab_ingest"]),
                "--llm-token-file", str(token_files["llm"]),
                "--approver-token-file", str(token_files["approver"]),
                "--verifier-token-file", str(token_files["verifier"]),
                "--port", str(port),
            ]
            missing_lab_token = subprocess.run(
                [item for item in command if item not in
                 ("--lab-ingest-token-file", str(token_files["lab_ingest"]))],
                cwd=PACKAGE_PARENT, capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(missing_lab_token.returncode, 2)
            self.assertIn("--lab-db and --lab-ingest-token-file",
                          missing_lab_token.stderr)

            process = subprocess.Popen(command, cwd=PACKAGE_PARENT,
                                       stdout=subprocess.DEVNULL,
                                       stderr=subprocess.PIPE, text=True)
            self.addCleanup(self._stop_process, process)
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
                request = Request(base + path, data=json.dumps(body).encode("utf-8"),
                                  headers={"Content-Type": "application/json",
                                           "Authorization": "Bearer " + tokens[role]})
                try:
                    with urlopen(request, context=context, timeout=3) as response:
                        return response.status, json.load(response)
                except HTTPError as error:
                    return error.code, json.load(error)

            # Two Content-Type fields can be interpreted differently by a
            # gateway and the origin. Reject them before dispatching any tool.
            duplicate_body = json.dumps({
                "name": "counterchain_get_coverage", "arguments": {},
            }).encode("utf-8")
            connection = http.client.HTTPSConnection(
                "127.0.0.1", port, context=context, timeout=3,
            )
            try:
                connection.putrequest("POST", "/v1/tools/call")
                connection.putheader("Authorization", "Bearer " + tokens["llm"])
                connection.putheader("Content-Type", "application/json")
                connection.putheader("Content-Type", "text/plain")
                connection.putheader("Content-Length", str(len(duplicate_body)))
                connection.endheaders(duplicate_body)
                duplicate_response = connection.getresponse()
                self.assertEqual(duplicate_response.status, 400)
                self.assertEqual(json.load(duplicate_response)["error"]["code"],
                                 "invalid_request")
            finally:
                connection.close()

            incident_path = "/v1/ingest/events"
            lab_path = "/v1/ingest/lab-runs"
            incident_event = json.loads((PACKAGE_DIR / "demo_events.jsonl")
                                        .read_text(encoding="utf-8").splitlines()[0])
            incident_body = {"events": [incident_event]}
            lab_row = {
                "event_id": "lab:event:1", "timestamp": "2026-11-28T12:00:00Z",
                "category": "surface_probe", "actor": "synthetic-actor",
                "target": "lab-host", "outcome": "blocked", "source_ref": "fixture:1",
                "source_record_sha256": "0" * 64,
            }
            observations = [lab_row]
            capture = json.dumps(observations, sort_keys=True, separators=(",", ":"),
                                 ensure_ascii=False, allow_nan=False).encode("utf-8")
            manifest = {
                "run_id": "lab-run-1", "scenario_id": "role-boundary",
                "source_kind": "synthetic", "source_revision": "fixture-v1",
                "collector_id": "local-test", "authorization_ref": "local-test",
                "started_at": "2026-11-28T12:00:00Z",
                "ended_at": "2026-11-28T12:01:00Z", "scope_targets": ["lab-host"],
                "capture_sha256": hashlib.sha256(capture).hexdigest(),
                "expected_event_count": 1,
            }
            lab_body = {"manifest": manifest, "observations": observations}

            self.assertEqual(post(lab_path, "ingest", lab_body)[0], 403)
            self.assertEqual(post(incident_path, "lab_ingest", incident_body)[0], 403)
            self.assertEqual(post(incident_path, "llm", incident_body)[0], 403)
            self.assertEqual(post(lab_path, "llm", lab_body)[0], 403)
            self.assertEqual(post(incident_path, "ingest", incident_body)[0], 200)
            self.assertEqual(post(lab_path, "lab_ingest", lab_body)[0], 200)
            microsoft_events = [
                json.loads(line) for line in
                (PACKAGE_DIR / "demo_microsoft_events.jsonl").read_text(
                    encoding="utf-8").splitlines()
            ]
            self.assertEqual(post(incident_path, "ingest", {"events": microsoft_events})[0], 200)
            status, listed = post("/v1/tools/call", "llm", {
                "name": "counterchain_list_incidents", "arguments": {},
            })
            self.assertEqual(status, 200)
            self.assertGreater(listed["result"]["total"], 0)
            incident_id = listed["result"]["incidents"][0]["incident_id"]
            status, assessed = post("/v1/tools/call", "llm", {
                "name": "counterchain_get_ai_adversary_assessment",
                "arguments": {"incident_id": incident_id},
            })
            self.assertEqual(status, 200)
            self.assertEqual(assessed["result"]["attribution"]["artex_use"], "unproven")
            self.assertEqual(assessed["result"]["attribution"]["ai_use"], "unproven")
            self._stop_process(process)

    @staticmethod
    def _stop_process(process: subprocess.Popen) -> None:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        if process.stderr is not None:
            process.stderr.close()
