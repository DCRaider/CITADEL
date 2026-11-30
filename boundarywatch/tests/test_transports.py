"""BoundaryWatch model-read and credential separation tests."""

from __future__ import annotations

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

from boundarywatch.core import BoundaryWatch
from boundarywatch.mcp_server import handle
from boundarywatch.tool_api import TOOL_SCHEMAS, ToolError, dispatch


PACKAGE = Path(__file__).resolve().parents[1]
PARENT = PACKAGE.parent


def _fixture() -> dict:
    return json.loads((PACKAGE / "demo_snapshots.json").read_text(encoding="utf-8"))


def _port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class ReadToolTests(unittest.TestCase):
    def test_mcp_tools_are_bounded_reads_only(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = BoundaryWatch(Path(directory) / "cases.sqlite")
            fixture = _fixture()
            for name in ("inventory", "observed"):
                bundle = fixture[name]
                store.ingest_snapshot(bundle["manifest"], bundle["records"], authority="demo")
            reader = BoundaryWatch(Path(directory) / "cases.sqlite", read_only=True)
            self.assertEqual(len(TOOL_SCHEMAS), 6)
            self.assertEqual(
                reader.list_findings(lane="synthetic")["total"], 6
            )
            state = {"initialized": False, "client_ready": False}
            before = handle({
                "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {},
            }, reader, state)
            self.assertIn("error", before)
            init = handle({
                "jsonrpc": "2.0", "id": 2, "method": "initialize",
                "params": {"protocolVersion": "2025-11-25"},
            }, reader, state)
            self.assertIn("result", init)
            listed = handle({
                "jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {},
            }, reader, state)
            self.assertEqual(len(listed["result"]["tools"]), 6)
            findings = dispatch(reader, "boundarywatch_list_findings",
                                {"lane": "synthetic"})
            self.assertEqual(findings["total"], 6)
            finding_id = findings["findings"][0]["finding_id"]
            snapshot_id = fixture["observed"]["manifest"]["snapshot_id"]
            calls = (
                ("boundarywatch_get_finding", {"finding_id": finding_id}),
                ("boundarywatch_get_posture", {"lane": "synthetic"}),
                ("boundarywatch_get_coverage", {"lane": "synthetic"}),
                ("boundarywatch_list_snapshots", {"lane": "synthetic"}),
                ("boundarywatch_get_snapshot", {"snapshot_id": snapshot_id}),
            )
            for name, arguments in calls:
                with self.subTest(tool=name):
                    result = handle({
                        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                        "params": {"name": name, "arguments": arguments},
                    }, reader, state)
                    self.assertFalse(result["result"].get("isError"))
                    self.assertIn("structuredContent", result["result"])
            rejected = handle({
                "jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {"name": "boundarywatch_ingest_snapshot", "arguments": {}},
            }, reader, state)
            self.assertTrue(rejected["result"]["isError"])
            with self.assertRaises(ToolError):
                dispatch(reader, "boundarywatch_get_posture",
                         {"lane": "synthetic", "command": "scan"})
            with self.assertRaises(ToolError):
                dispatch(reader, "boundarywatch_get_finding",
                         {"finding_id": finding_id, "path": "/tmp"})


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL is needed for local TLS test")
class HTTPSBoundaryTests(unittest.TestCase):
    def test_distinct_ingest_roles_and_six_read_tools(self) -> None:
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
            tokens = {}
            files = {}
            for role in ("policy_ingest", "sensor_ingest", "demo_ingest", "llm"):
                token = secrets.token_urlsafe(48)
                file = root / (role + ".token")
                file.write_text(token + "\n", encoding="utf-8")
                file.chmod(0o600)
                tokens[role], files[role] = token, file
            command = [
                sys.executable, "-m", "boundarywatch.https_server",
                "--db", str(root / "cases.sqlite"),
                "--certfile", str(cert), "--keyfile", str(key),
                "--policy-ingest-token-file", str(files["policy_ingest"]),
                "--sensor-ingest-token-file", str(files["sensor_ingest"]),
                "--demo-ingest-token-file", str(files["demo_ingest"]),
                "--llm-token-file", str(files["llm"]),
                "--port", str(_port()),
            ]
            port = command[-1]
            process = subprocess.Popen(command, cwd=PARENT,
                                       stdout=subprocess.DEVNULL,
                                       stderr=subprocess.PIPE, text=True)
            self.addCleanup(self._stop, process)
            base = f"https://127.0.0.1:{port}"
            context = ssl.create_default_context(cafile=str(cert))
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
                    headers={"Authorization": "Bearer " + tokens[role],
                             "Content-Type": "application/json"},
                )
                try:
                    with urlopen(request, context=context, timeout=3) as response:
                        return response.status, json.load(response)
                except HTTPError as error:
                    return error.code, json.load(error)

            fixture = _fixture()
            demo_path = "/v1/ingest/demo-snapshots"
            body = fixture["inventory"]
            self.assertEqual(post(demo_path, "llm", body)[0], 403)
            self.assertEqual(post(demo_path, "policy_ingest", body)[0], 403)
            self.assertEqual(post("/v1/ingest/policy-snapshots", "demo_ingest", body)[0], 403)
            self.assertEqual(post("/v1/ingest/sensor-snapshots", "demo_ingest", body)[0], 403)
            self.assertEqual(post("/v1/ingest/policy-snapshots", "policy_ingest", body)[0], 400)
            self.assertEqual(post(demo_path, "demo_ingest", body)[0], 200)
            self.assertEqual(post(demo_path, "demo_ingest", fixture["observed"])[0], 200)

            with urlopen(
                Request(base + "/v1/tools/list",
                        headers={"Authorization": "Bearer " + tokens["llm"]}),
                context=context, timeout=3,
            ) as response:
                listed = json.load(response)
            self.assertEqual(len(listed["tools"]), 6)
            names = {item["name"] for item in listed["tools"]}
            findings = post("/v1/tools/call", "llm", {
                "name": "boundarywatch_list_findings",
                "arguments": {"lane": "synthetic"},
            })
            self.assertEqual(findings[0], 200)
            self.assertEqual(findings[1]["result"]["total"], 6)
            finding_id = findings[1]["result"]["findings"][0]["finding_id"]
            arguments_by_name = {
                "boundarywatch_list_findings": {"lane": "synthetic"},
                "boundarywatch_get_finding": {"finding_id": finding_id},
                "boundarywatch_get_posture": {"lane": "synthetic"},
                "boundarywatch_get_coverage": {"lane": "synthetic"},
                "boundarywatch_list_snapshots": {"lane": "synthetic"},
                "boundarywatch_get_snapshot": {
                    "snapshot_id": fixture["observed"]["manifest"]["snapshot_id"]
                },
            }
            self.assertEqual(names, set(arguments_by_name))
            for name, arguments in arguments_by_name.items():
                with self.subTest(tool=name):
                    status, payload = post("/v1/tools/call", "llm", {
                        "name": name, "arguments": arguments,
                    })
                    self.assertEqual(status, 200)
                    self.assertIn("result", payload)
            self.assertEqual(post("/v1/tools/call", "demo_ingest", {
                "name": "boundarywatch_get_posture", "arguments": {},
            })[0], 403)
            self.assertEqual(post("/v1/tools/call", "llm", {
                "name": "boundarywatch_ingest_snapshot", "arguments": {},
            })[0], 400)
            self._stop(process)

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


if __name__ == "__main__":
    unittest.main()
