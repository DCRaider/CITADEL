"""Rapid Guard is a separate, role-bound early-lead store on both read transports."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor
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
from threading import Event, Lock, Thread
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from counterchain.core import CounterChain
from counterchain.https_server import CounterChainHTTPServer, MAX_CONCURRENT_INCIDENT_INGEST
from counterchain.mcp_server import ToolInputError, dispatch
from counterchain import operator_deploy
from counterchain.rapid_guard import RapidGuardStore


PACKAGE_PARENT = Path(__file__).resolve().parents[2]


def _event() -> dict:
    return {
        "event_id": "rapid-integration-1",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_type": "web_request",
        "target": "portal.demo.invalid",
        "source_ip": "192.0.2.44",
        "path": "/admin",
        "http_status": 404,
        "source": "synthetic-web",
        "source_index": "web",
        "source_type": "access",
    }


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class RapidIntegrationTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required for the local TLS test")
    def test_rapid_model_read_and_ready_during_held_repair(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            chain = CounterChain(root / "case.sqlite", security_domain="rapid-test")
            rapid = RapidGuardStore(root / "rapid.sqlite", security_domain="rapid-test")
            first = _event()
            late = _event()
            late["event_id"] = "held-repair-late"
            late["timestamp"] = (
                datetime.fromisoformat(first["timestamp"]) - timedelta(seconds=1)
            ).isoformat()
            rapid.ingest_events([first])
            self.assertEqual(rapid.ingest_events([late])["late_events"], 1)
            cert, key = root / "cert.pem", root / "key.pem"
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "1", "-subj", "/CN=localhost",
                "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
                "-keyout", str(key), "-out", str(cert),
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=15)
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(str(cert), str(key))
            client_context = ssl.create_default_context(cafile=str(cert))
            tokens = {role: secrets.token_urlsafe(48) for role in
                      ("rapid_repair", "llm")}
            server = CounterChainHTTPServer(
                ("127.0.0.1", 0), chain, tokens, "approver", "verifier",
                "ingest", server_context, rapid=rapid,
            )
            server_thread = Thread(target=server.serve_forever, daemon=True)
            server_thread.start()
            base = f"https://127.0.0.1:{server.server_port}"
            entered, release = Event(), Event()
            original_clear = rapid._clear_window

            def held_clear(connection: object, rule: str, key_id: str) -> None:
                entered.set()
                if not release.wait(5):
                    raise RuntimeError("Test repair hold timed out")
                original_clear(connection, rule, key_id)

            rapid._clear_window = held_clear  # type: ignore[method-assign]

            def post_repair() -> tuple[int, dict]:
                request = Request(
                    base + "/v1/operator/rapid-repair",
                    data=b'{"limit_keys":1}',
                    headers={"Content-Type": "application/json",
                             "Authorization": "Bearer " + tokens["rapid_repair"]},
                )
                with urlopen(request, context=client_context, timeout=6) as response:
                    return response.status, json.load(response)

            def model_snapshot() -> tuple[int, dict]:
                request = Request(
                    base + "/v1/tools/call",
                    data=json.dumps({"name": "counterchain_get_rapid_guard",
                                     "arguments": {"limit": 1}}).encode("utf-8"),
                    headers={"Content-Type": "application/json",
                             "Authorization": "Bearer " + tokens["llm"]},
                )
                with urlopen(request, context=client_context, timeout=2) as response:
                    return response.status, json.load(response)

            try:
                with ThreadPoolExecutor(max_workers=1) as pool:
                    repair = pool.submit(post_repair)
                    self.assertTrue(entered.wait(2))
                    with urlopen(base + "/ready", context=client_context,
                                 timeout=2) as response:
                        ready = json.load(response)
                    snapshot_status, snapshot = model_snapshot()
                    self.assertFalse(release.is_set())
                    self.assertEqual(ready["rapid_status"], "repair_pending")
                    self.assertEqual(snapshot_status, 200)
                    self.assertEqual(snapshot["result"]["status"], "repair_pending")
                    release.set()
                    self.assertEqual(repair.result(timeout=3)[0], 200)
                self.assertEqual(model_snapshot()[1]["result"]["status"], "current")
            finally:
                release.set()
                server.shutdown()
                server.server_close()
                server_thread.join(timeout=3)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required for the local TLS test")
    def test_hot_case_lock_does_not_block_rapid_lane(self) -> None:
        self.assertEqual(MAX_CONCURRENT_INCIDENT_INGEST, 2)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            chain = CounterChain(root / "case.sqlite", security_domain="rapid-test")
            rapid = RapidGuardStore(root / "rapid.sqlite", security_domain="rapid-test")
            cert, key = root / "cert.pem", root / "key.pem"
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "1", "-subj", "/CN=localhost",
                "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
                "-keyout", str(key), "-out", str(cert),
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=15)
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(str(cert), str(key))
            client_context = ssl.create_default_context(cafile=str(cert))
            tokens = {role: secrets.token_urlsafe(48) for role in
                      ("ingest", "rapid_ingest", "rapid_repair", "llm")}
            server = CounterChainHTTPServer(
                ("127.0.0.1", 0), chain, tokens, "approver", "verifier",
                "ingest", server_context, rapid=rapid,
            )
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"https://127.0.0.1:{server.server_port}"
            first_entered = Event()
            second_entered = Event()
            release = Event()
            counter_lock = Lock()
            calls = 0
            original = chain.ingest_events

            def blocked_ingest(rows: list[dict]) -> dict:
                nonlocal calls
                with counter_lock:
                    calls += 1
                    number = calls
                if number == 1:
                    with chain._lock:
                        first_entered.set()
                        if not release.wait(5):
                            raise RuntimeError("Test case ingest hold timed out")
                        return original(rows)
                second_entered.set()
                return original(rows)

            chain.ingest_events = blocked_ingest  # type: ignore[method-assign]

            def post(route: str, role: str, body: dict) -> tuple[int, dict]:
                request = Request(
                    base + route, data=json.dumps(body).encode("utf-8"),
                    headers={"Content-Type": "application/json",
                             "Authorization": "Bearer " + tokens[role]},
                )
                try:
                    with urlopen(request, context=client_context, timeout=3) as response:
                        return response.status, json.load(response)
                except HTTPError as error:
                    return error.code, json.load(error)

            def case_body(number: int) -> dict:
                event = _event()
                event["event_id"] = f"case-concurrent-{number}"
                return {"events": [event]}

            try:
                with ThreadPoolExecutor(max_workers=3) as pool:
                    first = pool.submit(post, "/v1/ingest/events", "ingest", case_body(1))
                    self.assertTrue(first_entered.wait(2))
                    second = pool.submit(post, "/v1/ingest/events", "ingest", case_body(2))
                    self.assertTrue(second_entered.wait(2))
                    overloaded = post("/v1/ingest/events", "ingest", case_body(3))
                    self.assertEqual(overloaded[0], 503)
                    self.assertEqual(overloaded[1]["error"]["code"], "ingest_busy")
                    rapid_result = post("/v1/ingest/rapid-events", "rapid_ingest",
                                        {"events": [_event()]})
                    self.assertEqual(rapid_result[0], 200)
                    self.assertFalse(release.is_set())
                    snapshot = post("/v1/tools/call", "llm", {
                        "name": "counterchain_get_rapid_guard", "arguments": {"limit": 1},
                    })
                    self.assertEqual(snapshot[0], 200)
                    self.assertEqual(snapshot[1]["result"]["case_engine_sync"], "not_tracked")
                    release.set()
                    self.assertEqual(first.result(timeout=3)[0], 200)
                    self.assertEqual(second.result(timeout=3)[0], 200)
                self.assertEqual(chain.get_coverage()["events_total"], 2)
            finally:
                release.set()
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)

    def test_operator_config_requires_rapid_roles_and_distinct_store(self) -> None:
        example = Path(__file__).resolve().parents[1] / "operator_config.example.json"
        config = json.loads(example.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "operator.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            path.chmod(0o600)
            loaded = operator_deploy.load_config(path)
            argv = operator_deploy.https_argv(loaded)
            self.assertIn("--rapid-db", argv)
            self.assertIn("--rapid-ingest-token-file", argv)
            self.assertIn("--rapid-repair-token-file", argv)
            config["tokens"].pop("rapid_repair")
            path.write_text(json.dumps(config), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "required token"):
                operator_deploy.load_config(path)

    def test_operator_initializes_and_preflights_separate_rapid_store(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = {
                "security_domain": "rapid-test", "incident_db": str(root / "case.sqlite"),
                "rapid_db": str(root / "rapid.sqlite"), "lab_db": None,
                "dossier_db": None, "boundarywatch_db": None,
                "source_vaults": [], "tokens": {},
            }
            with (patch.object(operator_deploy, "_check_release"),
                  patch.object(operator_deploy, "_check_credentials"),
                  patch.object(operator_deploy, "_check_source_vaults")):
                created = operator_deploy.init_stores(config, "external-digest")
                self.assertEqual(created["stores_created"], ["incident_db", "rapid_db"])
                ready = operator_deploy.preflight(config, "external-digest")
                self.assertIn("rapid_db", ready["stores_checked"])
            rapid = RapidGuardStore(root / "rapid.sqlite", security_domain="rapid-test",
                                    read_only=True)
            self.assertEqual(rapid.get_snapshot()["status"], "current")

    def test_mcp_read_is_separate_from_incident_store(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            chain = CounterChain(root / "case.sqlite", security_domain="rapid-test")
            rapid = RapidGuardStore(root / "rapid.sqlite", security_domain="rapid-test")
            rapid.ingest_events([_event()])
            with self.assertRaises(ToolInputError):
                dispatch(chain, "counterchain_get_rapid_guard", {})
            snapshot = dispatch(chain, "counterchain_get_rapid_guard",
                                {"limit": 1}, rapid=rapid)
            self.assertEqual(snapshot["security_domain"], "rapid-test")
            self.assertEqual(snapshot["case_engine_sync"], "not_tracked")
            self.assertEqual(snapshot["coverage_status"], "unknown")
            self.assertEqual(chain.get_coverage()["events_total"], 0)

    def test_mcp_stdio_lists_and_reads_rapid_guard(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            CounterChain(root / "case.sqlite", security_domain="rapid-test")
            rapid = RapidGuardStore(root / "rapid.sqlite", security_domain="rapid-test")
            rapid.ingest_events([_event()])
            requests = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                 "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                            "clientInfo": {"name": "rapid-test", "version": "1"}}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                 "params": {"name": "counterchain_get_rapid_guard",
                            "arguments": {"limit": 1}}},
            ]
            completed = subprocess.run(
                [sys.executable, "-m", "counterchain.mcp_server",
                 "--db", str(root / "case.sqlite"), "--rapid-db", str(root / "rapid.sqlite"),
                 "--security-domain", "rapid-test"],
                input="".join(json.dumps(row) + "\n" for row in requests),
                text=True, capture_output=True, cwd=PACKAGE_PARENT, timeout=5,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            responses = [json.loads(line) for line in completed.stdout.splitlines()]
            self.assertEqual([row["id"] for row in responses], [1, 2, 3])
            self.assertIn("counterchain_get_rapid_guard",
                          {row["name"] for row in responses[1]["result"]["tools"]})
            payload = responses[2]["result"]["structuredContent"]
            self.assertEqual(payload["case_engine_sync"], "not_tracked")
            self.assertEqual(payload["security_domain"], "rapid-test")

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required for the local TLS test")
    def test_https_rapid_roles_duplicate_and_no_case_forwarding(self) -> None:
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
            token_files: dict[str, Path] = {}
            tokens: dict[str, str] = {}
            for role in ("ingest", "rapid_ingest", "rapid_repair", "llm", "approver", "verifier"):
                tokens[role] = secrets.token_urlsafe(48)
                path = root / f"{role}.token"
                path.write_text(tokens[role] + "\n", encoding="utf-8")
                path.chmod(0o600)
                token_files[role] = path
            port = _free_port()
            command = [
                sys.executable, "-m", "counterchain.https_server",
                "--db", str(root / "case.sqlite"),
                "--rapid-db", str(root / "rapid.sqlite"),
                "--security-domain", "rapid-test",
                "--certfile", str(cert), "--keyfile", str(key),
                "--port", str(port),
            ]
            for role, path in token_files.items():
                command.extend((f"--{role.replace('_', '-')}-token-file", str(path)))
            process = subprocess.Popen(command, cwd=PACKAGE_PARENT,
                                       stdout=subprocess.DEVNULL,
                                       stderr=subprocess.PIPE, text=True)
            self.addCleanup(self._stop_process, process)
            context = ssl.create_default_context(cafile=str(cert))
            base = f"https://127.0.0.1:{port}"
            for _ in range(50):
                if process.poll() is not None:
                    self.fail(f"HTTPS server exited: {process.stderr.read()}")
                try:
                    with urlopen(base + "/ready", context=context, timeout=1):
                        break
                except (OSError, URLError):
                    time.sleep(0.1)
            else:
                self.fail("HTTPS server did not become ready")

            def post(route: str, role: str, body: dict) -> tuple[int, dict]:
                request = Request(
                    base + route, data=json.dumps(body).encode("utf-8"),
                    headers={"Content-Type": "application/json",
                             "Authorization": "Bearer " + tokens[role]},
                )
                try:
                    with urlopen(request, context=context, timeout=3) as response:
                        return response.status, json.load(response)
                except HTTPError as error:
                    return error.code, json.load(error)

            rapid_route = "/v1/ingest/rapid-events"
            repair_route = "/v1/operator/rapid-repair"
            body = {"events": [_event()]}
            self.assertEqual(post(rapid_route, "ingest", body)[0], 403)
            self.assertEqual(post(rapid_route, "llm", body)[0], 403)
            self.assertEqual(post("/v1/ingest/events", "rapid_ingest", body)[0], 403)
            self.assertEqual(post(repair_route, "rapid_ingest", {"limit_keys": 1})[0], 403)
            status, accepted = post(rapid_route, "rapid_ingest", body)
            self.assertEqual(status, 200)
            self.assertEqual(accepted["result"]["accepted"], 1)
            self.assertEqual(accepted["result"]["case_engine_sync"], "not_tracked")
            status, duplicate = post(rapid_route, "rapid_ingest", body)
            self.assertEqual(status, 200)
            self.assertEqual(duplicate["result"]["duplicates"], 1)
            conflict = _event()
            conflict["path"] = "/different"
            self.assertEqual(post(rapid_route, "rapid_ingest", {"events": [conflict]})[0], 409)
            candidate = _event()
            candidate["event_id"] = "rapid-integration-2"
            unsupported = {
                "event_id": "rapid-unsupported-auth", "timestamp": candidate["timestamp"],
                "event_type": "auth", "target": candidate["target"],
                "source_ip": candidate["source_ip"], "actor": "user-a",
                "outcome": "failure",
            }
            rejected_status, rejected = post(rapid_route, "rapid_ingest", {
                "events": [candidate, unsupported],
            })
            self.assertEqual(rejected_status, 400)
            self.assertEqual(rejected["error"]["code"], "invalid_event")
            status, after_rejection = post(rapid_route, "rapid_ingest", {
                "events": [candidate],
            })
            self.assertEqual(status, 200)
            self.assertEqual(after_rejection["result"]["accepted"], 1)
            late = _event()
            late["event_id"] = "rapid-late-observation"
            late["timestamp"] = (
                datetime.fromisoformat(body["events"][0]["timestamp"])
                - timedelta(seconds=1)
            ).isoformat()
            status, late_ack = post(rapid_route, "rapid_ingest", {
                "events": [late],
            })
            self.assertEqual(status, 200)
            self.assertEqual(late_ack["result"]["late_events"], 1)
            self.assertEqual(post(repair_route, "llm", {"limit_keys": 1})[0], 403)
            status, rapid_read = post("/v1/tools/call", "llm", {
                "name": "counterchain_get_rapid_guard", "arguments": {"limit": 1},
            })
            self.assertEqual(status, 200)
            self.assertEqual(rapid_read["result"]["status"], "repair_pending")
            self.assertGreater(rapid_read["result"]["pending_repair_keys"], 0)
            self.assertEqual(rapid_read["result"]["case_engine_sync"], "not_tracked")
            self.assertEqual(rapid_read["result"]["coverage_status"], "unknown")
            self.assertEqual(post(repair_route, "rapid_repair", {"limit_keys": 1})[0], 200)
            status, repaired_read = post("/v1/tools/call", "llm", {
                "name": "counterchain_get_rapid_guard", "arguments": {"limit": 1},
            })
            self.assertEqual(status, 200)
            self.assertEqual(repaired_read["result"]["status"], "current")
            status, case_coverage = post("/v1/tools/call", "llm", {
                "name": "counterchain_get_coverage", "arguments": {},
            })
            self.assertEqual(status, 200)
            self.assertEqual(case_coverage["result"]["events_total"], 0)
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


if __name__ == "__main__":
    unittest.main()
