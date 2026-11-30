"""Operator lifecycle checks: strict config, no-proxy TLS reads, real MCP."""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import tempfile
from threading import Thread
import unittest
from unittest.mock import patch
import urllib.request

from boundarywatch.core import BoundaryWatch
from boundarywatch.tool_api import TOOL_SCHEMAS as WATCH_TOOLS
from counterchain.core import CounterChain
from counterchain.https_server import CounterChainHTTPServer
from counterchain.mcp_server import TOOLS as CHAIN_TOOLS
from counterchain.model_use_policy import model_use_policy
from counterchain import operator_deploy as deploy


def sample(root: Path) -> dict:
    return {
        "schema_version": 1,
        "security_domain": "mission-a",
        "host": "127.0.0.1",
        "port": 8443,
        "incident_db": str(root / "case.sqlite"),
        "lab_db": None,
        "lab_security_domain": None,
        "dossier_db": None,
        "boundarywatch_db": str(root / "watch.sqlite"),
        "certfile": str(root / "cert.pem"),
        "keyfile": str(root / "key.pem"),
        "trustfile": str(root / "ca.pem"),
        "tokens": {
            "ingest": str(root / "ingest.token"),
            "llm": str(root / "llm.token"),
            "approver": str(root / "approver.token"),
            "verifier": str(root / "verifier.token"),
            "boundarywatch_policy_ingest": str(root / "watch-policy.token"),
            "boundarywatch_sensor_ingest": str(root / "watch-sensor.token"),
        },
        "identities": {
            "approver_id": "operator-a", "verifier_id": "operator-b",
            "ingest_id": "feed-a", "dossier_collector_id": "collector-a",
            "dossier_reviewer_id": "reviewer-a",
        },
        "source_vaults": [],
    }


class OperatorDeployTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.root.chmod(0o700)
        self.config_path = self.root / "operator.json"
        self.config = sample(self.root)

    def write_config(self, *, raw: str | None = None) -> None:
        self.config_path.write_text(raw if raw is not None
                                    else json.dumps(self.config), encoding="utf-8")
        self.config_path.chmod(0o600)

    def test_private_strict_config_and_distinct_roles(self) -> None:
        self.write_config()
        loaded = deploy.load_config(self.config_path)
        self.assertEqual(loaded["port"], 8443)
        self.config_path.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "private"):
            deploy.load_config(self.config_path)
        self.config_path.chmod(0o600)
        self.config["tokens"]["verifier"] = self.config["tokens"]["approver"]
        self.write_config()
        with self.assertRaisesRegex(ValueError, "distinct file paths"):
            deploy.load_config(self.config_path)

    def test_rejects_duplicate_keys_and_non_loopback(self) -> None:
        self.write_config(raw='{"schema_version":1,"schema_version":1}')
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            deploy.load_config(self.config_path)
        self.write_config(raw='{"schema_version":NaN}')
        with self.assertRaisesRegex(ValueError, "Non-finite"):
            deploy.load_config(self.config_path)
        self.config["host"] = "0.0.0.0"
        self.write_config()
        with self.assertRaisesRegex(ValueError, "loopback"):
            deploy.load_config(self.config_path)
        self.config["host"] = "127.0.0.1"
        self.config["tokens"]["llm"] = []
        self.write_config()
        with self.assertRaisesRegex(ValueError, "absolute path"):
            deploy.load_config(self.config_path)

    def test_https_command_has_explicit_roles_and_8443(self) -> None:
        self.write_config()
        loaded = deploy.load_config(self.config_path)
        argv = deploy.https_argv(loaded)
        self.assertIn("--boundarywatch-policy-ingest-token-file", argv)
        self.assertIn("--security-domain", argv)
        self.assertEqual(argv[argv.index("--port") + 1], "8443")
        self.assertNotIn("--trustfile", argv)

    def test_example_lab_domain_matches_store_contract(self) -> None:
        example = json.loads((deploy.PACKAGE_ROOT /
                              "counterchain/operator_config.example.json").read_text())
        self.assertTrue(example["lab_security_domain"].startswith("lab-"))
        self.config["lab_db"] = str(self.root / "lab.sqlite")
        self.config["tokens"]["lab_ingest"] = str(self.root / "lab-ingest.token")
        self.config["lab_security_domain"] = "mission-lab"
        self.write_config()
        with self.assertRaisesRegex(ValueError, "lab-"):
            deploy.load_config(self.config_path)
        self.config["lab_security_domain"] = "lab-mission"
        self.write_config()
        self.assertEqual(deploy.load_config(self.config_path)["lab_security_domain"],
                         "lab-mission")

    def test_https_smoke_bypasses_proxy_and_uses_only_reads(self) -> None:
        self.write_config()
        config = deploy.load_config(self.config_path)
        observed: list[tuple[str, str | None, dict | None]] = []

        def fake_opener(*handlers):
            self.assertIsInstance(handlers[0], urllib.request.ProxyHandler)
            self.assertEqual(handlers[0].proxies, {})
            return object()

        def fake_request(_opener, url, token=None, body=None):
            observed.append((url, token, body))
            if url.endswith("/health"):
                return {"status": "alive"}
            if url.endswith("/ready"):
                return {"status": "ready"}
            if url.endswith("/v1/tools/list"):
                return {"tools": CHAIN_TOOLS + WATCH_TOOLS,
                        "model_use_policy": model_use_policy()}
            return {"result": {"profile": "static"},
                    "model_use_policy": model_use_policy()}

        with patch.object(deploy.ssl, "create_default_context", return_value=object()), \
             patch.object(deploy.urllib.request, "build_opener", side_effect=fake_opener), \
             patch.object(deploy, "_request", side_effect=fake_request), \
             patch.object(deploy, "_read_token", return_value="a" * 32):
            result = deploy.smoke_https(config)
        self.assertEqual(result["tool_count"], len(CHAIN_TOOLS) + len(WATCH_TOOLS))
        self.assertTrue(result["tls_verified"])
        self.assertFalse(result["proxy_used"])
        self.assertEqual(result["writes_sent"], 0)
        self.assertEqual(
            [item[2]["name"] for item in observed if item[2] is not None],
            ["counterchain_get_artex_profile"],
        )

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is needed for TLS smoke")
    def test_real_https_smoke_verifies_tls_and_bypasses_host_proxy(self) -> None:
        self.write_config()
        config = deploy.load_config(self.config_path)
        self.config_path.chmod(0o600)
        cert, key = self.root / "cert.pem", self.root / "key.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-days", "1", "-subj", "/CN=localhost",
            "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
            "-keyout", str(key), "-out", str(cert),
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=15)
        config["trustfile"] = str(cert)
        role_tokens = {
            role: secrets.token_urlsafe(40) for role in config["tokens"]
        }
        for role, token_path in config["tokens"].items():
            path = Path(token_path)
            path.write_text(role_tokens[role], encoding="utf-8")
            path.chmod(0o600)
        trust = self.root / "ca.pem"
        trust.write_bytes(cert.read_bytes())
        trust.chmod(0o666)
        config["trustfile"] = str(trust)
        with self.assertRaisesRegex(ValueError, "TLS certificate"):
            deploy._check_credentials(config)
        trust.chmod(0o600)
        self.assertEqual(len(deploy._check_credentials(config)), len(config["tokens"]))
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(str(cert), str(key))
        chain = CounterChain(config["incident_db"], security_domain="mission-a")
        watch = BoundaryWatch(config["boundarywatch_db"], security_domain="mission-a")
        server = CounterChainHTTPServer(
            ("127.0.0.1", 0), chain, role_tokens,
            "operator-a", "operator-b", "feed-a", tls,
            boundarywatch=watch,
        )
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        config["port"] = server.server_port
        with patch.dict(os.environ, {
            "HTTPS_PROXY": "http://127.0.0.1:1", "HTTP_PROXY": "http://127.0.0.1:1",
            "NO_PROXY": "", "no_proxy": "",
        }):
            result = deploy.smoke_https(config)
        self.assertEqual(result["status"], "https_smoke_passed")
        self.assertEqual(result["tool_count"], len(CHAIN_TOOLS) + len(WATCH_TOOLS))
        self.assertTrue(result["tls_verified"])
        self.assertFalse(result["proxy_used"])

    def test_real_mcp_smoke_is_read_only(self) -> None:
        self.write_config()
        config = deploy.load_config(self.config_path)
        CounterChain(config["incident_db"], security_domain="mission-a")
        BoundaryWatch(config["boundarywatch_db"], security_domain="mission-a")
        result = deploy.smoke_mcp(config)
        self.assertEqual(result["counterchain_read_tools"], len(CHAIN_TOOLS))
        self.assertEqual(result["boundarywatch_read_tools"], len(WATCH_TOOLS))
        self.assertEqual(result["writes_sent"], 0)

    def test_init_stores_creates_only_new_private_domain_bound_files(self) -> None:
        self.write_config()
        config = deploy.load_config(self.config_path)
        with patch.object(deploy, "_check_release"), \
             patch.object(deploy, "_check_credentials", return_value={}):
            result = deploy.init_stores(config, "0" * 64)
            self.assertEqual(result["stores_created"],
                             ["boundarywatch_db", "incident_db"])
            self.assertEqual((self.root / "case.sqlite").stat().st_mode & 0o777, 0o600)
            with self.assertRaisesRegex(ValueError, "already exists"):
                deploy.init_stores(config, "0" * 64)
        self.assertEqual(deploy.smoke_mcp(config)["status"], "mcp_smoke_passed")


if __name__ == "__main__":
    unittest.main()
