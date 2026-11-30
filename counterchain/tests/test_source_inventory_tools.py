"""Model sees fixed-ID ARTEX source metadata, never copied source bytes."""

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

from counterchain.artex_source_vault import (
    SourceInventoryCatalog, SourceVaultError, copy_local_source,
)
from counterchain.core import CounterChain
from counterchain.mcp_server import TOOLS, ToolInputError, dispatch, handle_rpc


PACKAGE_PARENT = Path(__file__).resolve().parents[2]


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class SourceInventoryToolTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        source = self.root / "local_copy"
        source.mkdir()
        (source / "go.mod").write_text(
            "module example.test/local\nrequire example.test/pkg v1.0.0\n",
            encoding="utf-8",
        )
        (source / "marker.txt").write_text(
            "UNTRUSTED_SOURCE_BODY_DO_NOT_EXPOSE", encoding="utf-8",
        )
        self.vault = self.root / "vaults" / "historical"
        self.receipt = copy_local_source(
            source, self.vault, security_domain="mission-test",
            claimed_family="original_artex", revision_claim="local-test-revision",
            source_ref="synthetic-custody-001",
        )

    def _catalog(self) -> SourceInventoryCatalog:
        return SourceInventoryCatalog([
            ("historical", self.vault, self.receipt["manifest_sha256"]),
        ], security_domain="mission-test")

    def test_mcp_disabled_configured_domain_and_no_source_bytes(self) -> None:
        core = CounterChain(self.root / "cases.sqlite", security_domain="mission-test")
        tool_name = "counterchain_get_artex_source_inventory"
        self.assertIn(tool_name, {item["name"] for item in TOOLS})
        with self.assertRaises(ToolInputError) as unavailable:
            dispatch(core, tool_name, {})
        self.assertEqual(unavailable.exception.code, "unavailable")
        catalog = self._catalog()
        listing = dispatch(core, tool_name, {}, source_inventory=catalog)
        self.assertEqual(listing["source_ids"], ["historical"])
        detail = dispatch(core, tool_name, {"source_id": "historical"},
                          source_inventory=catalog)
        self.assertEqual(detail["claimed_family"], "original_artex")
        self.assertTrue(detail["independent_manifest_anchor_checked"])
        self.assertIn("verified_at", detail)
        self.assertNotIn(str(self.vault), json.dumps(detail))
        self.assertNotIn("UNTRUSTED_SOURCE_BODY_DO_NOT_EXPOSE", json.dumps(detail))
        with self.assertRaises(SourceVaultError):
            dispatch(core, tool_name, {"source_id": "unlisted"},
                     source_inventory=catalog)
        with self.assertRaises(ToolInputError) as invalid:
            dispatch(core, tool_name, {"path": str(self.vault)},
                     source_inventory=catalog)
        self.assertEqual(invalid.exception.code, "invalid_args")
        other = CounterChain(self.root / "other.sqlite", security_domain="other-mission")
        with self.assertRaises(ToolInputError) as mismatch:
            dispatch(other, tool_name, {}, source_inventory=catalog)
        self.assertEqual(mismatch.exception.code, "domain_mismatch")

        response = handle_rpc({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool_name, "arguments": {"source_id": "historical"}},
        }, core, {"initialized": True, "client_ready": True},
            source_inventory=catalog)
        self.assertFalse(response["result"].get("isError", False))
        self.assertEqual(response["result"]["structuredContent"]["source_id"],
                         "historical")

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required for local TLS")
    def test_https_8443_style_role_boundary_and_tampered_startup(self) -> None:
        cert, key = self.root / "cert.pem", self.root / "key.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-days", "1", "-subj", "/CN=localhost",
            "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
            "-keyout", str(key), "-out", str(cert),
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=15)
        key.chmod(0o600)
        tokens: dict[str, str] = {}
        token_files: dict[str, Path] = {}
        for role in ("ingest", "llm", "approver", "verifier"):
            token = secrets.token_urlsafe(48)
            token_file = self.root / f"{role}.token"
            token_file.write_text(token + "\n", encoding="utf-8")
            token_file.chmod(0o600)
            tokens[role], token_files[role] = token, token_file
        port = _free_port()
        command = [
            sys.executable, "-m", "counterchain.https_server",
            "--db", str(self.root / "http-cases.sqlite"),
            "--security-domain", "mission-test",
            "--artex-source-vault", "historical", str(self.vault),
            self.receipt["manifest_sha256"],
            "--certfile", str(cert), "--keyfile", str(key),
            "--ingest-token-file", str(token_files["ingest"]),
            "--llm-token-file", str(token_files["llm"]),
            "--approver-token-file", str(token_files["approver"]),
            "--verifier-token-file", str(token_files["verifier"]),
            "--port", str(port),
        ]
        copied_file = self.vault / "files" / "marker.txt"
        copied_file.write_text("tampered", encoding="utf-8")
        refused = subprocess.run(command, cwd=PACKAGE_PARENT, capture_output=True,
                                 text=True, timeout=5)
        self.assertEqual(refused.returncode, 2)
        self.assertIn("vault", refused.stderr.lower())
        copied_file.write_text("UNTRUSTED_SOURCE_BODY_DO_NOT_EXPOSE", encoding="utf-8")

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
                with urlopen(base + "/ready", context=context, timeout=1):
                    break
            except (OSError, URLError):
                time.sleep(0.1)
        else:
            self.fail("HTTPS source inventory server did not become ready")

        def post(role: str, body: dict) -> tuple[int, dict]:
            request = Request(
                base + "/v1/tools/call", data=json.dumps(body).encode("utf-8"),
                headers={"Content-Type": "application/json",
                         "Authorization": "Bearer " + tokens[role]},
            )
            try:
                with urlopen(request, context=context, timeout=3) as response:
                    return response.status, json.load(response)
            except HTTPError as error:
                return error.code, json.load(error)

        tool = "counterchain_get_artex_source_inventory"
        self.assertEqual(post("ingest", {"name": tool, "arguments": {}})[0], 403)
        status, listed = post("llm", {"name": tool, "arguments": {}})
        self.assertEqual(status, 200)
        self.assertEqual(listed["result"]["source_ids"], ["historical"])
        status, detail = post("llm", {
            "name": tool, "arguments": {"source_id": "historical"},
        })
        self.assertEqual(status, 200)
        self.assertIn("verified_at", detail["result"])
        self.assertEqual(detail["result"]["claimed_family"], "original_artex")
        self.assertNotIn(str(self.vault), json.dumps(detail))
        self.assertNotIn("UNTRUSTED_SOURCE_BODY_DO_NOT_EXPOSE", json.dumps(detail))
        self.assertEqual(post("llm", {
            "name": tool, "arguments": {"path": str(self.vault)},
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
