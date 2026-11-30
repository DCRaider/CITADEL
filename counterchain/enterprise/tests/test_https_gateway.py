"""HTTPS contract for the sharded read and durable journal gateway."""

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
from counterchain.enterprise.fanout import FanoutJournal
from counterchain.enterprise.https_gateway import (
    EnterpriseGatewayServer, _distinct_paths, probe_readiness,
)
from counterchain.enterprise.read_router import (
    ShardedReadRouter, SUPPORTED_TOOL_NAMES,
)


def _event(event_id: str) -> dict:
    return {
        "event_id": event_id, "timestamp": "2026-11-30T12:00:00Z",
        "event_type": "web_request", "target": "portal.demo.invalid",
        "source_ip": "192.0.2.4", "path": "/admin", "http_status": 404,
        "source": "synthetic-web", "source_index": "access",
        "source_type": "web",
    }


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL required for HTTPS test")
class EnterpriseHTTPTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        cert, key = root / "cert.pem", root / "key.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-days", "1", "-subj", "/CN=localhost",
            "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
            "-keyout", str(key), "-out", str(cert),
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=15)
        self.client = ssl.create_default_context(cafile=str(cert))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(cert), str(key))
        self.tokens = {role: secrets.token_urlsafe(48) for role in ("llm", "ingest")}
        self.journal = FanoutJournal.initialize(
            root / "journal" / "fanout.sqlite", security_domain="mission-a",
            case_dir=root / "cases", rapid_dir=root / "rapid", partitions=2,
            max_events=1, max_pending_deliveries=2,
        )
        self.router = ShardedReadRouter({
            f"case-{i:02d}": CounterChain(self.journal.verify_sink(i, "case"),
                                            read_only=True, security_domain="mission-a")
            for i in range(self.journal.partitions)
        }, security_domain="mission-a")
        self.server = EnterpriseGatewayServer(
            ("127.0.0.1", 0), self.router, self.journal, self.tokens, context,
            producer_id="splunk-feed",
        )
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"https://127.0.0.1:{self.server.server_port}"

    def request(self, path: str, role: str | None = None, body: dict | None = None,
                *, method: str | None = None) -> tuple[int, dict]:
        data = None if body is None else json.dumps(body).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if role is not None:
            headers["Authorization"] = "Bearer " + self.tokens[role]
        request = Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urlopen(request, context=self.client, timeout=5) as response:
                return response.status, json.load(response)
        except HTTPError as error:
            return error.code, json.load(error)

    def test_read_only_tool_subset_and_role_separation(self) -> None:
        status, ready = self.request("/ready")
        self.assertEqual(status, 200)
        self.assertTrue(ready["read_ready"])
        self.assertTrue(ready["delivery_ready"])
        self.assertEqual(ready["coverage_status"], "unknown")
        self.assertEqual(self.request("/health")[0], 200)
        status, listed = self.request("/v1/tools/list", "llm")
        self.assertEqual(status, 200)
        self.assertEqual({tool["name"] for tool in listed["tools"]}, SUPPORTED_TOOL_NAMES)
        self.assertEqual(listed["model_use_policy"]["instruction_authority"], "none")
        self.assertEqual(listed["model_use_policy"]["sharded_behavior_forecast"],
                         "cited_watches_only_no_numeric_estimates")
        self.assertEqual(self.request("/v1/tools/list", "ingest")[0], 403)
        status, coverage = self.request("/v1/tools/call", "llm", {
            "name": "counterchain_get_coverage", "arguments": {},
        })
        self.assertEqual(status, 200)
        self.assertEqual(coverage["result"]["security_domain"], "mission-a")
        self.assertEqual(self.request("/v1/tools/call", "ingest", {
            "name": "counterchain_get_coverage", "arguments": {},
        })[0], 403)
        self.assertEqual(self.request("/v1/tools/call", "llm", {
            "name": "counterchain_record_response_decision", "arguments": {},
        })[0], 400)
        self.assertEqual(self.request("/v1/operator/response-decisions", "llm", {})[0],
                         404)
        self.assertEqual(self.request("/v1/tools/call", "llm", method="PUT")[0], 405)
        self.assertEqual(self.request("/v1/ingest/events", "llm", {
            "producer_id": "source", "batch_id": "1", "events": [_event("e1")],
        })[0], 403)
        self.assertEqual(self.request("/v1/ingest/events", "ingest", {
            "producer_id": "spoofed-producer", "batch_id": "1",
            "events": [_event("e1")],
        })[0], 403)
        self.assertEqual(self.journal.status()["events_stored"], 0)

    def test_ready_uses_bounded_journal_probe_without_detailed_status(self) -> None:
        with patch.object(self.journal, "status",
                          side_effect=AssertionError("delivery history scan")):
            status, payload = self.request("/ready")
        self.assertEqual(status, 200)
        self.assertTrue(payload["ingest_ready"])
        self.assertTrue(payload["delivery_ready"])

    def test_journal_admission_replay_backpressure_and_readiness(self) -> None:
        batch = {"producer_id": "splunk-feed", "batch_id": "export-001",
                 "events": [_event("web-1")]}
        status, admitted = self.request("/v1/ingest/events", "ingest", batch)
        self.assertEqual(status, 200)
        self.assertEqual(admitted["result"]["accepted"], 1)
        self.assertEqual(admitted["admission"], "durable_journal_only")
        self.assertEqual(admitted["sink_delivery"], "pending_or_separately_acked")
        self.assertEqual(self.journal.status()["events_stored"], 1)
        self.assertEqual(self.router.get_coverage()["events_total"], 0)
        status, replayed = self.request("/v1/ingest/events", "ingest", batch)
        self.assertEqual(status, 200)
        self.assertTrue(replayed["result"]["idempotent_batch_replay"])
        self.assertEqual(replayed["result"]["duplicates"], 1)
        status, error = self.request("/v1/ingest/events", "ingest", {
            "producer_id": "splunk-feed", "batch_id": "export-002",
            "events": [_event("web-2")],
        })
        self.assertEqual(status, 507)
        self.assertEqual(error["error"]["code"], "capacity")
        status, readiness = self.request("/ready")
        self.assertEqual(status, 503)
        self.assertTrue(readiness["read_ready"])
        self.assertFalse(readiness["ingest_ready"])
        self.assertTrue(readiness["backpressure"])

    def test_bounded_ingest_admission_reports_retry(self) -> None:
        slots = self.server._incident_ingest_slots
        self.assertTrue(slots.acquire(blocking=False))
        self.assertTrue(slots.acquire(blocking=False))
        try:
            status, payload = self.request("/v1/ingest/events", "ingest", {
                "producer_id": "splunk-feed", "batch_id": "busy-batch",
                "events": [_event("busy-event")],
            })
            self.assertEqual(status, 503)
            self.assertEqual(payload["error"]["code"], "ingest_busy")
            self.assertEqual(self.journal.status()["events_stored"], 0)
        finally:
            slots.release()
            slots.release()

    def test_invalid_telemetry_not_echoed_and_path_pin(self) -> None:
        status, error = self.request("/v1/ingest/events", "ingest", {
            "producer_id": "splunk-feed", "batch_id": "batch-x",
            "events": [{**_event("bad-id"), "target": "SECRET-TELEMETRY",
                        "event_type": "invalid"}],
        })
        self.assertEqual(status, 400)
        self.assertNotIn("SECRET-TELEMETRY", json.dumps(error))
        self.assertEqual(self.journal.status()["events_stored"], 0)
        with self.assertRaises(ValueError):
            _distinct_paths([self.journal.db_path, self.journal.db_path])
        same_reader = next(iter(self.router.shards.values()))
        with self.assertRaises(ValueError):
            ShardedReadRouter({"one": same_reader, "two": same_reader},
                              security_domain="mission-a")
        with self.assertRaises(ValueError):
            EnterpriseGatewayServer(("127.0.0.1", 0), self.router,
                                    self.journal, {"llm": "x" * 32,
                                                   "ingest": "x" * 32},
                                    self.server.tls_context,
                                    producer_id="splunk-feed")

    def test_swapped_sink_fails_closed_on_read_and_ingest(self) -> None:
        original = self.journal.sink_path(0, "case")
        replaced = original.with_suffix(".replaced")
        original.rename(replaced)
        try:
            CounterChain(original, security_domain="mission-a")
            with self.assertRaises(ValueError):
                EnterpriseGatewayServer(("127.0.0.1", 0), self.router,
                                        self.journal, self.tokens,
                                        self.server.tls_context,
                                        producer_id="splunk-feed")
            status, error = self.request("/v1/tools/call", "llm", {
                "name": "counterchain_get_coverage", "arguments": {},
            })
            self.assertEqual(status, 503)
            self.assertEqual(error["error"]["code"], "sink_unavailable")
            status, error = self.request("/v1/ingest/events", "ingest", {
                "producer_id": "splunk-feed", "batch_id": "replaced-sink",
                "events": [_event("web-new")],
            })
            self.assertEqual(status, 503)
            self.assertEqual(error["error"]["code"], "sink_unavailable")
            self.assertEqual(self.request("/ready")[0], 503)
        finally:
            original.unlink()
            replaced.rename(original)

    def test_readiness_reports_failed_shard_without_case_data(self) -> None:
        shard = next(iter(self.router.shards.values()))
        original = shard.is_ready
        try:
            shard.is_ready = lambda: (_ for _ in ()).throw(RuntimeError("private path"))
            status, payload = probe_readiness(self.router, self.journal)
            self.assertEqual(status, 503)
            self.assertFalse(payload["read_ready"])
            self.assertIn("unavailable", payload["shards"].values())
            self.assertNotIn("private path", json.dumps(payload))
        finally:
            shard.is_ready = original


if __name__ == "__main__":
    unittest.main()
