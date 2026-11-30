"""An idle TLS client must not monopolize the combined HTTPS listener."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
from threading import BoundedSemaphore, Event, Thread
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from counterchain.core import CounterChain, CounterChainError
from counterchain.https_server import CounterChainHTTPServer


class _ObservedServer(CounterChainHTTPServer):
    def __init__(self, *args: object, **kwargs: object) -> None:
        self.worker_entered = Event()
        super().__init__(*args, **kwargs)

    def process_request_thread(self, request: socket.socket,
                               client_address: tuple[str, int]) -> None:
        self.worker_entered.set()
        super().process_request_thread(request, client_address)


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL is required for local TLS")
class HTTPSConcurrencyTests(unittest.TestCase):
    def test_silent_tcp_client_does_not_block_ready(self) -> None:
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
            tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls_context.load_cert_chain(str(cert), str(key))
            server = _ObservedServer(
                ("127.0.0.1", 0), CounterChain(root / "cases.sqlite"),
                {"llm": "A" * 48}, "approver", "verifier", "collector",
                tls_context,
            )
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(thread.join, 5)
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            silent = socket.create_connection(("127.0.0.1", server.server_port), timeout=2)
            try:
                self.assertTrue(server.worker_entered.wait(2))
                client_context = ssl.create_default_context(cafile=str(cert))
                with urlopen(f"https://127.0.0.1:{server.server_port}/ready",
                             context=client_context, timeout=2) as response:
                    self.assertEqual(response.status, 200)
            finally:
                silent.close()

    def test_worker_saturation_returns_retryable_tls_response(self) -> None:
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
            tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls_context.load_cert_chain(str(cert), str(key))
            server = _ObservedServer(
                ("127.0.0.1", 0), CounterChain(root / "cases.sqlite"),
                {"llm": "A" * 48, "ingest": "B" * 48},
                "approver", "verifier", "collector",
                tls_context,
            )
            # Force the overload branch without opening 32 live connections.
            server._connection_slots = BoundedSemaphore(1)
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(thread.join, 5)
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            silent = socket.create_connection(("127.0.0.1", server.server_port), timeout=2)
            try:
                self.assertTrue(server.worker_entered.wait(2))
                client_context = ssl.create_default_context(cafile=str(cert))
                with self.assertRaises(HTTPError) as caught:
                    urlopen(f"https://127.0.0.1:{server.server_port}/ready",
                            context=client_context, timeout=3)
                self.assertEqual(caught.exception.code, 503)
                self.assertEqual(caught.exception.headers["Retry-After"], "1")
                self.assertIn(b'"code":"overloaded"', caught.exception.read())
                self.assertEqual(server.overload_rejections, 1)

                body = json.dumps({"events": [{
                    "event_id": "overload-test-01",
                    "timestamp": "2026-11-28T12:00:00Z",
                    "event_type": "web_request",
                    "source_ip": "192.0.2.10", "target": "demo.example.test",
                    "path": "/probe", "source": "synthetic-overload-test",
                }]}).encode("utf-8")
                ingest = Request(
                    f"https://127.0.0.1:{server.server_port}/v1/ingest/events",
                    data=body,
                    headers={"Content-Type": "application/json",
                             "Authorization": "Bearer " + "B" * 48},
                )
                with self.assertRaises(HTTPError) as post_caught:
                    urlopen(ingest, context=client_context, timeout=3)
                self.assertEqual(post_caught.exception.code, 503)
                self.assertEqual(post_caught.exception.headers["Retry-After"], "1")
                self.assertEqual(server.overload_rejections, 2)
                self.assertEqual(server.chain.get_coverage()["events_total"], 0)
            finally:
                silent.close()
            self.assertTrue(server._connection_slots.acquire(timeout=2))
            server._connection_slots.release()
            with urlopen(f"https://127.0.0.1:{server.server_port}/ready",
                         context=client_context, timeout=2) as response:
                self.assertEqual(response.status, 200)
            # A response can close before its worker releases the connection
            # slot. Wait for that release before testing the capacity path.
            self.assertTrue(server._connection_slots.acquire(timeout=2))
            server._connection_slots.release()
            with patch.object(server.chain, "ingest_events",
                              side_effect=CounterChainError(
                                  "capacity", "Store reached its event cap")):
                with self.assertRaises(HTTPError) as capacity_caught:
                    urlopen(ingest, context=client_context, timeout=3)
                self.assertEqual(capacity_caught.exception.code, 507)
                self.assertEqual(json.load(capacity_caught.exception)["error"]["code"],
                                 "capacity")
            self.assertEqual(server.chain.get_coverage()["events_total"], 0)


if __name__ == "__main__":
    unittest.main()
