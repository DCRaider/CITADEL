"""End-to-end local console checks on the real case engine and loopback API."""

from __future__ import annotations

import csv
import http.client
import io
import json
from pathlib import Path
import re
from threading import Thread
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from urllib.parse import urlsplit
import webbrowser
from contextlib import redirect_stdout
import io

from counterchain.console_server import create_server
from counterchain.core import CounterChain
from counterchain.mcp_server import dispatch


PACKAGE = Path(__file__).resolve().parents[1]


def export_for_source(source: str) -> bytes:
    rows = [line for line in (PACKAGE / "demo_events.jsonl").read_text().splitlines()
            if json.loads(line)["source"] == source]
    return ("\n".join(rows) + "\n").encode("utf-8")


class ConsoleServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = create_server()
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)
        launch = urlsplit(self.server.launch_url)
        status, headers, _ = self._request("GET", launch.path + "?" + launch.query)
        self.assertEqual(status, 303)
        self.cookie = headers["set-cookie"].split(";", 1)[0]
        status, headers, html = self._request("GET", "/", headers={"Cookie": self.cookie})
        self.assertEqual(status, 200)
        self.assertIn("connect-src 'self'", headers["content-security-policy"])
        self.assertIn("script-src 'sha256-", headers["content-security-policy"])
        self.assertIn("style-src 'sha256-", headers["content-security-policy"])
        self.assertNotIn("__CITADEL_SESSION_TOKEN__", html.decode("utf-8"))
        self.token = re.search(rb'<meta name="citadel-session" content="([^"]+)">', html).group(1).decode()

    def _stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def _request(self, method: str, path: str, *, body: bytes | None = None,
                 headers: dict[str, str] | None = None) -> tuple[int, dict, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=8)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            payload = response.read()
            return response.status, {key.lower(): value for key, value in response.getheaders()}, payload
        finally:
            conn.close()

    def _api(self, method: str, path: str, *, body: bytes | None = None,
             content_type: str | None = None, authorized: bool = True,
             origin: str | None = None) -> tuple[int, dict]:
        headers: dict[str, str] = {}
        if authorized:
            headers.update({"Cookie": self.cookie, "X-CITADEL-Session": self.token})
        if method == "POST":
            headers["X-CITADEL-Console"] = "1"
            headers["Origin"] = origin if origin is not None else self.server.origin
            headers["Content-Type"] = content_type or "application/octet-stream"
        status, _, raw = self._request(method, path, body=body, headers=headers)
        return status, json.loads(raw)

    def test_real_engine_demo_cases_evidence_and_model_brief(self) -> None:
        status, overview = self._api("GET", "/api/overview")
        self.assertEqual(status, 200)
        self.assertEqual(overview["mode"], "empty")
        self.assertEqual(overview["corpus"]["events"], 0)
        self.assertEqual(overview["bridge"]["store_lifetime"], "current_console_process")

        status, payload = self._api("POST", "/api/demo", body=b"{}",
                                    content_type="application/json")
        self.assertEqual(status, 200)
        overview = payload["overview"]
        self.assertEqual(overview["mode"], "synthetic_demo")
        self.assertEqual(overview["corpus"]["events"], 117)
        self.assertGreaterEqual(overview["incident_total"], 1)
        self.assertFalse(payload["import"]["artex_executable_used"])
        incident_id = overview["incidents"][0]["incident_id"]
        status, detail = self._api("GET", "/api/cases/" + incident_id)
        self.assertEqual(status, 200)
        self.assertEqual(detail["case"]["incident_id"], incident_id)
        self.assertTrue(detail["case"]["findings"])
        self.assertTrue(detail["brief"])
        self.assertEqual(detail["forecast"]["incident_id"], incident_id)
        self.assertFalse(detail["forecast"]["automatic_response"])
        self.assertEqual(detail["intent_artifacts"]["incident_id"], incident_id)
        self.assertEqual(detail["intent_artifacts"]["attribution"]["artex_use"], "unproven")
        self.assertEqual(detail["forecast"]["local_reference_policy"],
                         "local_references_disabled_by_caller")
        self.assertTrue(detail["expert"])
        self.assertTrue(detail["evidence"]["events"])
        self.assertTrue(all(row["provenance_status"] == "source_supplied_unverified"
                            for row in detail["evidence"]["events"]))
        reader = CounterChain(self.server.state.chain.db_path, read_only=True,
                              security_domain=self.server.state.chain.security_domain)
        self.assertEqual(reader.get_behavior_forecast(incident_id)["local_reference_policy"],
                         "synthetic_console_references_excluded")

    def test_import_is_real_and_never_blends_with_demo(self) -> None:
        self._api("POST", "/api/demo", body=b"{}", content_type="application/json")
        raw = export_for_source("splunk")
        path = "/api/import?format=jsonl&profile=normalized&feed_id=splunk"
        status, payload = self._api("POST", path, body=raw)
        self.assertEqual(status, 200)
        self.assertEqual(payload["import"]["accepted"], 17)
        self.assertEqual(payload["overview"]["mode"], "imported_data")
        self.assertEqual(payload["overview"]["corpus"]["events"], 17)
        self.assertEqual(payload["overview"]["last_import"]["provenance"],
                         "operator_supplied_export_unverified")

        # A malformed late row fails before any batch is committed.
        status, error = self._api("POST", path, body=raw + b'{"bad":true}\n')
        self.assertEqual(status, 422)
        self.assertEqual(error["error"]["code"], "invalid_rows")
        status, overview = self._api("GET", "/api/overview")
        self.assertEqual(status, 200)
        self.assertEqual(overview["corpus"]["events"], 17)

        status, replay = self._api("POST", path, body=raw)
        self.assertEqual(status, 200)
        self.assertEqual(replay["import"]["accepted"], 0)
        self.assertEqual(replay["import"]["duplicates"], 17)
        self.assertEqual(replay["overview"]["corpus"]["events"], 17)

        # A second independently labeled source accumulates in the staged
        # corpus and can contribute its cloud observations to findings.
        cloud_path = "/api/import?format=jsonl&profile=normalized&feed_id=cloud_audit"
        status, combined = self._api("POST", cloud_path,
                                     body=export_for_source("cloud_audit"))
        self.assertEqual(status, 200)
        self.assertEqual(combined["import"]["accepted"], 6)
        self.assertEqual(combined["overview"]["corpus"]["events"], 23)

    def test_splunk_csv_mapping_drives_existing_web_detector(self) -> None:
        records = [json.loads(line) for line in
                   (PACKAGE / "demo_microsoft_web_events.jsonl").read_text().splitlines()]
        stream = io.StringIO()
        fieldnames = ("_time", "src_ip", "target", "uri_path", "status",
                      "index", "sourcetype", "user_agent")
        writer = csv.DictWriter(stream, fieldnames=fieldnames)
        writer.writeheader()
        for item in records:
            writer.writerow({
                "_time": item["timestamp"], "src_ip": item["source_ip"],
                "target": item["target"], "uri_path": item["path"],
                "status": item["http_status"], "index": item["source_index"],
                "sourcetype": item["source_type"], "user_agent": item["user_agent"],
            })
        path = "/api/import?format=csv&profile=splunk_web&feed_id=waf_export"
        status, response = self._api("POST", path, body=stream.getvalue().encode())
        self.assertEqual(status, 200)
        self.assertEqual(response["import"]["accepted"], 100)
        self.assertGreaterEqual(response["overview"]["incident_total"], 1)
        case_id = response["overview"]["incidents"][0]["incident_id"]
        status, detail = self._api("GET", "/api/cases/" + case_id)
        self.assertEqual(status, 200)
        self.assertIn("MSFT_WEB_PATH_4XX_BURST",
                      {finding["rule_id"] for finding in detail["case"]["findings"]})
        self.assertTrue(all(event["source"] == "waf_export"
                            for event in detail["evidence"]["events"]))

    def test_session_origin_and_research_boundaries(self) -> None:
        status, _ = self._api("GET", "/api/overview", authorized=False)
        self.assertEqual(status, 403)
        status, _ = self._api("POST", "/api/demo", body=b"{}",
                              content_type="application/json", origin="https://evil.example")
        self.assertEqual(status, 403)
        status, _headers, _ = self._request("GET", "/")
        self.assertEqual(status, 403)
        status, research = self._api("GET", "/api/research")
        self.assertEqual(status, 200)
        self.assertEqual(research["casebook"]["case"]["case_id"], "bitrise_2026")
        self.assertFalse(research["iocs"]["raw_telemetry_included"])
        self.assertEqual(research["iocs"]["total"], 48)
        status, later = self._api("GET", "/api/research/iocs?offset=25&limit=23")
        self.assertEqual(status, 200)
        self.assertEqual(len(later["indicators"]), 23)
        status, _ = self._api("GET", "/api/research/iocs?offset=25&limit=99")
        self.assertEqual(status, 400)
        status, v16 = self._api("GET", "/api/research/indicators-v16")
        self.assertEqual(status, 200)
        self.assertEqual(v16["total"], 77)
        self.assertEqual(len(v16["indicators"]), 20)
        self.assertFalse(v16["raw_telemetry_included"])
        status, later_v16 = self._api("GET", "/api/research/indicators-v16?offset=75&limit=25")
        self.assertEqual(status, 200)
        self.assertEqual(len(later_v16["indicators"]), 2)
        self.assertEqual(self._api("GET", "/api/research/indicators-v16?offset=78")[0], 400)
        status, sources = self._api("GET", "/api/research/sources?limit=14")
        self.assertEqual(status, 200)
        self.assertEqual(sources["total"], 14)
        self.assertFalse(sources["external_fetch_performed"])
        self.assertEqual(self._api("GET", "/api/research/sources?limit=15")[0], 400)
        with patch("counterchain.console_server.get_bitrise_v16_indicators",
                   side_effect=ValueError("tampered asset")):
            self.assertEqual(self._api("GET", "/api/research/indicators-v16")[0], 503)

    def test_published_ioc_overlap_is_bounded_and_separate_from_cases(self) -> None:
        row = {
            "event_id": "ioc-web-1", "timestamp": "2026-11-13T11:00:00Z",
            "event_type": "web_request", "source_ip": "74.211.97.67",
            "target": "example.test", "path": "/unrelated",
        }
        path = "/api/import?format=jsonl&profile=normalized&feed_id=review"
        status, imported = self._api("POST", path, body=(json.dumps(row) + "\n").encode())
        self.assertEqual(status, 200)
        overview = imported["overview"]
        self.assertEqual(overview["incident_total"], 0)
        overlap = overview["public_ioc_overlap"]
        self.assertEqual(overlap["status"], "public_ioc_overlap_for_review")
        self.assertEqual(overlap["scope"], "latest_import_batch")
        self.assertEqual(overlap["match_count"], 1)
        self.assertEqual(overlap["matches"][0]["event_id"], "ioc-web-1")
        self.assertFalse(overlap["automatic_response"])
        self.assertEqual(overlap["artex_attribution"], "not_established")

        from counterchain.public_iocs import PublicIOCError
        from counterchain import console_server
        with patch.object(console_server, "match_public_iocs",
                          side_effect=PublicIOCError("tampered asset")):
            status, response = self._api("POST", path, body=(json.dumps(row) + "\n").encode())
        self.assertEqual(status, 200)
        self.assertEqual(response["overview"]["public_ioc_overlap"]["status"], "unavailable")
        self.assertEqual(response["import"]["public_ioc_enrichment_status"], "unavailable")
        self.assertEqual(self._api("GET", "/api/overview")[1]["corpus"]["events"], 1)

    def test_ioc_catalog_failure_does_not_block_behavioral_case_import(self) -> None:
        from counterchain.public_iocs import PublicIOCError
        from counterchain import console_server
        path = "/api/import?format=jsonl&profile=normalized&feed_id=splunk"
        with patch.object(console_server, "match_public_iocs",
                          side_effect=PublicIOCError("tampered asset")):
            status, response = self._api("POST", path, body=export_for_source("splunk"))
        self.assertEqual(status, 200)
        self.assertEqual(response["import"]["accepted"], 17)
        self.assertGreaterEqual(response["overview"]["incident_total"], 1)
        self.assertEqual(response["overview"]["public_ioc_overlap"]["status"], "unavailable")

    def test_read_only_attached_store_disables_browser_writes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            db = Path(directory) / "cases.sqlite"
            chain = CounterChain(db, security_domain="approved-domain")
            chain.ingest_events([json.loads(line) for line in
                                 (PACKAGE / "demo_events.jsonl").read_text().splitlines()])
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=5)
            self.server = create_server(db_path=db, security_domain="approved-domain")
            self.thread = Thread(target=self.server.serve_forever, daemon=True)
            self.thread.start()
            launch = urlsplit(self.server.launch_url)
            status, headers, _ = self._request("GET", launch.path + "?" + launch.query)
            self.assertEqual(status, 303)
            self.cookie = headers["set-cookie"].split(";", 1)[0]
            status, _, html = self._request("GET", "/", headers={"Cookie": self.cookie})
            self.assertEqual(status, 200)
            self.token = re.search(rb'<meta name="citadel-session" content="([^"]+)">', html).group(1).decode()
            status, overview = self._api("GET", "/api/overview")
            self.assertEqual(status, 200)
            self.assertEqual(overview["corpus"]["events"], 23)
            self.assertTrue(overview["bridge"]["read_only"])
            self.assertEqual(overview["bridge"]["security_domain"], "approved-domain")
            incident_id = overview["incidents"][0]["incident_id"]
            status, detail = self._api("GET", "/api/cases/" + incident_id)
            self.assertEqual(status, 200)
            reader = CounterChain(db, read_only=True,
                                  security_domain="approved-domain")
            self.assertEqual(
                detail["brief"],
                dispatch(reader, "counterchain_get_case_brief", {"incident_id": incident_id}),
            )
            status, _ = self._api("POST", "/api/demo", body=b"{}",
                                  content_type="application/json")
            self.assertEqual(status, 403)
            status, _ = self._api("POST", "/api/import?format=jsonl&profile=normalized&feed_id=manual",
                                  body=(PACKAGE / "demo_events.jsonl").read_bytes())
            self.assertEqual(status, 403)
            self.assertEqual(CounterChain(db, read_only=True,
                                          security_domain="approved-domain").get_coverage()["events_total"], 23)

    def test_cleanup_failure_does_not_undo_committed_import(self) -> None:
        raw = export_for_source("splunk")
        path = "/api/import?format=jsonl&profile=normalized&feed_id=splunk"
        from counterchain import console_server
        real_remove = console_server.shutil.rmtree
        with patch.object(console_server.shutil, "rmtree", side_effect=OSError("synthetic cleanup failure")):
            status, response = self._api("POST", path, body=raw)
        self.assertEqual(status, 200)
        self.assertEqual(response["overview"]["corpus"]["events"], 17)
        # Manual cleanup of the previous stage after the injected failure.
        for item in self.server.state.root.iterdir():
            if item != self.server.state._active_dir:
                real_remove(item)

    def test_browser_launch_failure_prints_local_recovery_link(self) -> None:
        from counterchain import console_server
        fake = MagicMock()
        fake.launch_url = "http://127.0.0.1:9876/?launch=one-time-test"
        output = io.StringIO()
        with patch.object(console_server, "create_server", return_value=fake), \
             patch.object(console_server.webbrowser, "open",
                          side_effect=webbrowser.Error("no browser")), \
             patch("sys.argv", ["console_server"]), redirect_stdout(output):
            self.assertEqual(console_server.main(), 0)
        self.assertIn(fake.launch_url, output.getvalue())
        fake.serve_forever.assert_called_once()
        fake.shutdown.assert_called_once()
        fake.server_close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
