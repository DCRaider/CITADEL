"""Exercise the live CITADEL console against its local defensive engine."""

from __future__ import annotations

import csv
import importlib.util
import io
import json
from pathlib import Path
import shutil
import tempfile
import threading
import unittest

from counterchain.console_server import CitadelHTTPServer
from counterchain.core import CounterChain


HTML = Path(__file__).resolve().parents[1] / "console" / "console.html"


def _splunk_web_csv() -> bytes:
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(("_time", "src_ip", "target", "uri_path", "status",
                     "index", "sourcetype"))
    for number in range(104):
        writer.writerow((
            f"2026-11-28T12:00:{number // 2:02d}.{number % 2}Z",
            "198.51.100.77", "citadel-demo.example.test", f"/path-{number}",
            "404" if number < 53 else "200", "web", "access",
        ))
    return output.getvalue().encode("utf-8")


def _published_ioc_overlap_csv() -> bytes:
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(("_time", "src_ip", "target", "uri_path", "status",
                     "index", "sourcetype"))
    writer.writerow(("2026-11-13T12:00:00Z", "74.211.97.67",
                     "local-test.example.test", "/status", "200", "web", "access"))
    return output.getvalue().encode("utf-8")


class ConsoleUITests(unittest.TestCase):
    def test_single_file_contract(self) -> None:
        source = HTML.read_text(encoding="utf-8")
        self.assertEqual(source.count("<style>"), 1)
        self.assertEqual(source.count("<script>"), 1)
        self.assertIn("__CITADEL_SESSION_TOKEN__", source)
        self.assertIn("ARTEX research desk", source)
        for forbidden in ("innerHTML", "eval(", "localStorage",
                          "sessionStorage", "XMLHttpRequest", "WebSocket("):
            self.assertNotIn(forbidden, source)

    @unittest.skipUnless(shutil.which("chromium") and
                         importlib.util.find_spec("playwright"),
                         "Chromium and Playwright are required")
    def test_live_import_evidence_and_model_preview(self) -> None:
        from playwright.sync_api import expect, sync_playwright

        server = CitadelHTTPServer(0)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(
                    headless=True, executable_path=shutil.which("chromium"),
                    args=["--no-sandbox"],
                )
                try:
                    page = browser.new_page(viewport={"width": 1440, "height": 900})
                    requests: list[str] = []
                    page.on("request", lambda request: requests.append(request.url))
                    page.goto(server.launch_url, wait_until="load")
                    page.locator("#connection-pill.pill.good").wait_for()
                    self.assertEqual(page.locator("#event-count").inner_text(), "0")
                    page.locator("#research-case-title").get_by_text("Bitrise").wait_for()
                    self.assertIn("20 of 48", page.locator("#ioc-count").inner_text())
                    page.get_by_role("button", name="Show all published indicators").click()
                    expect(page.locator("#ioc-count")).to_contain_text("48 of 48")
                    self.assertIn("48 of 48", page.locator("#ioc-count").inner_text())
                    self.assertEqual(page.locator("#ioc-table tbody tr").count(), 48)
                    expect(page.locator("#v16-count")).to_contain_text("20 of 77")
                    self.assertIn("85ba8b2731a4d472",
                                  page.locator("#v16-integrity").inner_text())
                    page.get_by_role("button", name="Show all v1.6 indicators").click()
                    expect(page.locator("#v16-count")).to_contain_text("77 of 77")
                    self.assertEqual(page.locator("#v16-table tbody tr").count(), 77)
                    self.assertIn("bitrise-v16-077",
                                  page.locator("#v16-table tbody tr").last.inner_text())
                    expect(page.locator("#sources-count")).to_contain_text("10 of 14")
                    page.get_by_role("button", name="Show all research sources").click()
                    expect(page.locator("#sources-count")).to_contain_text("14 of 14")
                    self.assertEqual(page.locator("#research-source-grid details").count(), 14)
                    page.locator("#research-source-grid summary").filter(
                        has_text="Check Point Research").click()
                    self.assertIn("Raw operator traces: no public export",
                                  page.locator("#research-source-grid").inner_text())

                    page.get_by_role("button", name="Load synthetic dataset").click()
                    expect(page.locator("#event-count")).to_have_text("117")
                    self.assertIn("Synthetic", page.locator("#mode-pill").inner_text())
                    page.locator("#case-detail .finding").first.wait_for()
                    page.get_by_role("tab", name="Next-action forecast").click()
                    expect(page.locator("#case-detail .tab-panel")).to_contain_text(
                        "Next actions to watch for")
                    expect(page.locator("#case-detail .tab-panel")).to_contain_text(
                        "No numerical next-stage estimate")
                    self.assertGreater(page.locator("#case-detail .forecast-card").count(), 0)
                    self.assertIn("not estimated",
                                  page.locator("#case-detail .boundary").inner_text())
                    page.get_by_role("tab", name="AI/ARTEX assessment").click()
                    expect(page.locator("#case-detail .tab-panel")).to_contain_text(
                        "Intent artifact trace")
                    expect(page.locator("#case-detail .tab-panel")).to_contain_text(
                        "No contextual markers in cited events")
                    page.get_by_role("tab", name="Cited evidence").click()
                    self.assertGreater(page.locator("#case-detail tbody tr").count(), 0)
                    page.get_by_role("tab", name="Expert reasoning").click()
                    self.assertGreater(page.locator("#case-detail .expert").count(), 0)
                    page.get_by_role("tab", name="CyberSentinel brief").click()
                    self.assertIn('"incident_id"', page.locator("#case-detail pre").inner_text())

                    page.locator("#profile").select_option("splunk_web")
                    page.locator("#file-input").set_input_files({
                        "name": "splunk-web.csv", "mimeType": "text/csv",
                        "buffer": _splunk_web_csv(),
                    })
                    page.get_by_role("button", name="Import and analyze").click()
                    expect(page.locator("#event-count")).to_have_text("104")
                    self.assertIn("Imported", page.locator("#mode-pill").inner_text())
                    self.assertIn("Analyzed 104 records",
                                  page.locator("#message").inner_text())
                    page.locator("#case-detail .finding").first.wait_for()
                    self.assertIn("MSFT_WEB_PATH_4XX_BURST",
                                  page.locator("#case-detail").inner_text())
                    self.assertEqual(page.locator("#case-detail tbody tr").count(), 20)
                    page.get_by_role("button", name="Show up to 80 events").click()
                    self.assertEqual(page.locator("#case-detail tbody tr").count(), 80)
                    page.locator("#file-input").set_input_files({
                        "name": "ioc-overlap.csv", "mimeType": "text/csv",
                        "buffer": _published_ioc_overlap_csv(),
                    })
                    page.get_by_role("button", name="Import and analyze").click()
                    expect(page.locator("#overlap-count")).to_contain_text("1 overlaps")
                    self.assertIn("bitrise-001",
                                  page.locator("#overlap-list").inner_text())
                    page.locator("#file-input").set_input_files({
                        "name": "invalid.csv", "mimeType": "text/csv",
                        "buffer": (b"_time,src_ip,target,uri_path,status,index,sourcetype\n"
                                   b"2026-11-13T12:00:00Z,74.211.97.67,,/status,200,web,access\n"),
                    })
                    page.get_by_role("button", name="Import and analyze").click()
                    expect(page.locator("#message")).to_contain_text("row 2")
                    expect(page.locator("#event-count")).to_have_text("105")
                    self.assertTrue(all(
                        url.startswith(server.origin + "/") for url in requests
                    ))
                finally:
                    browser.close()
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=5)

    @unittest.skipUnless(shutil.which("chromium") and
                         importlib.util.find_spec("playwright"),
                         "Chromium and Playwright are required")
    def test_attached_store_is_labeled_and_read_only(self) -> None:
        from playwright.sync_api import expect, sync_playwright

        with tempfile.TemporaryDirectory() as directory:
            db_path = Path(directory) / "approved.sqlite"
            chain = CounterChain(db_path, security_domain="mission-demo")
            fixture = HTML.parent.parent / "demo_events.jsonl"
            chain.ingest_events([json.loads(line)
                                 for line in fixture.read_text().splitlines()])
            server = CitadelHTTPServer(
                0, existing_db=db_path, security_domain="mission-demo")
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                with sync_playwright() as playwright:
                    browser = playwright.chromium.launch(
                        headless=True, executable_path=shutil.which("chromium"),
                        args=["--no-sandbox"],
                    )
                    try:
                        page = browser.new_page()
                        page.goto(server.launch_url, wait_until="load")
                        expect(page.locator("#mode-pill")).to_have_text(
                            "Approved read-only store")
                        expect(page.locator("#bridge-domain")).to_have_text(
                            "mission-demo")
                        expect(page.locator("#event-count")).to_have_text("23")
                        self.assertTrue(page.locator("#demo-button").is_disabled())
                        self.assertTrue(page.locator("#import-button").is_disabled())
                        self.assertTrue(page.locator("#choose-file").is_disabled())
                    finally:
                        browser.close()
            finally:
                server.shutdown()
                server.server_close()
                worker.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
