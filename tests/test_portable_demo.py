"""Offline, cross-platform presentation contract for the CITADEL HTML demo."""

from __future__ import annotations

from html.parser import HTMLParser
import importlib.util
from pathlib import Path
import shutil
import unittest


HTML_FILE = Path(__file__).resolve().parents[1] / "OPEN_DEMO.html"


class _Tags(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))


class PortableDemoTests(unittest.TestCase):
    def test_single_file_offline_contract(self) -> None:
        source = HTML_FILE.read_text(encoding="utf-8")
        tags = _Tags()
        tags.feed(source)
        self.assertIn("<title>CITADEL | Offline interactive demo</title>", source)
        self.assertIn("<h1>CITADEL</h1>", source)
        self.assertNotIn("CyberSentinel CITADEL", source)
        self.assertIn("Training mode", source)
        self.assertIn("Authorized lookalike", source)
        self.assertIn("real incident casebook", source.lower())
        self.assertEqual(source.count("<script>"), 1)
        self.assertFalse(any("src" in attrs for _, attrs in tags.tags))
        self.assertTrue(all(attrs.get("href", "").startswith("#")
                            for _, attrs in tags.tags if "href" in attrs))
        policies = [attrs["content"] for tag, attrs in tags.tags
                    if tag == "meta" and attrs.get("http-equiv") ==
                    "Content-Security-Policy"]
        self.assertEqual(len(policies), 1)
        for directive in ("default-src 'none'", "connect-src 'none'",
                          "object-src 'none'", "frame-src 'none'"):
            self.assertIn(directive, policies[0])
        for forbidden in ("fetch(", "XMLHttpRequest", "WebSocket(",
                          "EventSource(", "sendBeacon(", "localStorage",
                          "sessionStorage", "indexedDB", "innerHTML"):
            self.assertNotIn(forbidden, source)

    @unittest.skipUnless(shutil.which("chromium") and
                         importlib.util.find_spec("playwright"),
                         "Chromium and Playwright are needed for browser exercise")
    def test_interaction_and_no_network_requests(self) -> None:
        from playwright.sync_api import sync_playwright

        # The managed browser disallows file:// navigation. set_content
        # executes the exact self-contained bytes without adding a server.
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True, executable_path=shutil.which("chromium"),
                args=["--no-sandbox"],
            )
            try:
                page = browser.new_page()
                requests: list[str] = []
                page.on("request", lambda request: requests.append(request.url))
                page.set_content(HTML_FILE.read_text(encoding="utf-8"),
                                 wait_until="load")
                self.assertEqual(page.locator("#phase-title").inner_text(), "Observe")
                page.get_by_role("button", name="Authorized lookalike").click()
                self.assertIn("four behavior leads still appear",
                              page.locator("#scenario-context").inner_text())
                page.get_by_role("button", name="Next phase").click()
                self.assertEqual(page.locator("#phase-title").inner_text(), "Protect")

                page.get_by_role("button", name="Training mode").click()
                page.locator("#training-choices .choice").nth(1).click()
                self.assertIn("Correct", page.locator("#training-feedback").inner_text())
                self.assertIn("1 of 5 completed · 1 correct",
                              page.locator("#training-score").inner_text())
                page.get_by_role("button", name="Next exercise").click()
                page.locator("#training-choices .choice").nth(1).click()
                self.assertIn("Needs review",
                              page.locator("#training-feedback").inner_text())
                self.assertIn("2 of 5 completed · 1 correct",
                              page.locator("#training-score").inner_text())
                page.get_by_role("button", name="Reset training").click()
                self.assertIn("0 of 5 completed", page.locator("#training-score").inner_text())

                page.get_by_role("button", name="Rapid Guard").click()
                self.assertEqual(page.locator("#rapid-rules .rule").count(), 5)
                page.get_by_role("button", name="Real incidents").click()
                page.locator("#case-select").select_option("eye_security_2026")
                self.assertIn("Eye Security", page.locator("#case-title").inner_text())
                self.assertIn("not public", page.locator("#case-limit").inner_text())
                self.assertEqual(requests, [])
            finally:
                browser.close()


if __name__ == "__main__":
    unittest.main()
