"""Loopback operator console over CounterChain's real defensive case engine.

This is an offline, single-workstation review surface. Its browser credential
never authorizes the MCP/HTTPS model role or any response action. A successful
import is staged in a private SQLite copy before replacing the active view.
The loopback token and cookie protect against ordinary cross-site requests;
they are not an enterprise identity or multi-user host security boundary.
"""

from __future__ import annotations

import argparse
import base64
from contextlib import closing
import hashlib
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import sqlite3
import tempfile
from threading import BoundedSemaphore, Lock, RLock
from urllib.parse import parse_qs, quote, unquote, urlsplit
import webbrowser

from .artex_defensive_twin import execute_scenario, load_scenario
from .core import CounterChain, CounterChainError, MAX_STORED_EVENTS
from .public_ioc_match import IOCMatchError, match_public_iocs
from .public_iocs import PublicIOCError, get_public_iocs
from .public_iocs_v16 import PublicIOCV16Error, get_bitrise_v16_indicators
from .real_incidents import CasebookError, get_casebook
from .research_catalog import ResearchCatalogError, SOURCE_COUNT as RESEARCH_SOURCE_COUNT, get_research_catalog
from .siem_export import ExportError, preview_export


MAX_IMPORT_BYTES = 8 * 1024 * 1024
MAX_IMPORT_ROWS = 10_000
MAX_HTML_BYTES = 1024 * 1024
MAX_JSON_BYTES = 2 * 1024 * 1024
CASE_ID = re.compile(r"cc_[0-9a-f]{20}\Z")
HTML_FILE = Path(__file__).with_name("console") / "console.html"
SECURITY_DOMAIN = "citadel-local-console"
COOKIE_NAME = "citadel_console"


class ConsoleError(ValueError):
    def __init__(self, status: int, code: str, message: str,
                 details: dict | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.details = details


def _page_query(query: dict[str, list[str]], *, maximum: int,
                page_limit: int, default_limit: int) -> dict[str, int]:
    if set(query) - {"offset", "limit"} or any(len(values) != 1 for values in query.values()):
        raise ConsoleError(400, "invalid_args", "Research page is invalid")
    result = {"offset": 0, "limit": default_limit}
    for key, values in query.items():
        raw = values[0]
        if not raw.isascii() or not raw.isdecimal() or len(raw) > 3:
            raise ConsoleError(400, "invalid_args", "Research page is invalid")
        result[key] = int(raw)
    if not 0 <= result["offset"] <= maximum or not 1 <= result["limit"] <= page_limit:
        raise ConsoleError(400, "invalid_args", "Research page is invalid")
    return result


def _csp(html: bytes) -> str:
    """Bind the inline UI assets to exact bytes; no remote code is allowed."""
    style = re.findall(rb"<style>(.*?)</style>", html, flags=re.DOTALL)
    script = re.findall(rb"<script>(.*?)</script>", html, flags=re.DOTALL)
    if len(style) != 1 or len(script) != 1:
        raise ConsoleError(503, "console_unavailable", "Console assets are unavailable")
    style_hash = base64.b64encode(hashlib.sha256(style[0]).digest()).decode("ascii")
    script_hash = base64.b64encode(hashlib.sha256(script[0]).digest()).decode("ascii")
    return (
        "default-src 'none'; base-uri 'none'; form-action 'none'; "
        "frame-ancestors 'none'; object-src 'none'; connect-src 'self'; "
        f"style-src 'sha256-{style_hash}'; script-src 'sha256-{script_hash}'"
    )


class ConsoleState:
    """One private session; all case reads and staged imports share a lock."""

    def __init__(self, *, existing_db: Path | None = None,
                 security_domain: str = SECURITY_DOMAIN) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="citadel-console-")
        self.root = Path(self._temporary.name)
        self.lock = RLock()
        self.external = existing_db is not None
        try:
            if existing_db is None:
                self._active_dir, self.chain = self._new_chain()
                self.mode = "empty"
                self.label = "No telemetry loaded"
            else:
                self._active_dir = None
                self.chain = CounterChain(existing_db, read_only=True,
                                          security_domain=security_domain)
                self.mode = "attached_read_only"
                self.label = "Approved external case store; read-only console view"
        except Exception:
            self._temporary.cleanup()
            raise
        self.last_import: dict | None = None
        self._ioc_overlap: dict = {
            "status": ("not_run_on_attached_store" if self.external
                       else "not_run_no_data"),
            "scope": "none", "event_count": 0, "match_count": 0,
            "matches": [], "automatic_response": False,
            "artex_attribution": "not_established",
        }

    def close(self) -> None:
        with self.lock:
            self._temporary.cleanup()

    def _new_chain(self, *, copy_active: bool = False) -> tuple[Path, CounterChain]:
        stage_dir = self.root / ("store-" + secrets.token_hex(8))
        stage_dir.mkdir(mode=0o700)
        stage_path = stage_dir / "cases.sqlite"
        try:
            if copy_active:
                # SQLite backup creates a coherent copy even if the source has
                # sidecars. Create the target privately before sqlite opens it.
                flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
                if hasattr(os, "O_NOFOLLOW"):
                    flags |= os.O_NOFOLLOW
                descriptor = os.open(stage_path, flags, 0o600)
                os.close(descriptor)
                source_uri = "file:" + quote(str(self.chain.db_path), safe="/") + "?mode=ro"
                with closing(sqlite3.connect(source_uri, uri=True)) as src:
                    with closing(sqlite3.connect(str(stage_path))) as dst:
                        src.backup(dst)
            chain = CounterChain(stage_path, security_domain=SECURITY_DOMAIN)
            return stage_dir, chain
        except Exception:
            shutil.rmtree(stage_dir)
            raise

    def _adopt(self, directory: Path, chain: CounterChain, *,
               mode: str, label: str, summary: dict | None,
               ioc_overlap: dict) -> None:
        old_dir = self._active_dir
        self._active_dir = directory
        self.chain = chain
        self.mode = mode
        self.label = label
        self.last_import = summary
        self._ioc_overlap = ioc_overlap
        # A cleanup failure cannot turn a committed import into an ambiguous
        # HTTP failure. The session root is removed when the process closes.
        try:
            shutil.rmtree(old_dir)
        except OSError:
            pass

    def overview(self) -> dict:
        with self.lock:
            coverage = self.chain.get_coverage()
            listing = self.chain.list_incidents(limit=100)
            # UTC timestamps are canonical ISO strings, so hour prefixes give
            # a compact chronology without returning raw, uncited log lines.
            with self.chain._connect() as conn:
                buckets = conn.execute(
                    "SELECT substr(timestamp,1,13) AS bucket, COUNT(*) AS count "
                    "FROM events GROUP BY bucket ORDER BY bucket DESC LIMIT 48"
                ).fetchall()
            return {
                "schema_version": "citadel-console/1.0",
                "mode": self.mode,
                "corpus": {
                    "events": coverage["events_total"],
                    "first_seen": coverage["first_event"],
                    "last_seen": coverage["last_event"],
                    "by_type": [
                        {"name": key, "count": value}
                        for key, value in sorted(coverage["event_type_counts"].items())
                    ],
                    "by_source": [
                        {"name": key, "count": value}
                        for key, value in sorted(coverage["source_counts"].items())
                    ],
                    "timeline": [
                        {"bucket": row["bucket"] + ":00Z", "count": row["count"]}
                        for row in reversed(buckets)
                    ],
                    "label": self.label,
                },
                "incidents": listing["incidents"],
                "incident_total": listing["total"],
                "incidents_truncated": listing["next_offset"] is not None,
                "coverage": coverage,
                "limits": {
                    "import_max_bytes": MAX_IMPORT_BYTES,
                    "import_max_rows": MAX_IMPORT_ROWS,
                    "case_store_limit_events": MAX_STORED_EVENTS,
                    "console_scope": "single_workstation_offline_reference",
                    "artex_attribution": "not_established_from_behavior",
                },
                "bridge": {
                    "mode": ("approved_existing_store" if self.external
                             else "temporary_session_store"),
                    "db_path": str(self.chain.db_path),
                    "security_domain": self.chain.security_domain,
                    "store_lifetime": ("operator_owned_persistent" if self.external
                                       else "current_console_process"),
                    "model_bridge": "Configure CounterChain MCP or HTTPS 8443 with this DB and security domain as a separate read-only model role.",
                    "mcp_https_same_store_configurable": True,
                    "read_only": self.external,
                    "reader_restart_after_import": not self.external,
                    "browser_import_enabled": not self.external,
                },
                "last_import": self.last_import,
                "public_ioc_overlap": self._ioc_overlap,
            }

    def case_detail(self, incident_id: str) -> dict:
        if CASE_ID.fullmatch(incident_id) is None:
            raise ConsoleError(404, "not_found", "Case is unavailable")
        with self.lock:
            case = self.chain.get_incident(incident_id)
            if not case["active"]:
                raise ConsoleError(404, "not_found", "Active case is unavailable")
            ids = list(dict.fromkeys(
                event_id for finding in case["findings"]
                for event_id in finding["evidence_event_ids"]
            ))
            selected = ids[:20]
            evidence = (self.chain.get_evidence(incident_id, selected)["events"]
                        if selected else [])
            return {
                "case": case,
                "expert": self.chain.get_expert_assessment(incident_id),
                "brief": self.chain.get_model_case_brief(incident_id),
                "forecast": self.chain.get_behavior_forecast(
                    incident_id, include_local_references=self.mode != "synthetic_demo"),
                "intent_artifacts": self.chain.get_intent_artifact_trace(incident_id),
                "ai_assessment": self.chain.get_ai_adversary_assessment(incident_id),
                "evidence": {"events": evidence, "truncated": len(ids) > len(selected)},
            }

    def load_demo(self) -> dict:
        """Reset to the fixed synthetic defensive twin, never mixed with imports."""
        if self.external:
            raise ConsoleError(403, "read_only_store", "Attached case store is read-only")
        with self.lock:
            stage_dir, chain = self._new_chain()
            try:
                run = execute_scenario(load_scenario())
                events = run["events"]
                for offset in range(0, len(events), 100):
                    chain.ingest_events(events[offset:offset + 100])
                with chain._connect(write=True) as connection:
                    connection.execute(
                        "INSERT OR REPLACE INTO metadata(key,value) VALUES(?,?)",
                        ("citadel_corpus_mode", "synthetic_demo"),
                    )
            except Exception:
                shutil.rmtree(stage_dir)
                raise
            summary = {
                "status": "synthetic_fixture_loaded",
                "source": "bundled_fixed_defensive_twin",
                "accepted": len(events),
                "artex_executable_used": False,
                "external_action_performed": False,
            }
            self._adopt(stage_dir, chain, mode="synthetic_demo",
                        label="Synthetic ARTEX-informed defender exercise",
                        summary=summary, ioc_overlap={
                            "status": "not_run_on_synthetic", "scope": "none",
                            "event_count": 0, "match_count": 0, "matches": [],
                            "automatic_response": False,
                            "artex_attribution": "not_established",
                        })
            return {"import": summary, "overview": self.overview()}

    def import_export(self, raw: bytes, *, format: str, profile: str,
                      feed_id: str) -> dict:
        """Stage a complete validated export, then atomically switch the view."""
        if self.external:
            raise ConsoleError(403, "read_only_store", "Attached case store is read-only")
        if len(raw) > MAX_IMPORT_BYTES:
            raise ConsoleError(413, "import_too_large", "Export exceeds 8 MiB")
        try:
            preview = preview_export(raw, format=format, profile=profile,
                                     feed_id=feed_id)
        except ExportError as exc:
            raise ConsoleError(422, "invalid_export", str(exc)) from exc
        if preview["errors"]:
            raise ConsoleError(422, "invalid_rows", "Import has invalid rows", {
                "row_count": preview["row_count"],
                "rejected_count": preview["rejected_count"],
                "errors": preview["errors"],
                "errors_truncated": preview["errors_truncated"],
            })
        events = preview["events"]
        if not events:
            raise ConsoleError(422, "empty_export", "Export contains no valid events")
        try:
            overlap = match_public_iocs(events)
        except (IOCMatchError, PublicIOCError):
            # Public research enrichment is independent of telemetry intake
            # and behavior scoring. Keep the core import available, but make
            # the missing comparison explicit rather than showing zero hits.
            overlap = {
                "status": "unavailable", "event_count": len(events),
                "match_count": 0, "matches": [], "truncated": False,
                "automatic_response": False,
                "artex_attribution": "not_established",
                "use_boundary": (
                    "Pinned public indicator comparison was unavailable. "
                    "No negative IOC conclusion can be drawn; behavioral cases remain separate."
                ),
            }
        overlap["scope"] = "latest_import_batch"
        overlap["feed_id"] = feed_id
        with self.lock:
            stage_dir, chain = self._new_chain(copy_active=self.mode == "imported_data")
            accepted = duplicates = 0
            try:
                for offset in range(0, len(events), 100):
                    result = chain.ingest_events(events[offset:offset + 100])
                    accepted += result["accepted"]
                    duplicates += result["duplicates"]
                with chain._connect(write=True) as connection:
                    connection.execute(
                        "INSERT OR REPLACE INTO metadata(key,value) VALUES(?,?)",
                        ("citadel_corpus_mode", "imported_data"),
                    )
            except Exception:
                shutil.rmtree(stage_dir)
                raise
            summary = {
                "status": "accepted",
                "format": preview["format"],
                "profile": preview["profile"],
                "feed_id": preview["feed_id"],
                "row_count": preview["row_count"],
                "accepted": accepted,
                "duplicates": duplicates,
                "rejected_count": 0,
                "provenance": "operator_supplied_export_unverified",
                "caveats": preview["caveats"],
                "public_ioc_enrichment_status": overlap["status"],
            }
            self._adopt(stage_dir, chain, mode="imported_data",
                        label="Operator-supplied offline export; provenance unverified",
                        summary=summary, ioc_overlap=overlap)
            return {"import": summary, "overview": self.overview()}


class CitadelHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = False
    block_on_close = True

    def __init__(self, port: int = 0, *, existing_db: Path | None = None,
                 security_domain: str = SECURITY_DOMAIN) -> None:
        self._slots = BoundedSemaphore(16)
        self.state = ConsoleState(existing_db=existing_db,
                                  security_domain=security_domain)
        self.session_token = secrets.token_urlsafe(32)
        self.cookie_token = secrets.token_urlsafe(32)
        self.bootstrap_token = secrets.token_urlsafe(32)
        self.bootstrap_lock = Lock()
        self.bootstrap_used = False
        try:
            super().__init__(("127.0.0.1", port), ConsoleHandler)
        except Exception:
            self.state.close()
            raise
        self.hostport = f"127.0.0.1:{self.server_address[1]}"
        self.origin = f"http://{self.hostport}"
        self.launch_url = f"{self.origin}/?launch={self.bootstrap_token}"

    def process_request(self, request: socket.socket,
                        client_address: tuple[str, int]) -> None:
        if not self._slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request: socket.socket,
                               client_address: tuple[str, int]) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def server_close(self) -> None:
        try:
            super().server_close()
        finally:
            self.state.close()


class ConsoleHandler(BaseHTTPRequestHandler):
    server: CitadelHTTPServer
    protocol_version = "HTTP/1.1"
    server_version = "CITADEL"
    sys_version = ""

    def log_message(self, _format: str, *_args: object) -> None:
        # Never log bootstrap URL, raw export, entity names or event details.
        return

    def _header(self, name: str) -> str | None:
        values = self.headers.get_all(name)
        return values[0] if values and len(values) == 1 else None

    def _host_ok(self) -> bool:
        return self._header("Host") == self.server.hostport and self.client_address[0] == "127.0.0.1"

    def _cookie_ok(self) -> bool:
        raw = self._header("Cookie")
        if raw is None or len(raw) > 512:
            return False
        try:
            cookie = SimpleCookie()
            cookie.load(raw)
            value = cookie[COOKIE_NAME].value
        except (KeyError, ValueError):
            return False
        return hmac.compare_digest(value, self.server.cookie_token)

    def _api_auth(self) -> bool:
        token = self._header("X-CITADEL-Session")
        return (self._cookie_ok() and token is not None
                and hmac.compare_digest(token, self.server.session_token))

    def _send(self, status: int, body: bytes, content_type: str, *,
              headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Connection", "close")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if body:
            self.wfile.write(body)
        self.close_connection = True

    def _json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False, allow_nan=False,
                          separators=(",", ":")).encode("utf-8")
        if len(body) > MAX_JSON_BYTES:
            body = b'{"error":{"code":"response_too_large","message":"Bounded response exceeded"}}'
            status = 503
        self._send(status, body, "application/json; charset=utf-8")

    def _fail(self, exc: ConsoleError) -> None:
        error: dict = {"code": exc.code, "message": str(exc)}
        if exc.details is not None:
            error["details"] = exc.details
        self._json(exc.status, {"error": error})

    def _route(self) -> tuple[str, dict[str, list[str]]]:
        if len(self.path) > 512:
            raise ConsoleError(414, "invalid_path", "Request path is too long")
        parsed = urlsplit(self.path)
        if parsed.scheme or parsed.netloc or parsed.fragment:
            raise ConsoleError(400, "invalid_path", "Request path is invalid")
        return parsed.path, parse_qs(parsed.query, keep_blank_values=True)

    def _read_body(self, maximum: int) -> bytes:
        if self.headers.get_all("Transfer-Encoding"):
            raise ConsoleError(400, "invalid_body", "Chunked requests are unsupported")
        raw_length = self._header("Content-Length")
        if raw_length is None or not raw_length.isascii() or not raw_length.isdecimal():
            raise ConsoleError(411, "length_required", "Content-Length is required")
        if len(raw_length) > 10:
            raise ConsoleError(413, "import_too_large", "Request body exceeds limit")
        length = int(raw_length)
        if length > maximum:
            raise ConsoleError(413, "import_too_large", "Request body exceeds limit")
        try:
            body = self.rfile.read(length)
        except (OSError, socket.timeout) as exc:
            raise ConsoleError(400, "incomplete_body", "Request body is incomplete") from exc
        if len(body) != length:
            raise ConsoleError(400, "incomplete_body", "Request body is incomplete")
        return body

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(5)

    def do_GET(self) -> None:  # noqa: N802
        try:
            if not self._host_ok():
                raise ConsoleError(403, "forbidden", "Local host is required")
            path, query = self._route()
            if path == "/":
                if "launch" in query:
                    if set(query) != {"launch"} or len(query["launch"]) != 1:
                        raise ConsoleError(403, "forbidden", "Launch link is invalid")
                    with self.server.bootstrap_lock:
                        if (self.server.bootstrap_used or not hmac.compare_digest(
                                query["launch"][0], self.server.bootstrap_token)):
                            raise ConsoleError(403, "forbidden", "Launch link is unavailable")
                        self.server.bootstrap_used = True
                    self._send(303, b"", "text/plain; charset=utf-8", headers={
                        "Location": "/",
                        "Set-Cookie": (
                            f"{COOKIE_NAME}={self.server.cookie_token}; Path=/; "
                            "HttpOnly; SameSite=Strict"
                        ),
                    })
                    return
                if query or not self._cookie_ok():
                    raise ConsoleError(403, "forbidden", "Console session is required")
                if HTML_FILE.is_symlink() or not HTML_FILE.is_file() or HTML_FILE.stat().st_size > MAX_HTML_BYTES:
                    raise ConsoleError(503, "console_unavailable", "Console assets are unavailable")
                template = HTML_FILE.read_bytes()
                marker = b"__CITADEL_SESSION_TOKEN__"
                if template.count(marker) != 1:
                    raise ConsoleError(503, "console_unavailable", "Console assets are unavailable")
                html = template.replace(marker, self.server.session_token.encode("ascii"))
                self._send(200, html, "text/html; charset=utf-8",
                           headers={"Content-Security-Policy": _csp(html)})
                return
            if not path.startswith("/api/"):
                raise ConsoleError(404, "not_found", "Route is unavailable")
            if not self._api_auth():
                raise ConsoleError(403, "forbidden", "Console session is required")
            if path == "/api/research" and not query:
                self._json(200, {
                    "casebook": get_casebook("bitrise_2026"),
                    "iocs": get_public_iocs(limit=20),
                    "use_boundary": "Published research and indicators are not raw telemetry or a current-case attribution verdict.",
                })
            elif path == "/api/research/iocs":
                self._json(200, get_public_iocs(**_page_query(
                    query, maximum=48, page_limit=25, default_limit=20)))
            elif path == "/api/research/indicators-v16":
                self._json(200, get_bitrise_v16_indicators(**_page_query(
                    query, maximum=77, page_limit=25, default_limit=20)))
            elif path == "/api/research/sources":
                self._json(200, get_research_catalog(**_page_query(
                    query, maximum=RESEARCH_SOURCE_COUNT,
                    page_limit=RESEARCH_SOURCE_COUNT, default_limit=10)))
            elif query:
                raise ConsoleError(400, "invalid_args", "Route parameters are invalid")
            elif path == "/api/overview":
                self._json(200, self.server.state.overview())
            elif path.startswith("/api/cases/"):
                incident_id = unquote(path[len("/api/cases/"):])
                self._json(200, self.server.state.case_detail(incident_id))
            else:
                raise ConsoleError(404, "not_found", "Route is unavailable")
        except ConsoleError as exc:
            self._fail(exc)
        except CounterChainError as exc:
            status = 404 if exc.code == "not_found" else 503
            self._fail(ConsoleError(status, exc.code, "Case read is unavailable"))
        except (CasebookError, PublicIOCError, PublicIOCV16Error, ResearchCatalogError):
            self._fail(ConsoleError(503, "research_unavailable", "Published research is unavailable"))
        except (OSError, sqlite3.Error, ValueError) as exc:
            self._fail(ConsoleError(503, "console_unavailable", "Console read is unavailable"))

    def do_POST(self) -> None:  # noqa: N802
        try:
            if not self._host_ok():
                raise ConsoleError(403, "forbidden", "Local host is required")
            path, query = self._route()
            if (not self._api_auth() or self._header("Origin") != self.server.origin
                    or self._header("X-CITADEL-Console") != "1"):
                raise ConsoleError(403, "forbidden", "Console session is required")
            if path == "/api/demo" and not query:
                if self._header("Content-Type") != "application/json":
                    raise ConsoleError(415, "unsupported_media", "JSON request is required")
                body = self._read_body(256)
                if body not in (b"", b"{}"):
                    raise ConsoleError(400, "invalid_body", "Demo accepts no parameters")
                self._json(200, self.server.state.load_demo())
                return
            if path == "/api/import":
                if self._header("Content-Type") != "application/octet-stream":
                    raise ConsoleError(415, "unsupported_media", "Binary export upload is required")
                if set(query) != {"format", "profile", "feed_id"} or any(
                        len(value) != 1 for value in query.values()):
                    raise ConsoleError(400, "invalid_args", "Import parameters are invalid")
                body = self._read_body(MAX_IMPORT_BYTES)
                self._json(200, self.server.state.import_export(
                    body, format=query["format"][0], profile=query["profile"][0],
                    feed_id=query["feed_id"][0],
                ))
                return
            raise ConsoleError(404, "not_found", "Route is unavailable")
        except ConsoleError as exc:
            self._fail(exc)
        except CounterChainError as exc:
            status = 409 if exc.code == "event_conflict" else 503
            self._fail(ConsoleError(status, exc.code, "Import was not committed"))
        except (OSError, sqlite3.Error, ValueError) as exc:
            self._fail(ConsoleError(503, "console_unavailable", "Console operation failed"))


def create_server(port: int = 0, *, db_path: str | Path | None = None,
                  security_domain: str | None = None) -> CitadelHTTPServer:
    """Return a local server with a one-time launch URL; caller owns closure."""
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError("port must be 0 to 65535")
    if (db_path is None) != (security_domain is None):
        raise ValueError("--db and --security-domain must be supplied together")
    return CitadelHTTPServer(
        port, existing_db=Path(db_path).absolute() if db_path is not None else None,
        security_domain=security_domain or SECURITY_DOMAIN,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=0,
                        help="loopback port, 0 chooses a free ephemeral port")
    parser.add_argument("--no-browser", action="store_true",
                        help="print the one-time local launch URL instead")
    parser.add_argument("--db", type=Path,
                        help="approved private existing case DB to inspect read-only")
    parser.add_argument("--security-domain",
                        help="the existing case DB's bound security domain")
    args = parser.parse_args()
    if (args.db is None) != (args.security_domain is None):
        parser.error("--db and --security-domain must be supplied together")
    server = create_server(args.port, db_path=args.db,
                           security_domain=args.security_domain)
    try:
        if args.no_browser:
            print(server.launch_url, flush=True)
        else:
            try:
                opened = webbrowser.open(server.launch_url)
            except (OSError, webbrowser.Error):
                opened = False
            if not opened:
                print("Open the local CITADEL launch link:", server.launch_url, flush=True)
            print("CITADEL local data console is running; close this process to clear its private session.",
                  flush=True)
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        return 0
    finally:
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
