#!/usr/bin/env python3
"""Read-only HTTPS tool transport for Signal Gate.

This process loads one operator-selected local event file at startup. Requests may
only call allowlisted tools against that report; they cannot choose files or SPL.
"""

from __future__ import annotations

import argparse
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
import ssl
import stat
import sys

from signal_gate import InputError, analyze, read_events
from tool_api import TOOLS, ToolError, ToolService


MAX_REQUEST_BYTES = 65_536


class SignalGateHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], service: ToolService,
                 token: str) -> None:
        super().__init__(address, SignalGateHandler)
        self.service = service
        self.token = token


class SignalGateHandler(BaseHTTPRequestHandler):
    server: SignalGateHTTPServer
    server_version = "SignalGate/0.1"
    sys_version = ""

    def setup(self) -> None:
        self.request.settimeout(10)
        super().setup()

    def log_message(self, format: str, *args: object) -> None:
        # Do not log authorization headers, event IDs, tool arguments or paths.
        print(f"signal_gate_https: request from {self.client_address[0]}",
              file=sys.stderr)

    def _json(self, status: int, payload: dict) -> None:
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _authorized(self) -> bool:
        value = self.headers.get("Authorization", "")
        prefix = "Bearer "
        if not value.startswith(prefix) or len(value) > 1024:
            return False
        return hmac.compare_digest(value[len(prefix):], self.server.token)

    def _require_auth(self) -> bool:
        if self._authorized():
            return True
        self._json(401, {"error": {"code": "unauthorized", "message": "Bearer token required"}})
        return False

    def do_GET(self) -> None:
        if self.path == "/health":
            self._json(200, {"status": "ok", "service": "signal-gate"})
            return
        if self.path == "/v1/tools/list":
            if not self._require_auth():
                return
            self._json(200, {"tools": TOOLS})
            return
        self._json(404, {"error": {"code": "not_found", "message": "Unknown endpoint"}})

    def do_POST(self) -> None:
        if self.path != "/v1/tools/call":
            self._json(404, {"error": {"code": "not_found", "message": "Unknown endpoint"}})
            return
        if not self._require_auth():
            return
        if self.headers.get("Transfer-Encoding"):
            self._json(400, {"error": {"code": "bad_request", "message": "Chunked body is unsupported"}})
            return
        if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            self._json(415, {"error": {"code": "unsupported_media_type", "message": "Expected application/json"}})
            return
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isdigit():
            self._json(411, {"error": {"code": "length_required", "message": "Content-Length required"}})
            return
        length = int(lengths[0])
        if length < 1 or length > MAX_REQUEST_BYTES:
            self._json(413, {"error": {"code": "too_large", "message": "Request body exceeds limit"}})
            return
        try:
            raw = self.rfile.read(length)
            request = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            self._json(400, {"error": {"code": "bad_json", "message": "Expected UTF-8 JSON"}})
            return
        if (not isinstance(request, dict) or set(request) - {"name", "arguments"}
                or not isinstance(request.get("name"), str)
                or not isinstance(request.get("arguments", {}), dict)):
            self._json(400, {"error": {"code": "bad_request", "message": "Expected name and object arguments"}})
            return
        try:
            result = self.server.service.dispatch(request["name"], request.get("arguments", {}))
        except ToolError as exc:
            self._json(400, {"error": {"code": exc.code, "message": str(exc)}})
            return
        except Exception:
            self._json(500, {"error": {"code": "internal_error", "message": "Tool call failed"}})
            return
        self._json(200, {"result": result})


def _read_token(path: Path) -> str:
    if stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise ValueError("Token file must not be readable by group or other users")
    token = path.read_text(encoding="utf-8").strip()
    if len(token) < 32 or len(token) > 512 or any(ch.isspace() for ch in token):
        raise ValueError("Token file must contain one 32-512 character token")
    return token


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", required=True, type=Path,
                        help="Local normalized JSONL selected by the operator")
    parser.add_argument("--certfile", required=True, type=Path,
                        help="TLS certificate from your internal PKI")
    parser.add_argument("--keyfile", required=True, type=Path,
                        help="Matching TLS private key")
    parser.add_argument("--token-file", required=True, type=Path,
                        help="Local file with a bearer token, kept private")
    parser.add_argument("--host", default="127.0.0.1",
                        help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8443,
                        help="HTTPS port (default: 8443)")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    try:
        is_loopback = ipaddress.ip_address(args.host).is_loopback
    except ValueError:
        is_loopback = args.host == "localhost"
    if not is_loopback:
        print("signal_gate_https: remote binding needs an internal firewall or reverse proxy; "
              "this small server has no connection limit or TLS handshake timeout",
              file=sys.stderr)
    try:
        report = analyze(read_events(args.events))
        token = _read_token(args.token_file)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certfile=str(args.certfile), keyfile=str(args.keyfile))
        server = SignalGateHTTPServer((args.host, args.port), ToolService(report), token)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    except (InputError, OSError, ValueError, ssl.SSLError) as exc:
        print(f"signal_gate_https: startup failed: {exc}", file=sys.stderr)
        return 2
    print(f"Signal Gate HTTPS ready on https://{args.host}:{args.port}; "
          f"{report['events_processed']} events loaded", file=sys.stderr)
    try:
        with server:
            server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
