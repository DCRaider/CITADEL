#!/usr/bin/env python3
"""Loopback HTTPS adapter with separate passive-ingest and LLM-read identities."""

from __future__ import annotations

import argparse
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
from pathlib import Path
import ssl
import stat
import sys
from typing import Any

from .core import BoundaryWatch, BoundaryWatchError, MAX_RECORDS
from .tool_api import TOOL_SCHEMAS, ToolError, dispatch


MAX_INGEST_BYTES = 1_048_576
MAX_TOOL_BYTES = 65_536
MAX_RESPONSE_BYTES = 1_048_576
ROLES = ("policy_ingest", "sensor_ingest", "demo_ingest", "llm")


class RequestError(ValueError):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


def _pairs_no_duplicates(pairs: list[tuple[str, Any]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> None:
    raise ValueError("Non-finite JSON value")


def _read_token(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Token path must be a regular file")
    if stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise ValueError("Token file must be private (mode 600 or 400)")
    token = path.read_text(encoding="utf-8").strip()
    if not 32 <= len(token) <= 512 or any(char.isspace() for char in token):
        raise ValueError("Token file must contain one 32-512 character token")
    return token


class BoundaryWatchHTTPServer(HTTPServer):
    """Reference single-request server; deploy behind a bounded internal gateway."""

    def __init__(self, address: tuple[str, int], store: BoundaryWatch,
                 tokens: dict[str, str], tls_context: ssl.SSLContext) -> None:
        super().__init__(address, BoundaryWatchHandler)
        self.store = store
        self.tokens = tokens
        self.tls_context = tls_context

    def get_request(self) -> tuple[ssl.SSLSocket, tuple[str, int]]:
        raw, address = self.socket.accept()
        raw.settimeout(10)
        try:
            wrapped = self.tls_context.wrap_socket(raw, server_side=True)
        except Exception:
            raw.close()
            raise
        wrapped.settimeout(10)
        return wrapped, address


class BoundaryWatchHandler(BaseHTTPRequestHandler):
    server: BoundaryWatchHTTPServer
    server_version = "BoundaryWatch/0.1"
    sys_version = ""

    def log_message(self, format: str, *args: object) -> None:
        # Do not log request URI, body, token, or source records.
        print(f"boundarywatch_https: request from {self.client_address[0]}",
              file=sys.stderr)

    def _json(self, status: int, payload: dict) -> None:
        encoded = json.dumps(payload, ensure_ascii=False,
                             separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_RESPONSE_BYTES:
            status = 500
            encoded = b'{"error":{"code":"response_too_large","message":"Response exceeds limit"}}'
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(encoded)

    def _role(self) -> str | None:
        headers = self.headers.get_all("Authorization", [])
        if len(headers) != 1 or len(headers[0]) > 1024 or not headers[0].startswith("Bearer "):
            return None
        supplied = headers[0][7:]
        for role, token in self.server.tokens.items():
            if hmac.compare_digest(supplied, token):
                return role
        return None

    def _read_json(self, maximum: int) -> dict:
        if self.headers.get("Transfer-Encoding") is not None:
            raise RequestError(400, "invalid_request", "Transfer-Encoding is unsupported")
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            raise RequestError(415, "unsupported_media_type", "JSON Content-Type is required")
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isdigit():
            raise RequestError(411, "length_required", "One Content-Length is required")
        if len(lengths[0]) > len(str(maximum)):
            raise RequestError(413, "request_too_large", "Request exceeds size limit")
        length = int(lengths[0])
        if not 1 <= length <= maximum:
            raise RequestError(413, "request_too_large", "Request exceeds size limit")
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise RequestError(400, "invalid_request", "Incomplete JSON body")
        try:
            parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs_no_duplicates,
                                parse_constant=_reject_nonfinite)
        except (UnicodeDecodeError, ValueError, RecursionError):
            raise RequestError(400, "invalid_json", "Expected strict UTF-8 JSON") from None
        if type(parsed) is not dict:
            raise RequestError(400, "invalid_json", "Expected a JSON object")
        return parsed

    def _error(self, status: int, code: str, message: str) -> None:
        self._json(status, {"error": {"code": code, "message": message}})

    def do_GET(self) -> None:
        if self.path == "/health":
            self._json(200, {"status": "alive"})
            return
        if self.path == "/ready":
            try:
                self.server.store.is_ready()
            except Exception:
                self._json(503, {"status": "unavailable"})
                return
            self._json(200, {"status": "ready"})
            return
        if self.path == "/v1/tools/list":
            if self._role() != "llm":
                self._error(403, "forbidden", "LLM read credential required")
                return
            self._json(200, {"tools": TOOL_SCHEMAS})
            return
        self._error(404, "not_found", "Unknown endpoint")

    def do_POST(self) -> None:
        routes = {
            "/v1/ingest/policy-snapshots": (
                "policy_ingest", MAX_INGEST_BYTES, "policy"
            ),
            "/v1/ingest/sensor-snapshots": (
                "sensor_ingest", MAX_INGEST_BYTES, "sensor"
            ),
            "/v1/ingest/demo-snapshots": (
                "demo_ingest", MAX_INGEST_BYTES, "demo"
            ),
            "/v1/tools/call": ("llm", MAX_TOOL_BYTES, "tool"),
        }
        route = routes.get(self.path)
        if route is None:
            self._error(404, "not_found", "Unknown endpoint")
            return
        required_role, maximum, operation = route
        if self._role() != required_role:
            self._error(403, "forbidden", "Credential is not authorized for this route")
            return
        try:
            request = self._read_json(maximum)
            if operation == "tool":
                if set(request) != {"name", "arguments"} or type(request["name"]) is not str:
                    raise RequestError(400, "invalid_request", "Tool call requires name and arguments")
                value = dispatch(self.server.store, request["name"], request["arguments"])
            else:
                if set(request) != {"manifest", "records"}:
                    raise RequestError(400, "invalid_request", "Snapshot body requires manifest and records")
                records = request["records"]
                if type(records) is not list or len(records) > MAX_RECORDS:
                    raise RequestError(400, "invalid_request", "Expected at most 256 records")
                value = self.server.store.ingest_snapshot(
                    request["manifest"], records, authority=operation
                )
        except RequestError as exc:
            self._error(exc.status, exc.code, str(exc))
            return
        except ToolError as exc:
            self._error(400, exc.code, str(exc))
            return
        except BoundaryWatchError as exc:
            status = (404 if exc.code == "not_found" else
                      409 if exc.code in {"snapshot_conflict", "record_conflict", "capture_mismatch"}
                      else 503 if exc.code == "storage" else 400)
            self._error(status, exc.code, str(exc))
            return
        except Exception:
            self._error(500, "internal_error", "Operation failed")
            return
        self._json(200, {"result": value})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--security-domain", default="local-demo")
    parser.add_argument("--certfile", type=Path, required=True)
    parser.add_argument("--keyfile", type=Path, required=True)
    for role in ROLES:
        parser.add_argument("--" + role.replace("_", "-") + "-token-file",
                            type=Path, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--allow-nonloopback", action="store_true")
    args = parser.parse_args()
    try:
        address = ipaddress.ip_address(args.host)
        if not address.is_loopback and not args.allow_nonloopback:
            raise ValueError("Non-loopback bind requires --allow-nonloopback and an internal gateway")
        if not 1 <= args.port <= 65535:
            raise ValueError("Port must be 1 to 65535")
        paths = {
            role: getattr(args, role + "_token_file") for role in ROLES
        }
        tokens = {role: _read_token(path) for role, path in paths.items()}
        if len(set(tokens.values())) != len(ROLES):
            raise ValueError("All role tokens must be distinct")
        if args.keyfile.is_symlink() or args.certfile.is_symlink():
            raise ValueError("TLS files must not be symlinks")
        if stat.S_IMODE(args.keyfile.stat().st_mode) & 0o077:
            raise ValueError("TLS key file must be private")
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(str(args.certfile), str(args.keyfile))
        store = BoundaryWatch(args.db, security_domain=args.security_domain)
        server = BoundaryWatchHTTPServer((args.host, args.port), store, tokens, tls)
    except (OSError, ValueError, BoundaryWatchError) as exc:
        print(f"boundarywatch_https: startup failed: {exc}", file=sys.stderr)
        return 2
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
