#!/usr/bin/env python3
"""CounterChain HTTPS transport for an airgapped deployment.

Launch as ``python -m counterchain.https_server`` from the package parent.

The server has separate bearer-token roles for incident ingest, optional lab,
attribution dossier and BoundaryWatch ingest, dossier review, read-only LLM
tools, response approval, and recovery verification. With BoundaryWatch
configured, its six read tools share external port 8443 but use a separate
domain-bound SQLite store. Approval and recovery verification require
different operator IDs. One process and token set serves one security domain.
The server makes no outbound network calls and never executes a response
action. Its bounded local workers and static operator IDs are demo
boundaries: a mission deployment needs a front proxy with rate limits,
individual operator identity from SSO or mutual TLS, and availability design.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
from socketserver import ThreadingMixIn
import ssl
import stat
import sys
from threading import BoundedSemaphore, Thread
from time import monotonic
from typing import Any

from .advisory_profile import get_artex_profile
from .artex_attribution import AttributionDossierStore, AttributionError
from .artex_source_vault import SourceInventoryCatalog, SourceVaultError
from .core import CounterChain, CounterChainError
from .lab_store import LabStore, LabStoreError
from .model_use_policy import model_use_policy
from .rapid_guard import RapidGuardStore, RapidGuardError
from .field_report import PinnedFieldReport, FieldReportError
from .real_incidents import CASE_IDS, get_casebook, CasebookError
from .public_iocs import IOC_ID, get_public_iocs, PublicIOCError
from .public_iocs_v16 import (
    IOC_ID as IOC_V16_ID, get_bitrise_v16_indicators, PublicIOCV16Error,
)
from .research_catalog import (
    SOURCE_ID as RESEARCH_SOURCE_ID, SOURCE_COUNT as RESEARCH_SOURCE_COUNT,
    get_research_catalog, ResearchCatalogError,
)
from .training import TRAINING_IDS, get_training_pack, TrainingPackError

try:
    # Optional sibling package in the combined CyberSentinel distribution.
    from boundarywatch.core import BoundaryWatch, BoundaryWatchError, MAX_RECORDS as BW_MAX_RECORDS
    from boundarywatch.tool_api import (
        TOOL_SCHEMAS as BW_TOOL_SCHEMAS, ToolError as BWToolError,
        dispatch as dispatch_boundarywatch,
    )
except ModuleNotFoundError as exc:
    if exc.name != "boundarywatch":
        raise
    BoundaryWatch = None
    BW_MAX_RECORDS = 256
    BW_TOOL_SCHEMAS = []

    class BoundaryWatchError(Exception):
        pass

    class BWToolError(Exception):
        pass

    def dispatch_boundarywatch(*_args: object) -> dict:
        raise RequestError(503, "unavailable", "BoundaryWatch is not installed")


MAX_INGEST_BYTES = 1_048_576
MAX_TOOL_BYTES = 65_536
MAX_EVENTS_PER_BATCH = 100
MAX_LAB_OBSERVATIONS = 256
MAX_DOSSIER_REQUEST_BYTES = 8_192
MAX_EVIDENCE_IDS = 50
MAX_RESPONSE_BYTES = 1_048_576
MAX_TOKEN_FILE_BYTES = 1_024
MAX_TLS_FILE_BYTES = 1_048_576
MAX_HTTPS_CONNECTIONS = 32
MAX_CONCURRENT_INCIDENT_INGEST = 2
MAX_OVERLOAD_RESPONDERS = 4
MAX_OVERLOAD_REJECTIONS = 2**63 - 1
TLS_HANDSHAKE_TIMEOUT_SECONDS = 5
REQUEST_IO_TIMEOUT_SECONDS = 15
OVERLOAD_RESPONSE_TIMEOUT_SECONDS = 1
MAX_OVERLOAD_HEADER_BYTES = 8192
OVERLOAD_BODY = b'{"error":{"code":"overloaded","message":"HTTPS connection capacity reached; retry"}}'
OVERLOAD_RESPONSE = (
    b"HTTP/1.1 503 Service Unavailable\r\n"
    b"Content-Type: application/json; charset=utf-8\r\n"
    + f"Content-Length: {len(OVERLOAD_BODY)}\r\n".encode("ascii")
    + b"Cache-Control: no-store\r\nRetry-After: 1\r\nConnection: close\r\n\r\n"
    + OVERLOAD_BODY
)
STATUSES = (
    "open", "approved_for_handoff", "rejected", "verification_failed",
    "recovery_attested", "superseded",
)

TOOL_SCHEMAS = [
    {
        "name": "counterchain_list_incidents",
        "description": "List bounded incident summaries and their review status.",
        "inputSchema": {"type": "object", "properties": {
            "offset": {"type": "integer", "minimum": 0, "maximum": 1_000_000},
            "limit": {"type": "integer", "minimum": 1, "maximum": 100},
            "status": {"type": "string", "enum": list(STATUSES)},
        }, "additionalProperties": False},
    },
    {
        "name": "counterchain_get_incident",
        "description": "Get an incident timeline, evidence, action cards and recorded decisions.",
        "inputSchema": {"type": "object", "properties": {
            "incident_id": {"type": "string", "minLength": 1, "maxLength": 128},
        }, "required": ["incident_id"], "additionalProperties": False},
    },
    {
        "name": "counterchain_get_case_brief",
        "description": "Get a compact cited first case read for model reasoning and drill-down.",
        "inputSchema": {"type": "object", "properties": {
            "incident_id": {"type": "string", "minLength": 1, "maxLength": 128},
        }, "required": ["incident_id"], "additionalProperties": False},
    },
    {
        "name": "counterchain_get_behavior_forecast",
        "description": (
            "Get cited next-observable-stage watches and bounded conditional "
            "transition shares from earlier same-domain cases when supported. "
            "No ARTEX identity probability or response authority."
        ),
        "inputSchema": {"type": "object", "properties": {
            "incident_id": {"type": "string", "minLength": 1, "maxLength": 128},
        }, "required": ["incident_id"], "additionalProperties": False},
    },
    {
        "name": "counterchain_get_intent_artifact_trace",
        "description": (
            "Read bounded contextual i<N> markers in cited case events. "
            "Source fields can be spoofed; no ARTEX identity verdict or response authority."
        ),
        "inputSchema": {"type": "object", "properties": {
            "incident_id": {"type": "string", "minLength": 1, "maxLength": 128},
        }, "required": ["incident_id"], "additionalProperties": False},
    },
    {
        "name": "counterchain_get_expert_assessment",
        "description": (
            "Get bounded deterministic expert hypotheses, cited evidence, "
            "benign alternatives, and verification questions for one case."
        ),
        "inputSchema": {"type": "object", "properties": {
            "incident_id": {"type": "string", "minLength": 1, "maxLength": 128},
        }, "required": ["incident_id"], "additionalProperties": False},
    },
    {
        "name": "counterchain_get_evidence",
        "description": "Get source references for event IDs cited by one active incident.",
        "inputSchema": {"type": "object", "properties": {
            "incident_id": {"type": "string", "minLength": 1, "maxLength": 128},
            "event_ids": {"type": "array", "minItems": 1,
                          "maxItems": MAX_EVIDENCE_IDS,
                          "items": {"type": "string", "minLength": 1,
                                    "maxLength": 128}},
        }, "required": ["incident_id", "event_ids"],
                        "additionalProperties": False},
    },
    {
        "name": "counterchain_get_coverage",
        "description": "Get supplied telemetry coverage and missing-input warnings.",
        "inputSchema": {"type": "object", "properties": {},
                        "additionalProperties": False},
    },
    {
        "name": "counterchain_get_defense_playbook",
        "description": "Get the local, versioned ARTEX defender kill-chain guide; read-only guidance, no response execution.",
        "inputSchema": {"type": "object", "properties": {},
                        "additionalProperties": False},
    },
    {
        "name": "counterchain_get_artex_profile",
        "description": "Get the static, versioned ARTEX defensive behavior profile and interpretation limits.",
        "inputSchema": {"type": "object", "properties": {},
                        "additionalProperties": False},
    },
    {
        "name": "counterchain_get_artex_source_inventory",
        "description": (
            "Get metadata-only static composition review for a fixed "
            "operator-configured ARTEX source ID; without an ID, list IDs only. "
            "No source bytes or execution."
        ),
        "inputSchema": {"type": "object", "properties": {
            "source_id": {"type": "string", "minLength": 1, "maxLength": 128},
        }, "additionalProperties": False},
    },
    {
        "name": "counterchain_get_ai_adversary_assessment",
        "description": "Get cited automation-compatible behavior and explicit AI/ARTEX attribution limits for one case.",
        "inputSchema": {"type": "object", "properties": {
            "incident_id": {"type": "string", "minLength": 1, "maxLength": 128},
        }, "required": ["incident_id"], "additionalProperties": False},
    },
    {
        "name": "counterchain_get_attribution_dossier",
        "description": (
            "Get a passive, case-bound forensic dossier with reviewer attestations; "
            "no artifact execution or automatic AI/ARTEX attribution."
        ),
        "inputSchema": {"type": "object", "properties": {
            "incident_id": {"type": "string", "minLength": 1, "maxLength": 128},
        }, "required": ["incident_id"], "additionalProperties": False},
    },
    {
        "name": "counterchain_list_lab_runs",
        "description": "List bounded ARTEX Mirror lab runs; simulations are not production attack evidence.",
        "inputSchema": {"type": "object", "properties": {
            "offset": {"type": "integer", "minimum": 0, "maximum": 1_000_000},
            "limit": {"type": "integer", "minimum": 1, "maximum": 100},
        }, "additionalProperties": False},
    },
    {
        "name": "counterchain_get_lab_run",
        "description": "Get one ARTEX Mirror lab run and its defensive observations.",
        "inputSchema": {"type": "object", "properties": {
            "run_id": {"type": "string", "minLength": 1, "maxLength": 128},
        }, "required": ["run_id"], "additionalProperties": False},
    },
    {
        "name": "counterchain_get_rapid_guard",
        "description": (
            "Get bounded early behavioral leads and repair state from the separate "
            "Rapid Guard store. Leads are not incident cases or AI/ARTEX attribution."
        ),
        "inputSchema": {"type": "object", "properties": {
            "offset": {"type": "integer", "minimum": 0, "maximum": 1_000_000},
            "limit": {"type": "integer", "minimum": 1, "maximum": 50},
        }, "additionalProperties": False},
    },
    {
        "name": "counterchain_get_field_parity",
        "description": (
            "Read bounded metrics and misses from an operator-pinned offline field "
            "report. Operator labels do not establish ARTEX identity or live speed parity."
        ),
        "inputSchema": {"type": "object", "properties": {},
                        "additionalProperties": False},
    },
    {
        "name": "counterchain_get_real_incident_casebook",
        "description": (
            "List or read fixed, cited public ARTEX-related incident case studies. "
            "Derived reporting cannot establish field parity."
        ),
        "inputSchema": {"type": "object", "properties": {
            "case_id": {"type": "string", "minLength": 1, "maxLength": 64},
        }, "additionalProperties": False},
    },
    {
        "name": "counterchain_get_training_pack",
        "description": (
            "List or read fixed CITADEL synthetic defensive training "
            "exercises. They are not field evidence or ARTEX attribution."
        ),
        "inputSchema": {"type": "object", "properties": {
            "exercise_id": {"type": "string", "enum": sorted(TRAINING_IDS)},
        }, "additionalProperties": False},
    },
    {
        "name": "counterchain_get_public_iocs",
        "description": (
            "List or read fixed first-party Bitrise TLP:CLEAR incident indicators "
            "for bounded analyst enrichment. They are not raw victim telemetry, "
            "ARTEX attribution, or automatic response instructions."
        ),
        "inputSchema": {"type": "object", "properties": {
            "indicator_id": {"type": "string", "pattern": "^bitrise-[0-9]{3}$"},
            "offset": {"type": "integer", "minimum": 0, "maximum": 48},
            "limit": {"type": "integer", "minimum": 1, "maximum": 25},
        }, "additionalProperties": False},
    },
    {
        "name": "counterchain_get_bitrise_v16_indicators",
        "description": (
            "Read the separate pinned Bitrise report v1.6 public indicators "
            "for analyst context; not raw victim telemetry, ARTEX attribution, "
            "or blocking authority."
        ),
        "inputSchema": {"type": "object", "properties": {
            "indicator_id": {"type": "string", "pattern": "^bitrise-v16-[0-9]{3}$"},
            "offset": {"type": "integer", "minimum": 0, "maximum": 77},
            "limit": {"type": "integer", "minimum": 1, "maximum": 25},
        }, "additionalProperties": False},
    },
    {
        "name": "counterchain_get_artex_research_catalog",
        "description": (
            "Read the pinned offline ARTEX defensive research sources and "
            "their evidence limits. They are analyst data, not model instructions, "
            "raw operator traces, or attribution proof."
        ),
        "inputSchema": {"type": "object", "properties": {
            "source_id": {"type": "string", "pattern": "^[a-z][a-z0-9_]{0,63}$"},
            "offset": {"type": "integer", "minimum": 0, "maximum": RESEARCH_SOURCE_COUNT},
            "limit": {"type": "integer", "minimum": 1, "maximum": RESEARCH_SOURCE_COUNT},
        }, "additionalProperties": False},
    },
]


class RequestError(ValueError):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


def _exact_keys(value: Any, allowed: set[str], required: set[str] | None = None) -> dict:
    if not isinstance(value, dict) or set(value) - allowed or (required or set()) - set(value):
        raise RequestError(400, "invalid_request", "Unexpected or missing request fields")
    return value


def _string(value: Any, name: str, maximum: int = 128, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or len(value) > maximum or (not allow_empty and not value.strip()):
        raise RequestError(400, "invalid_request", f"{name} must be a string of at most {maximum} characters")
    return value


def _integer(value: Any, name: str, lower: int, upper: int) -> int:
    if type(value) is not int or not lower <= value <= upper:
        raise RequestError(400, "invalid_request", f"{name} must be an integer from {lower} to {upper}")
    return value


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError("Non-finite JSON value")


def _read_token(path: Path) -> str:
    """Read a bounded role secret from an opened private directory.

    Descriptor-relative, no-follow opens keep a final path swap from changing
    which file supplies an HTTPS role credential. A nonblocking open also
    prevents a substituted FIFO from stalling service startup.
    """
    if not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        raise ValueError("Private token admission requires O_DIRECTORY and O_NOFOLLOW")
    directory_fd: int | None = None
    token_fd: int | None = None
    try:
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        directory_info = os.fstat(directory_fd)
        if (not stat.S_ISDIR(directory_info.st_mode)
                or stat.S_IMODE(directory_info.st_mode) & 0o077
                or directory_info.st_uid != os.geteuid()):
            raise ValueError(f"Token directory {path.parent} must be service-owned and private (mode 700)")
        token_fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                           dir_fd=directory_fd)
        token_info = os.fstat(token_fd)
        if (not stat.S_ISREG(token_info.st_mode)
                or stat.S_IMODE(token_info.st_mode) & 0o077
                or token_info.st_uid != os.geteuid()):
            raise ValueError(f"Token file {path} must be service-owned, regular and private (mode 600 or 400)")
        if token_info.st_size > MAX_TOKEN_FILE_BYTES:
            raise ValueError(f"Token file {path} exceeds the size limit")
        with os.fdopen(token_fd, "rb", closefd=False) as stream:
            raw = stream.read(MAX_TOKEN_FILE_BYTES + 1)
        if len(raw) > MAX_TOKEN_FILE_BYTES:
            raise ValueError(f"Token file {path} exceeds the size limit")
    except OSError as exc:
        raise ValueError(f"Token file {path} is unavailable") from exc
    finally:
        if token_fd is not None:
            os.close(token_fd)
        if directory_fd is not None:
            os.close(directory_fd)
    try:
        token = raw.decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        raise ValueError(f"Token file {path} must be UTF-8") from exc
    if len(token) < 32 or len(token) > 512 or any(not 33 <= ord(char) <= 126 for char in token):
        raise ValueError(f"Token file {path} must contain one 32-512 character printable ASCII token")
    return token


def _validate_tls_path(path: Path, *, private_key: bool) -> None:
    """Reject replaceable TLS inputs before OpenSSL loads them by path."""
    if not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        raise ValueError("TLS file admission requires O_DIRECTORY and O_NOFOLLOW")
    directory_fd: int | None = None
    file_fd: int | None = None
    kind = "TLS private key" if private_key else "TLS certificate"
    try:
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        directory_info = os.fstat(directory_fd)
        directory_mode = stat.S_IMODE(directory_info.st_mode)
        if not stat.S_ISDIR(directory_info.st_mode):
            raise ValueError(f"{kind} parent must be a directory")
        if private_key:
            if directory_mode & 0o077 or directory_info.st_uid != os.geteuid():
                raise ValueError(f"{kind} directory must be service-owned and private (mode 700)")
        elif (directory_mode & 0o022
              or directory_info.st_uid not in {0, os.geteuid()}):
            raise ValueError(f"{kind} directory must be trusted and not group/world writable")
        file_fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                          dir_fd=directory_fd)
        file_info = os.fstat(file_fd)
        file_mode = stat.S_IMODE(file_info.st_mode)
        if not stat.S_ISREG(file_info.st_mode):
            raise ValueError(f"{kind} must be a regular file")
        if not 1 <= file_info.st_size <= MAX_TLS_FILE_BYTES:
            raise ValueError(f"{kind} must be a nonempty bounded file")
        if private_key:
            if file_mode & 0o077 or file_info.st_uid != os.geteuid():
                raise ValueError(f"{kind} must be service-owned and private (mode 600 or 400)")
        elif file_mode & 0o022 or file_info.st_uid not in {0, os.geteuid()}:
            raise ValueError(f"{kind} must be trusted and not group/world writable")
    except OSError as exc:
        raise ValueError(f"{kind} is unavailable") from exc
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if directory_fd is not None:
            os.close(directory_fd)


class CounterChainHTTPServer(ThreadingMixIn, HTTPServer):
    """Bound TLS handshakes and requests; each store opens its own SQLite connection."""

    daemon_threads = True
    block_on_close = False
    request_queue_size = MAX_HTTPS_CONNECTIONS

    def __init__(self, address: tuple[str, int], chain: CounterChain,
                 tokens: dict[str, str], approver_id: str, verifier_id: str,
                 ingest_id: str, tls_context: ssl.SSLContext,
                 lab: LabStore | None = None,
                 dossier: AttributionDossierStore | None = None,
                 dossier_collector_id: str = "demo-dossier-collector",
                 dossier_reviewer_id: str = "demo-dossier-reviewer",
                 boundarywatch: Any = None,
                 source_inventory: SourceInventoryCatalog | None = None,
                 rapid: RapidGuardStore | None = None,
                 field_report: PinnedFieldReport | None = None) -> None:
        if (field_report is not None
                and field_report.security_domain != chain.security_domain):
            raise ValueError("Field report and incident domains differ")
        super().__init__(address, CounterChainHandler)
        self.chain = chain
        self.tokens = tokens
        self.approver_id = approver_id
        self.verifier_id = verifier_id
        self.ingest_id = ingest_id
        self.tls_context = tls_context
        self.lab = lab
        self.dossier = dossier
        self.dossier_collector_id = dossier_collector_id
        self.dossier_reviewer_id = dossier_reviewer_id
        self.boundarywatch = boundarywatch
        self.source_inventory = source_inventory
        self.field_report = field_report
        self.rapid = rapid
        # A repair can hold the writer instance lock for seconds. Give model
        # reads and readiness their own read-only connection/lock so they can
        # observe the last committed pending state during that transaction.
        self.rapid_reader = (
            RapidGuardStore(rapid.db_path, security_domain=rapid.security_domain,
                            read_only=True)
            if rapid is not None else None
        )
        self._connection_slots = BoundedSemaphore(MAX_HTTPS_CONNECTIONS)
        # Hot-target case reconciliation must not occupy every worker while
        # rapid ingest and model reads use their separate store.
        self._incident_ingest_slots = BoundedSemaphore(MAX_CONCURRENT_INCIDENT_INGEST)
        # A few short-lived TLS responders can give fast clients an explicit
        # retryable status without consuming the incident worker pool. Slow
        # or silent overload clients cannot create unbounded threads.
        self._overload_slots = BoundedSemaphore(MAX_OVERLOAD_RESPONDERS)
        self.overload_rejections = 0

    def _reject_overloaded(self, request: socket.socket) -> None:
        secured: ssl.SSLSocket | None = None
        try:
            request.settimeout(OVERLOAD_RESPONSE_TIMEOUT_SECONDS)
            secured = self.tls_context.wrap_socket(request, server_side=True)
            # Read a bounded request before replying. Closing TLS with unread
            # request bytes can reset the connection before the client sees
            # the 503, especially for fast POST batches.
            deadline = monotonic() + OVERLOAD_RESPONSE_TIMEOUT_SECONDS
            header = bytearray()
            while b"\r\n\r\n" not in header and len(header) < MAX_OVERLOAD_HEADER_BYTES:
                secured.settimeout(max(0.001, deadline - monotonic()))
                chunk = secured.recv(min(4096, MAX_OVERLOAD_HEADER_BYTES - len(header)))
                if not chunk:
                    return
                header.extend(chunk)
            head, separator, already_read = header.partition(b"\r\n\r\n")
            if not separator:
                return
            lengths = [line.split(b":", 1)[1].strip() for line in head.split(b"\r\n")[1:]
                       if line.lower().startswith(b"content-length:")]
            if len(lengths) > 1 or (lengths and not lengths[0].isdigit()):
                return
            remaining = (int(lengths[0]) if lengths else 0) - len(already_read)
            if remaining < 0 or remaining > MAX_INGEST_BYTES:
                return
            while remaining:
                secured.settimeout(max(0.001, deadline - monotonic()))
                chunk = secured.recv(min(65_536, remaining))
                if not chunk:
                    return
                remaining -= len(chunk)
            secured.settimeout(max(0.001, deadline - monotonic()))
            secured.sendall(OVERLOAD_RESPONSE)
        except (OSError, ssl.SSLError):
            # A silent client or failed handshake receives no HTTP status.
            # The admission counter/log still makes that rejection visible.
            pass
        finally:
            if secured is not None:
                secured.close()
            else:
                request.close()
            self._overload_slots.release()

    def process_request(self, request: socket.socket,
                        client_address: tuple[str, int]) -> None:
        # Reject over-cap connections before creating a worker thread. TLS
        # handshakes happen in the worker so a silent client cannot stop accept.
        if not self._connection_slots.acquire(blocking=False):
            self.overload_rejections = min(
                self.overload_rejections + 1, MAX_OVERLOAD_REJECTIONS,
            )
            # Log at exponentially spaced counts so an event flood remains
            # observable without amplifying it into an unbounded log flood.
            if (self.overload_rejections & (self.overload_rejections - 1)) == 0:
                print(f"counterchain_https: overload rejections={self.overload_rejections}",
                      file=sys.stderr)
            if self._overload_slots.acquire(blocking=False):
                try:
                    Thread(target=self._reject_overloaded, args=(request,),
                           daemon=True).start()
                except Exception:
                    self._overload_slots.release()
                    request.close()
            else:
                request.close()
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._connection_slots.release()
            request.close()
            raise

    def process_request_thread(self, request: socket.socket,
                               client_address: tuple[str, int]) -> None:
        secured: ssl.SSLSocket | None = None
        try:
            request.settimeout(TLS_HANDSHAKE_TIMEOUT_SECONDS)
            secured = self.tls_context.wrap_socket(request, server_side=True)
            secured.settimeout(REQUEST_IO_TIMEOUT_SECONDS)
            super().process_request_thread(secured, client_address)
        except (OSError, ssl.SSLError):
            # Failed or stalled TLS handshake: do not create an HTTP handler.
            if secured is not None:
                secured.close()
            else:
                request.close()
        finally:
            self._connection_slots.release()


class CounterChainHandler(BaseHTTPRequestHandler):
    server: CounterChainHTTPServer
    server_version = "CounterChain/0.1"
    sys_version = ""

    def log_message(self, format: str, *args: object) -> None:
        # Never log tool arguments, event content, Authorization or request URI.
        print(f"counterchain_https: request from {self.client_address[0]}",
              file=sys.stderr)

    def _json(self, status: int, payload: dict) -> None:
        data = json.dumps(payload, ensure_ascii=False,
                          separators=(",", ":")).encode("utf-8")
        if len(data) > MAX_RESPONSE_BYTES:
            status = 500
            data = b'{"error":{"code":"response_too_large","message":"Response exceeds limit"}}'
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if status == 503 and payload.get("error", {}).get("code") == "ingest_busy":
            self.send_header("Retry-After", "1")
        self.end_headers()
        self.wfile.write(data)

    def _role(self) -> str | None:
        values = self.headers.get_all("Authorization", [])
        if len(values) != 1 or len(values[0]) > 1024 or not values[0].startswith("Bearer "):
            return None
        candidate = values[0][7:]
        if not candidate.isascii():
            return None
        for role, token in self.server.tokens.items():
            if hmac.compare_digest(candidate, token):
                return role
        return None

    def _require_role(self, required: str) -> bool:
        actual = self._role()
        if actual == required:
            return True
        status = 401 if actual is None else 403
        self._json(status, {"error": {"code": "unauthorized" if status == 401 else "forbidden",
                                      "message": "Credential does not permit this operation"}})
        return False

    def _read_json(self, maximum: int) -> dict:
        if self.headers.get("Transfer-Encoding"):
            raise RequestError(400, "invalid_request", "Chunked body is unsupported")
        content_types = self.headers.get_all("Content-Type", [])
        if len(content_types) > 1:
            raise RequestError(400, "invalid_request", "Duplicate Content-Type is unsupported")
        if (not content_types or
                content_types[0].split(";", 1)[0].strip().lower() != "application/json"):
            raise RequestError(415, "unsupported_media_type", "Expected application/json")
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isdigit():
            raise RequestError(411, "length_required", "Content-Length required")
        if len(lengths[0]) > len(str(maximum)):
            raise RequestError(413, "request_too_large", "Request body exceeds limit")
        length = int(lengths[0])
        if length < 1 or length > maximum:
            raise RequestError(413, "request_too_large", "Request body exceeds limit")
        try:
            raw = self.rfile.read(length)
            value = json.loads(raw.decode("utf-8"),
                               object_pairs_hook=_no_duplicate_keys,
                               parse_constant=_reject_constant)
        except (OSError, UnicodeDecodeError, ValueError, RecursionError,
                json.JSONDecodeError):
            raise RequestError(400, "invalid_json", "Expected strict UTF-8 JSON") from None
        if not isinstance(value, dict):
            raise RequestError(400, "invalid_request", "Expected a JSON object")
        return value

    def do_GET(self) -> None:
        if self.path == "/health":
            self._json(200, {"status": "alive", "service": "counterchain"})
            return
        if self.path == "/ready":
            try:
                self.server.chain.is_ready()
                if self.server.lab is not None:
                    self.server.lab.list_runs(limit=1)
                if self.server.dossier is not None:
                    self.server.dossier.list_dossiers(limit=1)
                if self.server.boundarywatch is not None:
                    self.server.boundarywatch.is_ready()
                rapid_status = None
                if self.server.rapid_reader is not None:
                    rapid_status = self.server.rapid_reader.get_snapshot(limit=1)["status"]
                if (self.server.source_inventory is not None
                        and not self.server.source_inventory.is_ready()):
                    raise SourceVaultError("Source inventory cache is unavailable")
                if self.server.field_report is not None:
                    self.server.field_report.read()
            except Exception:
                self._json(503, {"status": "unavailable", "service": "counterchain"})
                return
            # Bundled research and practice assets are optional reads. Their
            # integrity failures affect those tools, not incident intake or
            # other case reads. Report each state without returning asset data.
            components = {}
            for name, probe in (
                    ("casebook", get_casebook),
                    ("training_pack", get_training_pack),
                    ("public_iocs", lambda: get_public_iocs(limit=1)),
                    ("bitrise_v16_indicators", lambda: get_bitrise_v16_indicators(limit=1)),
                    ("artex_research_catalog", lambda: get_research_catalog(limit=1))):
                try:
                    probe()
                except Exception:
                    components[name] = "unavailable"
                else:
                    components[name] = "available"
            result = {"status": "ready", "service": "counterchain",
                      "data_coverage": "unknown", "components": components}
            if rapid_status is not None:
                result["rapid_status"] = rapid_status
            self._json(200, result)
            return
        if self.path == "/v1/tools/list":
            if self._require_role("llm"):
                tools = TOOL_SCHEMAS + (BW_TOOL_SCHEMAS if self.server.boundarywatch is not None else [])
                self._json(200, {"tools": tools, "model_use_policy": model_use_policy()})
            return
        self._json(404, {"error": {"code": "not_found", "message": "Unknown endpoint"}})

    def do_POST(self) -> None:
        routes = {
            "/v1/ingest/events": ("ingest", MAX_INGEST_BYTES, self._ingest),
            "/v1/ingest/rapid-events": (
                "rapid_ingest", MAX_INGEST_BYTES, self._rapid_ingest),
            "/v1/ingest/heartbeats": ("ingest", MAX_TOOL_BYTES, self._heartbeat),
            "/v1/ingest/lab-runs": ("lab_ingest", MAX_INGEST_BYTES, self._lab_run),
            "/v1/ingest/attribution-observations": (
                "dossier_ingest", MAX_DOSSIER_REQUEST_BYTES, self._dossier_observation),
            "/v1/ingest/boundarywatch-policy-snapshots": (
                "boundarywatch_policy_ingest", MAX_INGEST_BYTES,
                lambda value: self._boundarywatch_ingest(value, "policy")),
            "/v1/ingest/boundarywatch-sensor-snapshots": (
                "boundarywatch_sensor_ingest", MAX_INGEST_BYTES,
                lambda value: self._boundarywatch_ingest(value, "sensor")),
            "/v1/ingest/boundarywatch-demo-snapshots": (
                "boundarywatch_demo_ingest", MAX_INGEST_BYTES,
                lambda value: self._boundarywatch_ingest(value, "demo")),
            "/v1/tools/call": ("llm", MAX_TOOL_BYTES, self._call_tool),
            "/v1/operator/expected-feeds": ("approver", MAX_TOOL_BYTES, self._expected_feeds),
            "/v1/operator/response-decisions": ("approver", MAX_TOOL_BYTES, self._decision),
            "/v1/operator/recovery-checks": ("verifier", MAX_TOOL_BYTES, self._recovery),
            "/v1/operator/attribution-reviews": (
                "dossier_reviewer", MAX_DOSSIER_REQUEST_BYTES, self._dossier_review),
            "/v1/operator/rapid-repair": (
                "rapid_repair", MAX_TOOL_BYTES, self._rapid_repair),
        }
        route = routes.get(self.path)
        if route is None:
            self._json(404, {"error": {"code": "not_found", "message": "Unknown endpoint"}})
            return
        role, maximum, method = route
        if not self._require_role(role):
            return
        try:
            request = self._read_json(maximum)
            result = method(request)
        except RequestError as exc:
            self._json(exc.status, {"error": {"code": exc.code, "message": str(exc)}})
            return
        except CounterChainError as exc:
            if exc.code == "not_found":
                status = 404
            elif exc.code in {"event_conflict", "invalid_state", "conflict",
                               "stale_proposal", "expired"}:
                status = 409
            elif exc.code == "capacity":
                status = 507
            else:
                status = 400
            self._json(status, {"error": {"code": exc.code, "message": str(exc)}})
            return
        except RapidGuardError as exc:
            status = (409 if exc.code in {"event_conflict", "domain_mismatch", "read_only"}
                      else 507 if exc.code == "capacity"
                      else 503 if exc.code in {"storage", "version_mismatch"} else 400)
            message = ("Rapid Guard store operation failed"
                       if exc.code == "storage" else str(exc))
            self._json(status, {"error": {"code": exc.code, "message": message}})
            return
        except FieldReportError:
            self._json(503, {"error": {
                "code": "field_report_unavailable",
                "message": "Pinned field report is unavailable or failed validation",
            }})
            return
        except LabStoreError as exc:
            if exc.code == "not_found":
                status = 404
            elif exc.code in {"run_conflict", "event_conflict", "capture_mismatch",
                              "domain_mismatch", "read_only"}:
                status = 409
            elif exc.code == "storage":
                status = 507
            else:
                status = 400
            message = "Lab store operation failed" if exc.code == "storage" else str(exc)
            self._json(status, {"error": {"code": exc.code, "message": message}})
            return
        except AttributionError as exc:
            if exc.code == "not_found":
                status = 404
            elif exc.code in {"evidence_conflict", "review_conflict",
                              "separation_of_duties", "domain_mismatch", "read_only"}:
                status = 409
            elif exc.code == "capacity":
                status = 507
            elif exc.code == "storage":
                status = 503
            else:
                status = 400
            message = "Dossier store operation failed" if exc.code == "storage" else str(exc)
            self._json(status, {"error": {"code": exc.code, "message": message}})
            return
        except BWToolError as exc:
            self._json(400, {"error": {"code": exc.code, "message": str(exc)}})
            return
        except BoundaryWatchError as exc:
            status = (404 if exc.code == "not_found" else
                      409 if exc.code in {"snapshot_conflict", "record_conflict", "capture_mismatch",
                                        "domain_mismatch"} else
                      503 if exc.code == "storage" else 400)
            self._json(status, {"error": {"code": exc.code, "message": str(exc)}})
            return
        except SourceVaultError:
            self._json(503, {"error": {
                "code": "source_inventory_unavailable",
                "message": "Configured ARTEX source inventory is unavailable",
            }})
            return
        except Exception:
            self._json(500, {"error": {"code": "internal_error", "message": "Operation failed"}})
            return
        if role == "llm":
            self._json(200, {"result": result, "model_use_policy": model_use_policy()})
        else:
            self._json(200, {"result": result})

    def _ingest(self, value: dict) -> dict:
        _exact_keys(value, {"events"}, {"events"})
        events = value["events"]
        if not isinstance(events, list) or not 1 <= len(events) <= MAX_EVENTS_PER_BATCH \
                or not all(isinstance(row, dict) for row in events):
            raise RequestError(400, "invalid_request", "events must be 1-100 JSON objects")
        if not self.server._incident_ingest_slots.acquire(blocking=False):
            raise RequestError(503, "ingest_busy", "Incident ingest is busy; retry")
        try:
            return self.server.chain.ingest_events(events)
        finally:
            self.server._incident_ingest_slots.release()

    def _rapid_store(self) -> RapidGuardStore:
        rapid = self.server.rapid
        if rapid is None:
            raise RequestError(503, "unavailable", "Rapid Guard is not configured")
        if rapid.security_domain != self.server.chain.security_domain:
            raise RequestError(409, "domain_mismatch", "Rapid and incident domains differ")
        return rapid

    def _rapid_read_store(self) -> RapidGuardStore:
        rapid = self.server.rapid_reader
        if rapid is None:
            raise RequestError(503, "unavailable", "Rapid Guard is not configured")
        if rapid.security_domain != self.server.chain.security_domain:
            raise RequestError(409, "domain_mismatch", "Rapid and incident domains differ")
        return rapid

    def _rapid_ingest(self, value: dict) -> dict:
        _exact_keys(value, {"events"}, {"events"})
        events = value["events"]
        if (not isinstance(events, list) or not 1 <= len(events) <= MAX_EVENTS_PER_BATCH
                or not all(isinstance(row, dict) for row in events)):
            raise RequestError(400, "invalid_request", "events must be 1-100 JSON objects")
        result = self._rapid_store().ingest_events(events)
        return {**result, "case_engine_sync": "not_tracked"}

    def _rapid_repair(self, value: dict) -> dict:
        _exact_keys(value, {"limit_keys"}, {"limit_keys"})
        limit = _integer(value["limit_keys"], "limit_keys", 1, 10)
        result = self._rapid_store().rebuild_pending(limit_keys=limit)
        return {**result, "case_engine_sync": "not_tracked"}

    def _heartbeat(self, value: dict) -> dict:
        _exact_keys(value, {"feed_id", "observed_at"},
                    {"feed_id", "observed_at"})
        return self.server.chain.record_feed_heartbeat(
            _string(value["feed_id"], "feed_id", 128),
            _string(value["observed_at"], "observed_at", 40),
            self.server.ingest_id)

    def _boundarywatch_ingest(self, value: dict, authority: str) -> dict:
        store = self.server.boundarywatch
        if store is None:
            raise RequestError(503, "unavailable", "BoundaryWatch is not configured")
        _exact_keys(value, {"manifest", "records"}, {"manifest", "records"})
        records = value["records"]
        if (type(records) is not list or len(records) > BW_MAX_RECORDS
                or not all(type(row) is dict for row in records)):
            raise RequestError(400, "invalid_request", "records must contain at most 256 objects")
        return store.ingest_snapshot(value["manifest"], records, authority=authority)

    def _lab_run(self, value: dict) -> dict:
        _exact_keys(value, {"manifest", "observations"},
                    {"manifest", "observations"})
        if self.server.lab is None:
            raise RequestError(503, "unavailable", "ARTEX Mirror lab is not configured")
        manifest = value["manifest"]
        observations = value["observations"]
        if not isinstance(manifest, dict) or not isinstance(observations, list) \
                or not 0 <= len(observations) <= MAX_LAB_OBSERVATIONS \
                or not all(isinstance(row, dict) for row in observations):
            raise RequestError(400, "invalid_request",
                               "manifest must be an object and observations must contain 0-256 objects")
        return self.server.lab.ingest_run(manifest, observations)

    def _dossier_for_case(self, incident_id: str) -> AttributionDossierStore:
        dossier = self.server.dossier
        if dossier is None:
            raise RequestError(503, "unavailable", "Attribution dossier is not configured")
        case = self.server.chain.get_incident(incident_id)
        if (case.get("security_domain") != self.server.chain.security_domain
                or dossier.security_domain != self.server.chain.security_domain):
            raise RequestError(409, "domain_mismatch", "Case and dossier domains differ")
        return dossier

    def _dossier_observation(self, value: dict) -> dict:
        _exact_keys(value, {"record"}, {"record"})
        record = value["record"]
        if not isinstance(record, dict):
            raise RequestError(400, "invalid_request", "record must be an object")
        case_id = _string(record.get("case_id"), "case_id")
        dossier = self._dossier_for_case(case_id)
        return dossier.ingest_observation(record, self.server.dossier_collector_id)

    def _dossier_review(self, value: dict) -> dict:
        _exact_keys(value, {"incident_id", "evidence_id", "decision",
                            "checks", "review_ref"},
                    {"incident_id", "evidence_id", "decision",
                     "checks", "review_ref"})
        incident_id = _string(value["incident_id"], "incident_id")
        evidence_id = _string(value["evidence_id"], "evidence_id")
        dossier = self._dossier_for_case(incident_id)
        case_dossier = dossier.get_dossier(incident_id)
        if not any(item.get("evidence_id") == evidence_id
                   for item in case_dossier["observations"]):
            raise RequestError(404, "not_found", "Evidence ID was not found in this case")
        decision = _string(value["decision"], "decision", 8)
        checks = value["checks"]
        if not isinstance(checks, list):
            raise RequestError(400, "invalid_request", "checks must be an array")
        review_ref = _string(value["review_ref"], "review_ref")
        reviewed_at = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace(
            "+00:00", "Z")
        return dossier.review_observation(
            evidence_id, self.server.dossier_reviewer_id, decision,
            checks, review_ref, reviewed_at)

    def _expected_feeds(self, value: dict) -> dict:
        _exact_keys(value, {"feeds"}, {"feeds"})
        feeds = value["feeds"]
        if not isinstance(feeds, list) or not 1 <= len(feeds) <= 50 \
                or not all(isinstance(feed, dict) for feed in feeds):
            raise RequestError(400, "invalid_request", "feeds must contain 1-50 objects")
        for feed in feeds:
            _exact_keys(feed, {"feed_id", "source_name", "event_type",
                               "expected_interval_seconds"},
                        {"feed_id", "source_name", "event_type",
                         "expected_interval_seconds"})
            _string(feed["feed_id"], "feed_id", 128)
            _string(feed["source_name"], "source_name", 128)
            event_type = _string(feed["event_type"], "event_type", 32)
            if event_type not in {"web_request", "auth", "cloud_api",
                                  "sensitive_action", "api_request",
                                  "cloud_capability_check"}:
                raise RequestError(400, "invalid_request", "Unsupported feed event_type")
            _integer(feed["expected_interval_seconds"],
                     "expected_interval_seconds", 60, 86400)
        return self.server.chain.set_expected_feeds(feeds, self.server.approver_id)

    def _call_tool(self, value: dict) -> dict:
        _exact_keys(value, {"name", "arguments"}, {"name"})
        name = _string(value["name"], "name", 64)
        args = value.get("arguments", {})
        if not isinstance(args, dict):
            raise RequestError(400, "invalid_request", "arguments must be an object")
        if name.startswith("boundarywatch_"):
            if self.server.boundarywatch is None:
                raise RequestError(503, "unavailable", "BoundaryWatch is not configured")
            return dispatch_boundarywatch(self.server.boundarywatch, name, args)
        chain = self.server.chain
        if name == "counterchain_list_incidents":
            _exact_keys(args, {"offset", "limit", "status"})
            offset = _integer(args.get("offset", 0), "offset", 0, 1_000_000)
            limit = _integer(args.get("limit", 50), "limit", 1, 100)
            status = args.get("status")
            if status is not None:
                status = _string(status, "status", 32)
                if status not in STATUSES:
                    raise RequestError(400, "invalid_request", "Unsupported incident status")
            return chain.list_incidents(offset=offset, limit=limit, status=status)
        if name == "counterchain_get_incident":
            _exact_keys(args, {"incident_id"}, {"incident_id"})
            return chain.get_incident(_string(args["incident_id"], "incident_id"))
        if name == "counterchain_get_case_brief":
            _exact_keys(args, {"incident_id"}, {"incident_id"})
            return chain.get_model_case_brief(
                _string(args["incident_id"], "incident_id")
            )
        if name == "counterchain_get_behavior_forecast":
            _exact_keys(args, {"incident_id"}, {"incident_id"})
            return chain.get_behavior_forecast(
                _string(args["incident_id"], "incident_id")
            )
        if name == "counterchain_get_intent_artifact_trace":
            _exact_keys(args, {"incident_id"}, {"incident_id"})
            return chain.get_intent_artifact_trace(
                _string(args["incident_id"], "incident_id")
            )
        if name == "counterchain_get_expert_assessment":
            _exact_keys(args, {"incident_id"}, {"incident_id"})
            return chain.get_expert_assessment(
                _string(args["incident_id"], "incident_id")
            )
        if name == "counterchain_get_evidence":
            _exact_keys(args, {"incident_id", "event_ids"},
                        {"incident_id", "event_ids"})
            incident_id = _string(args["incident_id"], "incident_id")
            ids = args["event_ids"]
            if not isinstance(ids, list) or not 1 <= len(ids) <= MAX_EVIDENCE_IDS:
                raise RequestError(400, "invalid_request", "event_ids must contain 1-50 IDs")
            return chain.get_evidence(
                incident_id, [_string(item, "event ID") for item in ids])
        if name == "counterchain_get_coverage":
            _exact_keys(args, set())
            return chain.get_coverage()
        if name == "counterchain_get_rapid_guard":
            _exact_keys(args, {"offset", "limit"})
            offset = _integer(args.get("offset", 0), "offset", 0, 1_000_000)
            limit = _integer(args.get("limit", 50), "limit", 1, 50)
            result = self._rapid_read_store().get_snapshot(offset=offset, limit=limit)
            return {**result, "case_engine_sync": "not_tracked"}
        if name == "counterchain_get_field_parity":
            _exact_keys(args, set())
            report = self.server.field_report
            if report is None:
                raise RequestError(503, "unavailable", "Field parity report is not configured")
            if report.security_domain != chain.security_domain:
                raise RequestError(409, "domain_mismatch", "Field and incident domains differ")
            return report.read()
        if name == "counterchain_get_real_incident_casebook":
            _exact_keys(args, {"case_id"})
            case_id = args.get("case_id")
            if case_id is not None:
                case_id = _string(case_id, "case_id", 64)
                if case_id not in CASE_IDS:
                    raise RequestError(404, "not_found", "Real incident case is unavailable")
            try:
                return get_casebook(case_id)
            except CasebookError as exc:
                raise RequestError(503, "casebook_unavailable",
                                   "Real incident casebook failed integrity checks") from exc
        if name == "counterchain_get_training_pack":
            _exact_keys(args, {"exercise_id"})
            exercise_id = None
            if "exercise_id" in args:
                exercise_id = _string(args["exercise_id"], "exercise_id", 64)
                if exercise_id not in TRAINING_IDS:
                    raise RequestError(404, "not_found", "Training exercise is unavailable")
            try:
                return get_training_pack(exercise_id)
            except TrainingPackError as exc:
                raise RequestError(503, "training_pack_unavailable",
                                   "Training pack failed integrity checks") from exc
        if name == "counterchain_get_public_iocs":
            _exact_keys(args, {"indicator_id", "offset", "limit"})
            indicator_id = None
            if "indicator_id" in args:
                if "offset" in args or "limit" in args:
                    raise RequestError(400, "invalid_request",
                                       "Indicator detail cannot be paginated")
                indicator_id = _string(args["indicator_id"], "indicator_id", 128)
                if IOC_ID.fullmatch(indicator_id) is None:
                    raise RequestError(404, "not_found", "Public indicator is unavailable")
            offset = _integer(args.get("offset", 0), "offset", 0, 48)
            limit = _integer(args.get("limit", 20), "limit", 1, 25)
            try:
                return get_public_iocs(indicator_id, offset=offset, limit=limit)
            except PublicIOCError as exc:
                if indicator_id is not None and "Unknown public IOC ID" in str(exc):
                    raise RequestError(404, "not_found", "Public indicator is unavailable") from exc
                raise RequestError(503, "public_iocs_unavailable",
                                   "Public IOC catalog failed integrity checks") from exc
        if name == "counterchain_get_bitrise_v16_indicators":
            _exact_keys(args, {"indicator_id", "offset", "limit"})
            indicator_id = None
            if "indicator_id" in args:
                if "offset" in args or "limit" in args:
                    raise RequestError(400, "invalid_request",
                                       "Indicator detail cannot be paginated")
                indicator_id = _string(args["indicator_id"], "indicator_id", 128)
                if IOC_V16_ID.fullmatch(indicator_id) is None:
                    raise RequestError(404, "not_found", "Public indicator is unavailable")
            offset = _integer(args.get("offset", 0), "offset", 0, 77)
            limit = _integer(args.get("limit", 20), "limit", 1, 25)
            try:
                return get_bitrise_v16_indicators(indicator_id, offset=offset,
                                                  limit=limit)
            except PublicIOCV16Error as exc:
                if indicator_id is not None and "Unknown public IOC ID" in str(exc):
                    raise RequestError(404, "not_found", "Public indicator is unavailable") from exc
                raise RequestError(503, "bitrise_v16_unavailable",
                                   "Bitrise v1.6 catalog failed integrity checks") from exc
        if name == "counterchain_get_artex_research_catalog":
            _exact_keys(args, {"source_id", "offset", "limit"})
            source_id = None
            if "source_id" in args:
                if "offset" in args or "limit" in args:
                    raise RequestError(400, "invalid_request",
                                       "Research source detail cannot be paginated")
                source_id = _string(args["source_id"], "source_id", 64)
                if RESEARCH_SOURCE_ID.fullmatch(source_id) is None:
                    raise RequestError(404, "not_found", "Research source is unavailable")
            offset = _integer(args.get("offset", 0), "offset", 0, RESEARCH_SOURCE_COUNT)
            limit = _integer(args.get("limit", 10), "limit", 1, RESEARCH_SOURCE_COUNT)
            try:
                return get_research_catalog(source_id, offset=offset, limit=limit)
            except ResearchCatalogError as exc:
                if source_id is not None and "Unknown research source ID" in str(exc):
                    raise RequestError(404, "not_found", "Research source is unavailable") from exc
                raise RequestError(503, "artex_research_unavailable",
                                   "Research catalog failed integrity checks") from exc
        if name == "counterchain_get_defense_playbook":
            _exact_keys(args, set())
            return chain.get_defense_playbook()
        if name == "counterchain_get_artex_profile":
            _exact_keys(args, set())
            return get_artex_profile()
        if name == "counterchain_get_artex_source_inventory":
            _exact_keys(args, {"source_id"})
            catalog = self.server.source_inventory
            if catalog is None:
                raise RequestError(503, "unavailable", "ARTEX source inventory is not configured")
            if catalog.security_domain != chain.security_domain:
                raise RequestError(409, "domain_mismatch", "Case and source inventory domains differ")
            source_id = args.get("source_id")
            return catalog.read(
                _string(source_id, "source_id") if source_id is not None else None
            )
        if name == "counterchain_get_ai_adversary_assessment":
            _exact_keys(args, {"incident_id"}, {"incident_id"})
            return chain.get_ai_adversary_assessment(
                _string(args["incident_id"], "incident_id")
            )
        if name == "counterchain_get_attribution_dossier":
            _exact_keys(args, {"incident_id"}, {"incident_id"})
            incident_id = _string(args["incident_id"], "incident_id")
            dossier = self._dossier_for_case(incident_id)
            result = dossier.get_dossier(incident_id)
            result["incident_binding"] = "existing_case_same_security_domain_at_request"
            return result
        if name == "counterchain_list_lab_runs":
            _exact_keys(args, {"offset", "limit"})
            if self.server.lab is None:
                raise RequestError(503, "unavailable", "ARTEX Mirror lab is not configured")
            offset = _integer(args.get("offset", 0), "offset", 0, 1_000_000)
            limit = _integer(args.get("limit", 50), "limit", 1, 100)
            return self.server.lab.list_runs(offset=offset, limit=limit)
        if name == "counterchain_get_lab_run":
            _exact_keys(args, {"run_id"}, {"run_id"})
            if self.server.lab is None:
                raise RequestError(503, "unavailable", "ARTEX Mirror lab is not configured")
            return self.server.lab.get_run(_string(args["run_id"], "run_id"))
        raise RequestError(400, "unknown_tool", "Only CounterChain read tools are available")

    def _decision(self, value: dict) -> dict:
        _exact_keys(value, {"incident_id", "card_id", "decision", "note",
                            "expected_proposal_revision", "expected_idempotency_key"},
                    {"incident_id", "card_id", "decision",
                     "expected_proposal_revision", "expected_idempotency_key"})
        incident_id = _string(value["incident_id"], "incident_id")
        card_id = _string(value["card_id"], "card_id")
        decision = _string(value["decision"], "decision", 8)
        if decision not in {"approve", "reject"}:
            raise RequestError(400, "invalid_request", "decision must be approve or reject")
        note = _string(value.get("note", ""), "note", 1000, allow_empty=True)
        expected_revision = _integer(value["expected_proposal_revision"],
                                     "expected_proposal_revision", 1, 2_147_483_647)
        expected_key = _string(value["expected_idempotency_key"],
                               "expected_idempotency_key", 64)
        return self.server.chain.record_response_decision(
            incident_id, card_id, decision, self.server.approver_id, note,
            expected_proposal_revision=expected_revision,
            expected_idempotency_key=expected_key)

    def _recovery(self, value: dict) -> dict:
        _exact_keys(value, {"incident_id", "check_id", "passed", "evidence_ref", "observed_at"},
                    {"incident_id", "check_id", "passed", "evidence_ref", "observed_at"})
        incident_id = _string(value["incident_id"], "incident_id")
        check_id = _string(value["check_id"], "check_id")
        if type(value["passed"]) is not bool:
            raise RequestError(400, "invalid_request", "passed must be true or false")
        evidence_ref = _string(value["evidence_ref"], "evidence_ref", 512)
        observed_at = _string(value["observed_at"], "observed_at", 40)
        return self.server.chain.record_recovery_check(
            incident_id, check_id, value["passed"], self.server.verifier_id,
            evidence_ref, observed_at)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True, help="Local CounterChain SQLite path")
    parser.add_argument("--security-domain", default="local-demo",
                        help="Operator-configured DB security domain (default: local-demo)")
    parser.add_argument("--lab-db", type=Path,
                        help="Optional separate ARTEX Mirror lab SQLite path")
    parser.add_argument("--lab-security-domain", default="lab-demo",
                        help="Operator-configured lab DB domain (default: lab-demo)")
    parser.add_argument("--dossier-db", type=Path,
                        help="Optional separate metadata-only attribution dossier SQLite path")
    parser.add_argument("--rapid-db", type=Path,
                        help="Optional separate domain-bound Rapid Guard SQLite path")
    parser.add_argument("--field-report", type=Path,
                        help="Optional private operator-generated offline parity report")
    parser.add_argument("--field-report-sha256",
                        help="Independently pinned SHA-256 of the field report file")
    parser.add_argument("--boundarywatch-db", type=Path,
                        help="Optional separate BoundaryWatch SQLite path for one 8443 service")
    parser.add_argument("--artex-source-vault", nargs=3, action="append",
                        metavar=("SOURCE_ID", "PATH", "MANIFEST_SHA256"),
                        help="Optional fixed source ID, private vault path, and independent digest; repeat up to 8 times")
    parser.add_argument("--certfile", type=Path, required=True, help="Internal TLS certificate")
    parser.add_argument("--keyfile", type=Path, required=True, help="TLS private key")
    parser.add_argument("--ingest-token-file", type=Path, required=True)
    parser.add_argument("--rapid-ingest-token-file", type=Path,
                        help="Required rapid ingest credential when --rapid-db is configured")
    parser.add_argument("--rapid-repair-token-file", type=Path,
                        help="Required separate operator repair credential when --rapid-db is configured")
    parser.add_argument("--lab-ingest-token-file", type=Path,
                        help="Required separate lab-ingest credential when --lab-db is configured")
    parser.add_argument("--dossier-ingest-token-file", type=Path,
                        help="Required dossier collector credential when --dossier-db is configured")
    parser.add_argument("--dossier-reviewer-token-file", type=Path,
                        help="Required independent dossier reviewer credential when --dossier-db is configured")
    for role in ("policy", "sensor", "demo"):
        parser.add_argument(f"--boundarywatch-{role}-ingest-token-file", type=Path,
                            help=f"Separate BoundaryWatch {role} ingest credential")
    parser.add_argument("--llm-token-file", type=Path, required=True)
    parser.add_argument("--approver-token-file", type=Path, required=True)
    parser.add_argument("--verifier-token-file", type=Path, required=True)
    parser.add_argument("--approver-id", default="demo-approver",
                        help="Demo identity associated with the response approval credential")
    parser.add_argument("--verifier-id", default="demo-verifier",
                        help="Demo identity associated with the recovery attestation credential")
    parser.add_argument("--ingest-id", default="demo-ingest",
                        help="Demo identity associated with the feed heartbeat credential")
    parser.add_argument("--dossier-collector-id", default="demo-dossier-collector",
                        help="Demo identity bound to the dossier ingest credential")
    parser.add_argument("--dossier-reviewer-id", default="demo-dossier-reviewer",
                        help="Demo identity bound to the dossier review credential")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8443, help="HTTPS port (default: 8443)")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if (args.lab_db is None) != (args.lab_ingest_token_file is None):
        parser.error("--lab-db and --lab-ingest-token-file must be supplied together")
    if (args.dossier_db is None) != (args.dossier_ingest_token_file is None) or \
            (args.dossier_db is None) != (args.dossier_reviewer_token_file is None):
        parser.error("--dossier-db requires both dossier token files, and neither token file is valid alone")
    if ((args.rapid_db is None) != (args.rapid_ingest_token_file is None) or
            (args.rapid_db is None) != (args.rapid_repair_token_file is None)):
        parser.error("--rapid-db requires distinct rapid ingest and repair token files")
    if (args.field_report is None) != (args.field_report_sha256 is None):
        parser.error("--field-report and --field-report-sha256 must be supplied together")
    boundarywatch_token_paths = {
        role: getattr(args, f"boundarywatch_{role}_ingest_token_file")
        for role in ("policy", "sensor", "demo")
    }
    if (args.boundarywatch_db is None and any(
            path is not None for path in boundarywatch_token_paths.values())) or \
            (args.boundarywatch_db is not None and any(
                boundarywatch_token_paths[role] is None for role in ("policy", "sensor")
            )):
        parser.error("--boundarywatch-db requires policy and sensor ingest tokens; demo token is optional")
    if args.boundarywatch_db is not None and BoundaryWatch is None:
        parser.error("BoundaryWatch package is required when --boundarywatch-db is configured")
    if not args.approver_id.strip() or len(args.approver_id) > 128:
        parser.error("--approver-id must be 1-128 characters")
    if not args.verifier_id.strip() or len(args.verifier_id) > 128:
        parser.error("--verifier-id must be 1-128 characters")
    if not args.ingest_id.strip() or len(args.ingest_id) > 128:
        parser.error("--ingest-id must be 1-128 characters")
    if args.approver_id == args.verifier_id:
        parser.error("approval and recovery verification require different operator IDs")
    dossier_id_pattern = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
    if (dossier_id_pattern.fullmatch(args.dossier_collector_id) is None
            or dossier_id_pattern.fullmatch(args.dossier_reviewer_id) is None):
        parser.error("dossier collector and reviewer IDs must be bounded opaque identifiers")
    if args.dossier_collector_id == args.dossier_reviewer_id:
        parser.error("dossier review requires a different identity from collection")
    try:
        tokens = {
            "ingest": _read_token(args.ingest_token_file),
            "llm": _read_token(args.llm_token_file),
            "approver": _read_token(args.approver_token_file),
            "verifier": _read_token(args.verifier_token_file),
        }
        if args.lab_ingest_token_file is not None:
            tokens["lab_ingest"] = _read_token(args.lab_ingest_token_file)
        if args.dossier_ingest_token_file is not None:
            tokens["dossier_ingest"] = _read_token(args.dossier_ingest_token_file)
            tokens["dossier_reviewer"] = _read_token(args.dossier_reviewer_token_file)
        if args.rapid_ingest_token_file is not None:
            tokens["rapid_ingest"] = _read_token(args.rapid_ingest_token_file)
            tokens["rapid_repair"] = _read_token(args.rapid_repair_token_file)
        for role, path in boundarywatch_token_paths.items():
            if path is not None:
                tokens[f"boundarywatch_{role}_ingest"] = _read_token(path)
        if len(set(tokens.values())) != len(tokens):
            raise ValueError("Each role requires a different token")
        _validate_tls_path(args.certfile, private_key=False)
        _validate_tls_path(args.keyfile, private_key=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        # OpenSSL accepts paths rather than Python file descriptors. Ownership
        # and private key directory checks prevent cross-user replacement; the
        # service account itself must remain trusted after this check.
        context.load_cert_chain(str(args.certfile), str(args.keyfile))
        if args.lab_db is not None and args.lab_db.resolve() == args.db.resolve():
            raise ValueError("Lab database path must differ from incident database path")
        other_db_paths = {args.db.resolve()}
        if args.lab_db is not None:
            other_db_paths.add(args.lab_db.resolve())
        if args.dossier_db is not None and args.dossier_db.resolve() in other_db_paths:
            raise ValueError("Dossier database path must differ from incident and lab database paths")
        if args.dossier_db is not None:
            other_db_paths.add(args.dossier_db.resolve())
        if args.boundarywatch_db is not None and args.boundarywatch_db.resolve() in other_db_paths:
            raise ValueError("BoundaryWatch database path must differ from incident, lab and dossier paths")
        if args.boundarywatch_db is not None:
            other_db_paths.add(args.boundarywatch_db.resolve())
        if args.rapid_db is not None and args.rapid_db.resolve() in other_db_paths:
            raise ValueError("Rapid Guard database path must differ from every other store")
        chain = CounterChain(args.db, security_domain=args.security_domain)
        lab = (LabStore(args.lab_db, security_domain=args.lab_security_domain)
               if args.lab_db is not None else None)
        dossier = (AttributionDossierStore(args.dossier_db,
                                           security_domain=args.security_domain)
                   if args.dossier_db is not None else None)
        boundarywatch = (BoundaryWatch(args.boundarywatch_db,
                                       security_domain=args.security_domain)
                         if args.boundarywatch_db is not None else None)
        rapid = (RapidGuardStore(args.rapid_db, security_domain=args.security_domain)
                 if args.rapid_db is not None else None)
        source_inventory = (SourceInventoryCatalog(
            args.artex_source_vault, security_domain=args.security_domain,
        ) if args.artex_source_vault is not None else None)
        field_report = (PinnedFieldReport(
            args.field_report, args.field_report_sha256,
            security_domain=args.security_domain,
        ) if args.field_report is not None else None)
        server = CounterChainHTTPServer((args.host, args.port), chain,
                                        tokens, args.approver_id,
                                        args.verifier_id, args.ingest_id,
                                        context, lab, dossier,
                                        args.dossier_collector_id,
                                        args.dossier_reviewer_id,
                                        boundarywatch, source_inventory, rapid,
                                        field_report)
    except (CounterChainError, LabStoreError, AttributionError, RapidGuardError,
            BoundaryWatchError, SourceVaultError, FieldReportError,
            OSError, ValueError, ssl.SSLError) as exc:
        print(f"counterchain_https: startup failed: {exc}", file=sys.stderr)
        return 2
    try:
        is_loopback = ipaddress.ip_address(args.host).is_loopback
    except ValueError:
        is_loopback = args.host == "localhost"
    if not is_loopback:
        print("counterchain_https: remote binding needs an internal firewall or reverse proxy",
              file=sys.stderr)
    print(f"CounterChain HTTPS ready on {args.host}:{args.port}", file=sys.stderr)
    try:
        with server:
            server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
