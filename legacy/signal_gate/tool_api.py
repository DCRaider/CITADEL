#!/usr/bin/env python3
"""Offline JSON-lines tool interface for a Signal Gate report.

An operator starts this process with a fixed, local --events file. Requests on
stdin can query only the resulting in-memory findings and evidence references.
Each request gets one JSON response line on stdout. No tool argument is a path.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from signal_gate import InputError, analyze, read_events


MAX_REQUEST_BYTES = 65_536
MAX_EVIDENCE_IDS = 50
MAX_PAGE_SIZE = 100


class ToolError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _error(request_id: str | int | None, code: str, message: str) -> dict:
    return {"id": request_id, "ok": False, "error": {"code": code, "message": message}}


def _require_keys(args: dict, allowed: set[str], required: set[str] = frozenset()) -> None:
    unknown = set(args) - allowed
    if unknown:
        raise ToolError("invalid_args", "Unexpected argument(s) for this tool")
    missing = required - set(args)
    if missing:
        raise ToolError("invalid_args", "Missing argument(s): " + ", ".join(sorted(missing)))


def _nonempty_id(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 128:
        raise ToolError("invalid_args", f"{name} must be a non-empty string of at most 128 characters")
    return value


def _nonnegative_int(value: Any, name: str, maximum: int) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise ToolError("invalid_args", f"{name} must be an integer from 0 to {maximum}")
    return value


def _list_findings(report: dict, args: dict) -> dict:
    _require_keys(args, {"offset", "limit"})
    offset = _nonnegative_int(args.get("offset", 0), "offset", 1_000_000)
    limit = _nonnegative_int(args.get("limit", 50), "limit", MAX_PAGE_SIZE)
    if limit == 0:
        raise ToolError("invalid_args", "limit must be at least 1")
    findings = report["findings"]
    page = findings[offset:offset + limit]
    keys = ("finding_id", "rule_id", "label", "review_priority", "start", "end", "entities")
    return {
        "total": len(findings),
        "offset": offset,
        "limit": limit,
        "next_offset": offset + limit if offset + limit < len(findings) else None,
        "events_processed": report["events_processed"],
        "coverage_warnings": report["coverage_warnings"],
        "findings": [{key: finding[key] for key in keys} for finding in page],
    }


def _get_finding(report: dict, args: dict) -> dict:
    _require_keys(args, {"finding_id"}, {"finding_id"})
    finding_id = _nonempty_id(args["finding_id"], "finding_id")
    for finding in report["findings"]:
        if finding["finding_id"] == finding_id:
            return finding
    raise ToolError("not_found", "Finding ID not present in the loaded report")


def _get_evidence(report: dict, args: dict) -> dict:
    _require_keys(args, {"event_ids"}, {"event_ids"})
    requested = args["event_ids"]
    if not isinstance(requested, list) or not 1 <= len(requested) <= MAX_EVIDENCE_IDS:
        raise ToolError("invalid_args", f"event_ids must be a list of 1 to {MAX_EVIDENCE_IDS} IDs")
    event_ids = list(dict.fromkeys(_nonempty_id(item, "event ID") for item in requested))
    evidence_by_id: dict[str, dict] = {}
    for finding in report["findings"]:
        for evidence in finding["evidence"]:
            evidence_by_id.setdefault(evidence["event_id"], evidence)
    missing = [event_id for event_id in event_ids if event_id not in evidence_by_id]
    if missing:
        raise ToolError("not_found", "One or more event IDs are not present in findings")
    return {"events": [evidence_by_id[event_id] for event_id in event_ids]}


_HANDLERS = {
    "signal_gate_list_findings": _list_findings,
    "signal_gate_get_finding": _get_finding,
    "signal_gate_get_evidence": _get_evidence,
}

TOOL_SCHEMAS = {
    "signal_gate_list_findings": {
        "type": "object", "properties": {
            "offset": {"type": "integer", "minimum": 0, "maximum": 1_000_000},
            "limit": {"type": "integer", "minimum": 1, "maximum": MAX_PAGE_SIZE},
        }, "additionalProperties": False,
    },
    "signal_gate_get_finding": {
        "type": "object", "properties": {
            "finding_id": {"type": "string", "minLength": 1, "maxLength": 128},
        }, "required": ["finding_id"], "additionalProperties": False,
    },
    "signal_gate_get_evidence": {
        "type": "object", "properties": {
            "event_ids": {
                "type": "array", "minItems": 1, "maxItems": MAX_EVIDENCE_IDS,
                "items": {"type": "string", "minLength": 1, "maxLength": 128},
            },
        }, "required": ["event_ids"], "additionalProperties": False,
    },
}

TOOLS = [
    {
        "name": "signal_gate_list_findings",
        "description": "List paginated behavioral findings and coverage warnings from the loaded report.",
        "inputSchema": TOOL_SCHEMAS["signal_gate_list_findings"],
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
    },
    {
        "name": "signal_gate_get_finding",
        "description": "Get one finding and its cited evidence references by finding ID.",
        "inputSchema": TOOL_SCHEMAS["signal_gate_get_finding"],
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
    },
    {
        "name": "signal_gate_get_evidence",
        "description": "Get source references for evidence event IDs present in findings.",
        "inputSchema": TOOL_SCHEMAS["signal_gate_get_evidence"],
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
    },
]


class ToolService:
    """Read-only in-memory tool dispatcher shared by local transports."""

    def __init__(self, report: dict) -> None:
        self.report = report

    def dispatch(self, name: str, args: dict) -> dict:
        if not isinstance(name, str) or name not in _HANDLERS:
            raise ToolError("unknown_tool", "Unknown Signal Gate tool")
        if not isinstance(args, dict):
            raise ToolError("invalid_args", "args must be a JSON object")
        return _HANDLERS[name](self.report, args)


def handle_request(report: dict, request: object) -> dict:
    """Return one JSON-serializable response without filesystem or network access."""
    if not isinstance(request, dict):
        return _error(None, "invalid_request", "Request must be a JSON object")
    request_id = request.get("id")
    valid_id = ((isinstance(request_id, str) and 0 < len(request_id) <= 128)
                or (type(request_id) is int and 0 <= request_id <= 9_007_199_254_740_991))
    if not valid_id:
        return _error(None, "invalid_request", "id must be a non-empty string or non-negative integer")
    try:
        if set(request) != {"id", "tool", "args"}:
            raise ToolError("invalid_request", "Request fields must be exactly id, tool, and args")
        result = ToolService(report).dispatch(request["tool"], request["args"])
    except ToolError as exc:
        return _error(request_id, exc.code, str(exc))
    return {"id": request_id, "ok": True, "result": result}


def _write_response(response: dict) -> None:
    json.dump(response, sys.stdout, ensure_ascii=False, separators=(",", ":"))
    sys.stdout.write("\n")
    sys.stdout.flush()


def serve(report: dict) -> None:
    """Read bounded JSON lines from stdin and write one response per line."""
    stream = sys.stdin.buffer
    while True:
        raw = stream.readline(MAX_REQUEST_BYTES + 1)
        if not raw:
            return
        if len(raw) > MAX_REQUEST_BYTES:
            # Discard the rest of this line; never parse it as another request.
            while raw and not raw.endswith(b"\n"):
                raw = stream.readline(MAX_REQUEST_BYTES + 1)
            _write_response(_error(None, "request_too_large",
                                   f"Request line exceeds {MAX_REQUEST_BYTES} bytes"))
            continue
        try:
            request = json.loads(raw)
        except (UnicodeDecodeError, ValueError, RecursionError):
            response = _error(None, "invalid_json", "Request line must be UTF-8 JSON")
        else:
            response = handle_request(report, request)
        _write_response(response)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", required=True, type=Path,
                        help="Operator-selected local normalized JSONL file, loaded once at startup")
    args = parser.parse_args()
    try:
        report = analyze(read_events(args.events))
    except (InputError, OSError) as exc:
        print(f"tool_api: {exc}", file=sys.stderr)
        return 2
    serve(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
