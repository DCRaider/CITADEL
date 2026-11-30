#!/usr/bin/env python3
"""Read-only MCP stdio gateway for operator-pinned CounterChain case shards.

Example (paths and domain are selected by the operator, never by a model)::

    python3 -m counterchain.enterprise.mcp_server \
      --security-domain example \
      --journal /approved/private/fanout.sqlite

Only the nine sharded case/coverage reads are advertised. Static research,
Rapid Guard, lab, dossier, BoundaryWatch, ingestion, and operator writes need
their separate approved services. This gateway provides no cross-shard
transaction or consistent pagination snapshot.
"""

from __future__ import annotations

import argparse
from copy import deepcopy
import json
from pathlib import Path
import sys
from typing import BinaryIO, TextIO

from counterchain.core import CounterChain, CounterChainError
from counterchain.mcp_server import (
    MAX_REQUEST_BYTES, PROTOCOL_VERSION, TOOLS as BASE_TOOLS,
    _rpc_error, _rpc_result, _tool_result,
)
from counterchain.model_use_policy import MODEL_USE_INSTRUCTIONS
from counterchain.enterprise.fanout import FanoutError, FanoutJournal
from counterchain.enterprise.read_router import (
    ReadRouterError, SUPPORTED_TOOL_NAMES, ShardedReadRouter,
)


SERVER_NAME = "counterchain-sharded"
SERVER_VERSION = "0.1.0"
MAX_RESPONSE_BYTES = 2_500_000
TOOLS = tuple(deepcopy(tool) for tool in BASE_TOOLS
              if tool["name"] in SUPPORTED_TOOL_NAMES)
if {tool["name"] for tool in TOOLS} != SUPPORTED_TOOL_NAMES:
    raise RuntimeError("Sharded tool schemas diverge from the read router")
for _tool in TOOLS:
    if _tool["name"] == "counterchain_list_incidents":
        _tool["description"] = (
            "Bounded best-effort cross-shard case list. Partial failures are explicit; "
            "offset pages are not a consistent snapshot."
        )
        _tool["inputSchema"]["properties"]["offset"]["maximum"] = 1_000
    elif _tool["name"] == "counterchain_get_behavior_forecast":
        _tool["description"] = (
            "Read cited next-observable-stage watches for one case. Cross-shard "
            "reference cohorts are unavailable, so no numerical shares are returned."
        )
    elif _tool["name"] == "counterchain_get_coverage":
        _tool["description"] = (
            "Read bounded visible-shard event counts and explicit partial failures. "
            "Feed completeness and domain-wide heartbeat health remain unknown."
        )


def _strict_pairs(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise ValueError("Non-finite JSON number")


def handle_rpc(message: object, router: ShardedReadRouter,
               state: dict[str, bool]) -> dict | None:
    """Handle a parsed JSON-RPC message with the narrow sharded allowlist."""
    if not isinstance(message, dict):
        return _rpc_error(None, -32600, "Invalid Request: expected an object")
    request_id = message.get("id")
    has_id = "id" in message
    if has_id and (type(request_id) is bool or
                   not isinstance(request_id, (str, int, type(None)))):
        return _rpc_error(None, -32600, "Invalid Request: invalid id")
    if message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
        return _rpc_error(request_id if has_id else None, -32600, "Invalid Request")
    method = message["method"]
    if not has_id:
        if method == "notifications/initialized" and state["initialized"]:
            state["client_ready"] = True
        return None
    params = message.get("params", {})
    if not isinstance(params, dict):
        return _rpc_error(request_id, -32602, "Invalid params: expected an object")
    if method == "initialize":
        if not isinstance(params.get("protocolVersion"), str):
            return _rpc_error(request_id, -32602,
                              "Invalid params: protocolVersion is required")
        state["initialized"] = True
        return _rpc_result(request_id, {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            "instructions": MODEL_USE_INSTRUCTIONS,
        })
    if not state["initialized"]:
        return _rpc_error(request_id, -32002, "Server not initialized")
    if method == "ping":
        return _rpc_result(request_id, {})
    if method == "tools/list":
        if params:
            return _rpc_error(request_id, -32602,
                              "Invalid params: tools/list takes no arguments")
        return _rpc_result(request_id, {"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(name, str) or not isinstance(arguments, dict):
            return _rpc_error(request_id, -32602,
                              "Invalid params: name must be a string and arguments an object")
        if set(params) - {"name", "arguments"}:
            return _rpc_error(request_id, -32602,
                              "Invalid params: unknown tools/call field")
        try:
            result = router.dispatch(name, arguments)
        except (ReadRouterError, CounterChainError) as exc:
            return _rpc_result(request_id, _tool_result({
                "error": {"code": exc.code, "message": str(exc)},
            }, error=True))
        except Exception:
            # Do not expose shard paths or storage internals to the model.
            return _rpc_result(request_id, _tool_result({
                "error": {"code": "internal_error", "message": "Tool request failed"},
            }, error=True))
        return _rpc_result(request_id, _tool_result(result))
    return _rpc_error(request_id, -32601, "Method not found")


def serve(router: ShardedReadRouter, stdin: BinaryIO, stdout: TextIO) -> None:
    """Process bounded newline-delimited JSON-RPC messages until EOF."""
    state = {"initialized": False, "client_ready": False}
    while True:
        raw = stdin.readline(MAX_REQUEST_BYTES + 1)
        if not raw:
            return
        if len(raw) > MAX_REQUEST_BYTES:
            while raw and not raw.endswith(b"\n"):
                raw = stdin.readline(MAX_REQUEST_BYTES + 1)
            response = _rpc_error(None, -32600, "Request line exceeds limit")
        else:
            try:
                message = json.loads(raw.decode("utf-8"),
                                     object_pairs_hook=_strict_pairs,
                                     parse_constant=_reject_constant)
            except (UnicodeDecodeError, ValueError, RecursionError):
                response = _rpc_error(None, -32700, "Parse error")
            else:
                response = handle_rpc(message, router, state)
        if response is None:
            continue
        try:
            encoded = json.dumps(response, ensure_ascii=False, allow_nan=False,
                                 separators=(",", ":"))
            if len(encoded.encode("utf-8")) > MAX_RESPONSE_BYTES:
                encoded = json.dumps(_rpc_error(
                    response.get("id"), -32603, "Response exceeds limit"
                ), separators=(",", ":"))
        except (TypeError, ValueError, RecursionError):
            encoded = json.dumps(_rpc_error(None, -32603, "Response encoding failed"),
                                 separators=(",", ":"))
        stdout.write(encoded + "\n")
        stdout.flush()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--security-domain", required=True,
                        help="Operator-pinned CounterChain security domain")
    parser.add_argument("--journal", type=Path, required=True,
                        help="Absolute path to the operator-pinned fanout journal")
    args = parser.parse_args(argv)
    if not args.journal.is_absolute() or not args.journal.is_file():
        print("counterchain_sharded_mcp: journal setup failed", file=sys.stderr)
        return 2
    try:
        journal = FanoutJournal(args.journal, security_domain=args.security_domain)
        shards: dict[str, CounterChain] = {}
        for partition in range(journal.partitions):
            path = journal.verify_sink(partition, "case")
            shards[f"p{partition:02d}"] = CounterChain(
                path, security_domain=args.security_domain, read_only=True
            )
        router = ShardedReadRouter(shards, security_domain=args.security_domain)
    except (FanoutError, ReadRouterError, CounterChainError, OSError, ValueError):
        print("counterchain_sharded_mcp: journal or shard setup failed", file=sys.stderr)
        return 2
    serve(router, sys.stdin.buffer, sys.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
