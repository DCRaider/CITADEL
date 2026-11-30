"""Bounded, read-only model tool contract for BoundaryWatch."""

from __future__ import annotations

from typing import Any

from .core import BoundaryWatch


MAX_PAGE = 100
MAX_OFFSET = 1_000_000

TOOL_SCHEMAS = [
    {
        "name": "boundarywatch_list_findings",
        "description": "List bounded defensive AI-stack posture findings with cited source IDs.",
        "inputSchema": {"type": "object", "properties": {
            "offset": {"type": "integer", "minimum": 0, "maximum": MAX_OFFSET},
            "limit": {"type": "integer", "minimum": 1, "maximum": MAX_PAGE},
            "lane": {"type": "string", "enum": ["operational", "synthetic"]},
        }, "additionalProperties": False},
    },
    {
        "name": "boundarywatch_get_finding",
        "description": "Get one source-cited posture finding and its review caveats.",
        "inputSchema": {"type": "object", "properties": {
            "finding_id": {"type": "string", "minLength": 1, "maxLength": 128},
        }, "required": ["finding_id"], "additionalProperties": False},
    },
    {
        "name": "boundarywatch_get_posture",
        "description": "Get an aggregate AI-asset and connector posture summary; unknown coverage stays unknown.",
        "inputSchema": {"type": "object", "properties": {
            "lane": {"type": "string", "enum": ["operational", "synthetic"]},
        }, "additionalProperties": False},
    },
    {
        "name": "boundarywatch_get_coverage",
        "description": "Get source freshness and supplied coverage state.",
        "inputSchema": {"type": "object", "properties": {
            "lane": {"type": "string", "enum": ["operational", "synthetic"]},
        }, "additionalProperties": False},
    },
    {
        "name": "boundarywatch_list_snapshots",
        "description": "List bounded operator-supplied inventory and observation snapshots.",
        "inputSchema": {"type": "object", "properties": {
            "offset": {"type": "integer", "minimum": 0, "maximum": MAX_OFFSET},
            "limit": {"type": "integer", "minimum": 1, "maximum": MAX_PAGE},
            "lane": {"type": "string", "enum": ["operational", "synthetic"]},
        }, "additionalProperties": False},
    },
    {
        "name": "boundarywatch_get_snapshot",
        "description": "Get one supplied snapshot manifest and bounded record references.",
        "inputSchema": {"type": "object", "properties": {
            "snapshot_id": {"type": "string", "minLength": 1, "maxLength": 128},
        }, "required": ["snapshot_id"], "additionalProperties": False},
    },
]


class ToolError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _args(value: Any, allowed: set[str], required: set[str] = frozenset()) -> dict:
    if type(value) is not dict or set(value) - allowed or required - set(value):
        raise ToolError("invalid_args", "Tool arguments have unexpected or missing fields")
    return value


def _int(value: Any, field: str, lower: int, upper: int) -> int:
    if type(value) is not int or not lower <= value <= upper:
        raise ToolError("invalid_args", f"{field} must be an integer from {lower} to {upper}")
    return value


def _id(value: Any, field: str) -> str:
    if type(value) is not str or not value.strip() or len(value) > 128:
        raise ToolError("invalid_args", f"{field} must be a bounded identifier")
    return value


def _lane(value: Any) -> str:
    if value not in ("operational", "synthetic") or type(value) is not str:
        raise ToolError("invalid_args", "lane must be operational or synthetic")
    return value


def dispatch(store: BoundaryWatch, name: str, arguments: Any) -> dict:
    """Only six fixed read methods can be selected by model arguments."""
    if name == "boundarywatch_list_findings":
        args = _args(arguments, {"offset", "limit", "lane"})
        return store.list_findings(
            lane=_lane(args.get("lane", "operational")),
            offset=_int(args.get("offset", 0), "offset", 0, MAX_OFFSET),
            limit=_int(args.get("limit", 50), "limit", 1, MAX_PAGE),
        )
    if name == "boundarywatch_get_finding":
        args = _args(arguments, {"finding_id"}, {"finding_id"})
        return store.get_finding(_id(args["finding_id"], "finding_id"))
    if name == "boundarywatch_get_posture":
        args = _args(arguments, {"lane"})
        return store.get_posture(lane=_lane(args.get("lane", "operational")))
    if name == "boundarywatch_get_coverage":
        args = _args(arguments, {"lane"})
        return store.get_coverage(lane=_lane(args.get("lane", "operational")))
    if name == "boundarywatch_list_snapshots":
        args = _args(arguments, {"offset", "limit", "lane"})
        return store.list_snapshots(
            lane=_lane(args.get("lane", "operational")),
            offset=_int(args.get("offset", 0), "offset", 0, MAX_OFFSET),
            limit=_int(args.get("limit", 50), "limit", 1, MAX_PAGE),
        )
    if name == "boundarywatch_get_snapshot":
        args = _args(arguments, {"snapshot_id"}, {"snapshot_id"})
        return store.get_snapshot(_id(args["snapshot_id"], "snapshot_id"))
    raise ToolError("unknown_tool", "Unknown BoundaryWatch read tool")
