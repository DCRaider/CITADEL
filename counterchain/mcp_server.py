#!/usr/bin/env python3
"""Offline read-only MCP stdio tools for a CounterChain incident database.

Launch from the package parent with ``python -m counterchain.mcp_server --db PATH``.
The operator selects the database path at startup; LLM tool arguments cannot
choose files, submit queries, run commands, or mutate the incident store.
An optional pre-existing lab DB enables read-only ARTEX Mirror run inspection.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import BinaryIO, TextIO

from counterchain.core import CounterChain, CounterChainError, STATUSES as CORE_STATUSES
from counterchain.advisory_profile import get_artex_profile
from counterchain.lab_store import LabStore, LabStoreError
from counterchain.artex_attribution import AttributionDossierStore, AttributionError
from counterchain.artex_source_vault import SourceInventoryCatalog, SourceVaultError
from counterchain.rapid_guard import RapidGuardStore, RapidGuardError
from counterchain.field_report import PinnedFieldReport, FieldReportError
from counterchain.real_incidents import CASE_IDS, get_casebook, CasebookError
from counterchain.public_iocs import IOC_ID, get_public_iocs, PublicIOCError
from counterchain.public_iocs_v16 import (
    IOC_ID as IOC_V16_ID, get_bitrise_v16_indicators, PublicIOCV16Error,
)
from counterchain.research_catalog import (
    SOURCE_ID as RESEARCH_SOURCE_ID, SOURCE_COUNT as RESEARCH_SOURCE_COUNT,
    get_research_catalog, ResearchCatalogError,
)
from counterchain.training import TRAINING_IDS, get_training_pack, TrainingPackError
from counterchain.model_use_policy import (
    MODEL_RESULT_NOTICE, MODEL_USE_INSTRUCTIONS, model_use_policy,
)


PROTOCOL_VERSION = "2025-11-25"
SERVER_NAME = "counterchain"
SERVER_VERSION = "0.1.0"
MAX_REQUEST_BYTES = 65_536
MAX_EVIDENCE_IDS = 50
STATUSES = tuple(sorted(CORE_STATUSES))

TOOLS = [
    {
        "name": "counterchain_list_incidents",
        "description": "List a page of stored incidents with an optional status filter.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "offset": {"type": "integer", "minimum": 0, "maximum": 1_000_000},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
                "status": {"type": "string", "enum": list(STATUSES)},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "counterchain_get_incident",
        "description": (
            "Get one incident, including its timeline, findings, review cards, "
            "decisions, and recovery checks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"incident_id": {"type": "string", "minLength": 1, "maxLength": 128}},
            "required": ["incident_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "counterchain_get_case_brief",
        "description": (
            "Get a compact, citation-preserving first read of one case for model "
            "reasoning; use case-bound evidence or the full incident for detail."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"incident_id": {"type": "string", "minLength": 1, "maxLength": 128}},
            "required": ["incident_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "counterchain_get_behavior_forecast",
        "description": (
            "Read cited next-observable-stage watch hypotheses and, only with "
            "enough earlier same-domain cases, conditional observed transition "
            "shares. No ARTEX identity probability or response authority."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"incident_id": {"type": "string", "minLength": 1, "maxLength": 128}},
            "required": ["incident_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "counterchain_get_intent_artifact_trace",
        "description": (
            "Read bounded contextual i<N> marker sightings in one case's cited "
            "events. Source fields can be spoofed; this does not prove ARTEX, "
            "operator identity, or model intent and grants no response authority."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"incident_id": {"type": "string", "minLength": 1, "maxLength": 128}},
            "required": ["incident_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "counterchain_get_expert_assessment",
        "description": (
            "Get bounded deterministic expert hypotheses, cited behavioral evidence, "
            "benign alternatives, and verification questions for one case. "
            "No ARTEX execution or attribution verdict."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"incident_id": {"type": "string", "minLength": 1, "maxLength": 128}},
            "required": ["incident_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "counterchain_get_evidence",
        "description": "Get evidence references cited by one active incident's findings.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "incident_id": {"type": "string", "minLength": 1, "maxLength": 128},
                "event_ids": {
                    "type": "array", "minItems": 1, "maxItems": MAX_EVIDENCE_IDS,
                    "items": {"type": "string", "minLength": 1, "maxLength": 128},
                },
            },
            "required": ["incident_id", "event_ids"],
            "additionalProperties": False,
        },
    },
    {
        "name": "counterchain_get_coverage",
        "description": "Get the stored source-coverage summary and completeness warnings.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "counterchain_get_defense_playbook",
        "description": (
            "Get the static ARTEX-informed defensive phase map, expected evidence, "
            "and analyst tool/artifact workflow."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "counterchain_get_artex_profile",
        "description": "Get a static, versioned defensive profile of ARTEX behaviors and interpretation limits.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "counterchain_get_artex_source_inventory",
        "description": (
            "Get metadata-only inventory and static composition review of an "
            "operator-configured local ARTEX source copy by fixed ID; without "
            "an ID, list configured IDs only. No code bytes or execution."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"source_id": {"type": "string", "minLength": 1, "maxLength": 128}},
            "additionalProperties": False,
        },
    },
    {
        "name": "counterchain_get_ai_adversary_assessment",
        "description": (
            "Get a case-local, evidence-citing assessment of automation-compatible "
            "behavior, benign alternatives, coverage gaps, and unproven AI/ARTEX attribution."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"incident_id": {"type": "string", "minLength": 1, "maxLength": 128}},
            "required": ["incident_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "counterchain_get_attribution_dossier",
        "description": (
            "Get passive, case-bound framework identity evidence and independent "
            "review attestations. Original ARTEX identity remains unproven."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"incident_id": {"type": "string", "minLength": 1, "maxLength": 128}},
            "required": ["incident_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "counterchain_list_lab_runs",
        "description": "List bounded ARTEX Mirror lab runs; simulations are not production attack evidence.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "offset": {"type": "integer", "minimum": 0, "maximum": 1_000_000},
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "counterchain_get_lab_run",
        "description": "Get one ARTEX Mirror lab run and its defensive observations.",
        "inputSchema": {
            "type": "object",
            "properties": {"run_id": {"type": "string", "minLength": 1, "maxLength": 128}},
            "required": ["run_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "counterchain_get_rapid_guard",
        "description": (
            "Get bounded early behavioral leads and repair state from the separate "
            "Rapid Guard store. Leads are not incident cases or AI/ARTEX attribution."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "offset": {"type": "integer", "minimum": 0, "maximum": 1_000_000},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "counterchain_get_field_parity",
        "description": (
            "Read bounded metrics and misses from an operator-pinned offline field "
            "report. Capture labels do not prove ARTEX identity or real speed parity."
        ),
        "inputSchema": {"type": "object", "properties": {},
                        "additionalProperties": False},
    },
    {
        "name": "counterchain_get_real_incident_casebook",
        "description": (
            "List or read fixed, cited public ARTEX-related incident case studies. "
            "These derived reports are not raw telemetry or real parity evidence."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"case_id": {"type": "string", "minLength": 1,
                                        "maxLength": 64}},
            "additionalProperties": False,
        },
    },
    {
        "name": "counterchain_get_training_pack",
        "description": (
            "List or read fixed CITADEL synthetic defensive training "
            "exercises. Exercises are not field evidence or ARTEX attribution."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"exercise_id": {"type": "string", "enum": sorted(TRAINING_IDS)}},
            "additionalProperties": False,
        },
    },
    {
        "name": "counterchain_get_public_iocs",
        "description": (
            "List or read fixed first-party Bitrise TLP:CLEAR incident indicators "
            "for bounded analyst enrichment. They are not raw victim telemetry, "
            "ARTEX attribution, or automatic response instructions."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "indicator_id": {"type": "string", "pattern": "^bitrise-[0-9]{3}$"},
                "offset": {"type": "integer", "minimum": 0, "maximum": 48},
                "limit": {"type": "integer", "minimum": 1, "maximum": 25},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "counterchain_get_bitrise_v16_indicators",
        "description": (
            "List or read the separate pinned Bitrise report v1.6 public "
            "indicator catalog. Published indicators are context for analyst "
            "review, not raw telemetry, ARTEX attribution, or blocking authority."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "indicator_id": {"type": "string", "pattern": "^bitrise-v16-[0-9]{3}$"},
                "offset": {"type": "integer", "minimum": 0, "maximum": 77},
                "limit": {"type": "integer", "minimum": 1, "maximum": 25},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "counterchain_get_artex_research_catalog",
        "description": (
            "List or read the pinned offline ARTEX defensive research source catalog. "
            "Descriptions explain public evidence and limits; they are not raw "
            "operator or victim traces, model instructions, or attribution proof."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "source_id": {"type": "string", "pattern": "^[a-z][a-z0-9_]{0,63}$"},
                "offset": {"type": "integer", "minimum": 0, "maximum": RESEARCH_SOURCE_COUNT},
                "limit": {"type": "integer", "minimum": 1, "maximum": RESEARCH_SOURCE_COUNT},
            },
            "additionalProperties": False,
        },
    },
]


class ToolInputError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _strict_args(args: object, allowed: set[str], required: set[str] = frozenset()) -> dict:
    if not isinstance(args, dict):
        raise ToolInputError("invalid_args", "Tool arguments must be a JSON object")
    if set(args) - allowed:
        raise ToolInputError("invalid_args", "Unexpected tool argument")
    if required - set(args):
        raise ToolInputError("invalid_args", "Missing required tool argument")
    return args


def _id(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 128:
        raise ToolInputError("invalid_args", f"{label} must be a non-empty string of at most 128 characters")
    return value


def _bounded_int(value: object, label: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ToolInputError("invalid_args", f"{label} must be an integer from {minimum} to {maximum}")
    return value


def dispatch(core: CounterChain, name: str, args: object,
             lab: LabStore | None = None,
             dossier: AttributionDossierStore | None = None,
             source_inventory: SourceInventoryCatalog | None = None,
             rapid: RapidGuardStore | None = None,
             field_report: PinnedFieldReport | None = None) -> dict:
    """Only explicit read methods are reachable from model arguments."""
    if name == "counterchain_list_incidents":
        args = _strict_args(args, {"offset", "limit", "status"})
        offset = _bounded_int(args.get("offset", 0), "offset", 0, 1_000_000)
        limit = _bounded_int(args.get("limit", 50), "limit", 1, 100)
        status = args.get("status")
        if status is not None and status not in STATUSES:
            raise ToolInputError("invalid_args", "status must be a supported incident status")
        return core.list_incidents(offset=offset, limit=limit, status=status)
    if name == "counterchain_get_incident":
        args = _strict_args(args, {"incident_id"}, {"incident_id"})
        return core.get_incident(_id(args["incident_id"], "incident_id"))
    if name == "counterchain_get_case_brief":
        args = _strict_args(args, {"incident_id"}, {"incident_id"})
        return core.get_model_case_brief(_id(args["incident_id"], "incident_id"))
    if name == "counterchain_get_behavior_forecast":
        args = _strict_args(args, {"incident_id"}, {"incident_id"})
        return core.get_behavior_forecast(_id(args["incident_id"], "incident_id"))
    if name == "counterchain_get_intent_artifact_trace":
        args = _strict_args(args, {"incident_id"}, {"incident_id"})
        return core.get_intent_artifact_trace(_id(args["incident_id"], "incident_id"))
    if name == "counterchain_get_expert_assessment":
        args = _strict_args(args, {"incident_id"}, {"incident_id"})
        return core.get_expert_assessment(_id(args["incident_id"], "incident_id"))
    if name == "counterchain_get_evidence":
        args = _strict_args(args, {"incident_id", "event_ids"},
                            {"incident_id", "event_ids"})
        incident_id = _id(args["incident_id"], "incident_id")
        event_ids = args["event_ids"]
        if not isinstance(event_ids, list) or not 1 <= len(event_ids) <= MAX_EVIDENCE_IDS:
            raise ToolInputError("invalid_args", "event_ids must contain 1 to 50 IDs")
        validated = list(dict.fromkeys(_id(item, "event ID") for item in event_ids))
        return core.get_evidence(incident_id, validated)
    if name == "counterchain_get_coverage":
        _strict_args(args, set())
        return core.get_coverage()
    if name == "counterchain_get_rapid_guard":
        args = _strict_args(args, {"offset", "limit"})
        if rapid is None:
            raise ToolInputError("unavailable", "Rapid Guard is not configured")
        if rapid.security_domain != core.security_domain:
            raise ToolInputError("domain_mismatch", "Rapid and incident domains differ")
        offset = _bounded_int(args.get("offset", 0), "offset", 0, 1_000_000)
        limit = _bounded_int(args.get("limit", 50), "limit", 1, 50)
        return {**rapid.get_snapshot(offset=offset, limit=limit),
                "case_engine_sync": "not_tracked"}
    if name == "counterchain_get_field_parity":
        _strict_args(args, set())
        if field_report is None:
            raise ToolInputError("unavailable", "Field parity report is not configured")
        if field_report.security_domain != core.security_domain:
            raise ToolInputError("domain_mismatch", "Field report and incident domains differ")
        return field_report.read()
    if name == "counterchain_get_real_incident_casebook":
        args = _strict_args(args, {"case_id"})
        case_id = args.get("case_id")
        if case_id is not None:
            case_id = _id(case_id, "case_id")
            if case_id not in CASE_IDS:
                raise ToolInputError("not_found", "Real incident case is unavailable")
        try:
            return get_casebook(case_id)
        except CasebookError as exc:
            raise ToolInputError("unavailable", "Real incident casebook failed integrity checks") from exc
    if name == "counterchain_get_training_pack":
        args = _strict_args(args, {"exercise_id"})
        exercise_id = None
        if "exercise_id" in args:
            exercise_id = _id(args["exercise_id"], "exercise_id")
            if exercise_id not in TRAINING_IDS:
                raise ToolInputError("not_found", "Training exercise is unavailable")
        try:
            return get_training_pack(exercise_id)
        except TrainingPackError as exc:
            raise ToolInputError("unavailable", "Training pack failed integrity checks") from exc
    if name == "counterchain_get_public_iocs":
        args = _strict_args(args, {"indicator_id", "offset", "limit"})
        indicator_id = None
        if "indicator_id" in args:
            if "offset" in args or "limit" in args:
                raise ToolInputError("invalid_args", "Indicator detail cannot be paginated")
            indicator_id = _id(args["indicator_id"], "indicator_id")
            if IOC_ID.fullmatch(indicator_id) is None:
                raise ToolInputError("not_found", "Public indicator is unavailable")
        offset = _bounded_int(args.get("offset", 0), "offset", 0, 48)
        limit = _bounded_int(args.get("limit", 20), "limit", 1, 25)
        try:
            return get_public_iocs(indicator_id, offset=offset, limit=limit)
        except PublicIOCError as exc:
            if indicator_id is not None and "Unknown public IOC ID" in str(exc):
                raise ToolInputError("not_found", "Public indicator is unavailable") from exc
            raise ToolInputError("unavailable", "Public IOC catalog failed integrity checks") from exc
    if name == "counterchain_get_bitrise_v16_indicators":
        args = _strict_args(args, {"indicator_id", "offset", "limit"})
        indicator_id = None
        if "indicator_id" in args:
            if "offset" in args or "limit" in args:
                raise ToolInputError("invalid_args", "Indicator detail cannot be paginated")
            indicator_id = _id(args["indicator_id"], "indicator_id")
            if IOC_V16_ID.fullmatch(indicator_id) is None:
                raise ToolInputError("not_found", "Public indicator is unavailable")
        offset = _bounded_int(args.get("offset", 0), "offset", 0, 77)
        limit = _bounded_int(args.get("limit", 20), "limit", 1, 25)
        try:
            return get_bitrise_v16_indicators(indicator_id, offset=offset, limit=limit)
        except PublicIOCV16Error as exc:
            if indicator_id is not None and "Unknown public IOC ID" in str(exc):
                raise ToolInputError("not_found", "Public indicator is unavailable") from exc
            raise ToolInputError("unavailable", "Bitrise v1.6 catalog failed integrity checks") from exc
    if name == "counterchain_get_artex_research_catalog":
        args = _strict_args(args, {"source_id", "offset", "limit"})
        source_id = None
        if "source_id" in args:
            if "offset" in args or "limit" in args:
                raise ToolInputError("invalid_args", "Research source detail cannot be paginated")
            source_id = _id(args["source_id"], "source_id")
            if RESEARCH_SOURCE_ID.fullmatch(source_id) is None:
                raise ToolInputError("not_found", "Research source is unavailable")
        offset = _bounded_int(args.get("offset", 0), "offset", 0, RESEARCH_SOURCE_COUNT)
        limit = _bounded_int(args.get("limit", 10), "limit", 1, RESEARCH_SOURCE_COUNT)
        try:
            return get_research_catalog(source_id, offset=offset, limit=limit)
        except ResearchCatalogError as exc:
            if source_id is not None and "Unknown research source ID" in str(exc):
                raise ToolInputError("not_found", "Research source is unavailable") from exc
            raise ToolInputError("unavailable", "Research catalog failed integrity checks") from exc
    if name == "counterchain_get_defense_playbook":
        _strict_args(args, set())
        return core.get_defense_playbook()
    if name == "counterchain_get_artex_profile":
        _strict_args(args, set())
        return get_artex_profile()
    if name == "counterchain_get_artex_source_inventory":
        args = _strict_args(args, {"source_id"})
        if source_inventory is None:
            raise ToolInputError("unavailable", "ARTEX source inventory is not configured")
        if source_inventory.security_domain != core.security_domain:
            raise ToolInputError("domain_mismatch", "Case and source inventory domains differ")
        source_id = args.get("source_id")
        return source_inventory.read(_id(source_id, "source_id") if source_id is not None else None)
    if name == "counterchain_get_ai_adversary_assessment":
        args = _strict_args(args, {"incident_id"}, {"incident_id"})
        return core.get_ai_adversary_assessment(_id(args["incident_id"], "incident_id"))
    if name == "counterchain_get_attribution_dossier":
        args = _strict_args(args, {"incident_id"}, {"incident_id"})
        if dossier is None:
            raise ToolInputError("unavailable", "Framework attribution dossier is not configured")
        if dossier.security_domain != core.security_domain:
            raise ToolInputError("domain_mismatch", "Case and dossier domains differ")
        incident_id = _id(args["incident_id"], "incident_id")
        core.get_incident(incident_id)
        result = dossier.get_dossier(incident_id)
        result["case_binding"] = "case_id_exists_in_same_security_domain"
        return result
    if name == "counterchain_list_lab_runs":
        args = _strict_args(args, {"offset", "limit"})
        if lab is None:
            raise ToolInputError("unavailable", "ARTEX Mirror lab is not configured")
        offset = _bounded_int(args.get("offset", 0), "offset", 0, 1_000_000)
        limit = _bounded_int(args.get("limit", 50), "limit", 1, 100)
        return lab.list_runs(offset=offset, limit=limit)
    if name == "counterchain_get_lab_run":
        args = _strict_args(args, {"run_id"}, {"run_id"})
        if lab is None:
            raise ToolInputError("unavailable", "ARTEX Mirror lab is not configured")
        return lab.get_run(_id(args["run_id"], "run_id"))
    raise ToolInputError("unknown_tool", "Unknown CounterChain tool")


def _rpc_result(request_id: str | int | None, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _rpc_error(request_id: str | int | None, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": request_id,
            "error": {"code": code, "message": message}}


def _tool_result(payload: dict, *, error: bool = False) -> dict:
    result = {
        "content": [
            {"type": "text", "text": json.dumps(payload, ensure_ascii=False)},
            {"type": "text", "text": MODEL_RESULT_NOTICE},
        ],
        "structuredContent": payload,
        "_meta": {"counterchain_model_use_policy": model_use_policy()},
    }
    if error:
        result["isError"] = True
    return result


def handle_rpc(message: object, core: CounterChain, state: dict[str, bool],
               lab: LabStore | None = None,
               dossier: AttributionDossierStore | None = None,
               source_inventory: SourceInventoryCatalog | None = None,
               rapid: RapidGuardStore | None = None,
               field_report: PinnedFieldReport | None = None) -> dict | None:
    """Handle one parsed JSON-RPC message; notifications receive no response."""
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
            return _rpc_error(request_id, -32602, "Invalid params: tools/list takes no arguments")
        return _rpc_result(request_id, {"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(name, str) or not isinstance(arguments, dict):
            return _rpc_error(request_id, -32602,
                              "Invalid params: name must be a string and arguments an object")
        if set(params) - {"name", "arguments"}:
            return _rpc_error(request_id, -32602, "Invalid params: unknown tools/call field")
        try:
            result = dispatch(core, name, arguments, lab, dossier, source_inventory,
                              rapid, field_report)
        except (ToolInputError, CounterChainError, LabStoreError,
                AttributionError, SourceVaultError, RapidGuardError,
                FieldReportError) as exc:
            code = getattr(exc, "code", "source_integrity")
            return _rpc_result(request_id, _tool_result({
                "error": {"code": code, "message": str(exc)},
            }, error=True))
        except Exception:
            # Do not leak database paths or internal details into the LLM context.
            return _rpc_result(request_id, _tool_result({
                "error": {"code": "internal_error", "message": "Tool request failed"},
            }, error=True))
        return _rpc_result(request_id, _tool_result(result))
    return _rpc_error(request_id, -32601, "Method not found")


def serve(core: CounterChain, stdin: BinaryIO, stdout: TextIO,
          lab: LabStore | None = None,
          dossier: AttributionDossierStore | None = None,
          source_inventory: SourceInventoryCatalog | None = None,
          rapid: RapidGuardStore | None = None,
          field_report: PinnedFieldReport | None = None) -> None:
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
                message = json.loads(raw)
            except (UnicodeDecodeError, ValueError, RecursionError):
                response = _rpc_error(None, -32700, "Parse error")
            else:
                response = handle_rpc(message, core, state, lab, dossier,
                                      source_inventory, rapid, field_report)
        if response is not None:
            stdout.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n")
            stdout.flush()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True,
                        help="Operator-selected existing CounterChain SQLite database")
    parser.add_argument("--security-domain", default="local-demo",
                        help="Operator-selected database domain (default: local-demo)")
    parser.add_argument("--lab-db", type=Path,
                        help="Optional existing ARTEX Mirror lab SQLite DB (read-only)")
    parser.add_argument("--lab-security-domain", default="lab-demo",
                        help="Operator-selected lab DB domain (default: lab-demo)")
    parser.add_argument("--dossier-db", type=Path,
                        help="Optional existing passive ARTEX attribution dossier DB (read-only)")
    parser.add_argument("--rapid-db", type=Path,
                        help="Optional existing separate Rapid Guard SQLite DB (read-only)")
    parser.add_argument("--field-report", type=Path,
                        help="Optional private operator-generated offline parity report")
    parser.add_argument("--field-report-sha256",
                        help="Independently pinned SHA-256 of the field report file")
    parser.add_argument("--artex-source-vault", nargs=3, action="append",
                        metavar=("SOURCE_ID", "PATH", "MANIFEST_SHA256"),
                        help="Optional fixed source ID, private vault path and independent digest; repeat up to 8 times")
    args = parser.parse_args()
    if (args.field_report is None) != (args.field_report_sha256 is None):
        parser.error("--field-report and --field-report-sha256 must be supplied together")
    if not args.db.is_file():
        print("counterchain_mcp: database file does not exist", file=sys.stderr)
        return 2
    if args.lab_db is not None and not args.lab_db.is_file():
        print("counterchain_mcp: lab database file does not exist", file=sys.stderr)
        return 2
    if args.dossier_db is not None and not args.dossier_db.is_file():
        print("counterchain_mcp: dossier database file does not exist", file=sys.stderr)
        return 2
    if args.rapid_db is not None and not args.rapid_db.is_file():
        print("counterchain_mcp: Rapid Guard database file does not exist", file=sys.stderr)
        return 2
    try:
        core = CounterChain(args.db, read_only=True,
                            security_domain=args.security_domain)
        lab = (LabStore(args.lab_db, security_domain=args.lab_security_domain,
                        read_only=True) if args.lab_db is not None else None)
        dossier = (AttributionDossierStore(
            args.dossier_db, security_domain=args.security_domain, read_only=True
        ) if args.dossier_db is not None else None)
        rapid = (RapidGuardStore(
            args.rapid_db, security_domain=args.security_domain, read_only=True
        ) if args.rapid_db is not None else None)
        source_inventory = (SourceInventoryCatalog(
            args.artex_source_vault, security_domain=args.security_domain,
        ) if args.artex_source_vault is not None else None)
        field_report = (PinnedFieldReport(
            args.field_report, args.field_report_sha256,
            security_domain=args.security_domain,
        ) if args.field_report is not None else None)
    except (CounterChainError, LabStoreError, AttributionError, RapidGuardError,
            SourceVaultError, FieldReportError, OSError, ValueError) as exc:
        print(f"counterchain_mcp: {exc}", file=sys.stderr)
        return 2
    serve(core, sys.stdin.buffer, sys.stdout, lab, dossier, source_inventory,
          rapid, field_report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
