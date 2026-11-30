"""Pinned Bitrise report v1.6 indicators, separate from preliminary v1.0.

This is a read-only offline catalog. The indicator JSON is first-party public
intelligence, not raw victim telemetry or a record of ARTEX planner activity.
No regex is executed, no event is matched, and no response action is taken.
"""

from __future__ import annotations

from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any


ASSET_PATH = Path(__file__).with_name("real_incidents") / "bitrise_report_1_6_indicators.json"
ASSET_URL = "https://bitrise.io/artex-incident-report/indicators.json"
REPORT_URL = "https://bitrise.io/artex-incident-report"
ASSET_SHA256 = "85ba8b2731a4d472d1920e976546b6754d48431ab8c7d415e1fcb572511baa5d"
ASSET_BYTES = 34627
MAX_ASSET_BYTES = 40 * 1024
ROW_COUNT = 77
TOP_FIELDS = frozenset({"report", "version", "published", "classification", "filtered", "count", "indicators"})
ROW_FIELDS = frozenset({"type", "value", "first_seen", "last_seen", "role", "confidence", "use", "note", "scope", "new"})
INDICATOR_TYPES = frozenset({
    "api_sequence", "behaviour", "ci_job_name", "ci_job_name_regex",
    "domain_context", "email", "email_regex", "hostname_label_substring",
    "ipv4", "ipv4_masked", "log_string", "repo_url_context",
    "url_path_regex", "url_path_set", "url_path_substring", "url_substring",
    "user_agent", "user_agent_regex", "user_agent_substring", "username",
    "username_regex",
})
UTC_SECOND = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
IOC_ID = re.compile(r"bitrise-v16-(\d{3})\Z")


class PublicIOCV16Error(ValueError):
    """The pinned report asset or catalog request failed validation."""


def _reject_duplicate_keys(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise PublicIOCV16Error("Duplicate key in public IOC JSON")
        result[key] = value
    return result


def _bounded_text(value: Any, field: str, maximum: int, *, optional: bool = False) -> str:
    if (type(value) is not str or (not optional and not value)
            or len(value) > maximum
            or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value)):
        raise PublicIOCV16Error(f"Invalid public IOC {field}")
    return value


def _instant(value: Any, field: str) -> datetime:
    raw = _bounded_text(value, field, 20)
    if UTC_SECOND.fullmatch(raw) is None:
        raise PublicIOCV16Error(f"Invalid public IOC {field}")
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise PublicIOCV16Error(f"Invalid public IOC {field}") from exc


def _read_asset() -> list[dict[str, Any]]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        if ASSET_PATH.is_symlink():
            raise PublicIOCV16Error("Public IOC asset must be a regular file")
        descriptor = os.open(ASSET_PATH, flags)
        try:
            info = os.fstat(descriptor)
            if (not stat.S_ISREG(info.st_mode) or info.st_size != ASSET_BYTES
                    or info.st_size > MAX_ASSET_BYTES):
                raise PublicIOCV16Error("Public IOC asset has invalid type or size")
            raw = os.read(descriptor, MAX_ASSET_BYTES + 1)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise PublicIOCV16Error("Public IOC asset unavailable") from exc
    if len(raw) != ASSET_BYTES or hashlib.sha256(raw).hexdigest() != ASSET_SHA256:
        raise PublicIOCV16Error("Public IOC asset differs from pinned digest")
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys,
                              parse_constant=lambda _: (_ for _ in ()).throw(
                                  PublicIOCV16Error("Invalid JSON numeric constant")))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PublicIOCV16Error("Public IOC asset is not valid UTF-8 JSON") from exc
    if type(document) is not dict or set(document) != TOP_FIELDS:
        raise PublicIOCV16Error("Public IOC document fields changed")
    if (document["report"] != "Anatomy of an AI-driven attack"
            or document["version"] != "1.6"
            or document["published"] != "2026-11-19"
            or document["classification"] != "TLP:CLEAR · public · share freely"
            or document["filtered"] is not False
            or type(document["count"]) is not int
            or document["count"] != ROW_COUNT):
        raise PublicIOCV16Error("Public IOC report provenance changed")
    rows = document["indicators"]
    if type(rows) is not list or len(rows) != ROW_COUNT:
        raise PublicIOCV16Error("Public IOC row count changed")
    seen: set[tuple[str, str]] = set()
    for row in rows:
        if type(row) is not dict or set(row) != ROW_FIELDS:
            raise PublicIOCV16Error("Public IOC row fields changed")
        kind = _bounded_text(row["type"], "type", 32)
        if kind not in INDICATOR_TYPES:
            raise PublicIOCV16Error("Unknown public IOC type")
        value = _bounded_text(row["value"], "value", 240)
        pair = (kind, value)
        if pair in seen:
            raise PublicIOCV16Error("Duplicate public IOC")
        seen.add(pair)
        if _instant(row["last_seen"], "last seen") < _instant(row["first_seen"], "first seen"):
            raise PublicIOCV16Error("Public IOC time window is reversed")
        _bounded_text(row["role"], "role", 300)
        _bounded_text(row["note"], "note", 300, optional=True)
        if row["confidence"] not in {"low", "medium", "high"}:
            raise PublicIOCV16Error("Unknown public IOC confidence")
        if row["use"] not in {"match", "correlate", "context"}:
            raise PublicIOCV16Error("Unknown public IOC use")
        if row["scope"] not in {"actor", "tool", "context"}:
            raise PublicIOCV16Error("Unknown public IOC scope")
        if type(row["new"]) is not bool:
            raise PublicIOCV16Error("Invalid public IOC new flag")
    return rows


def get_bitrise_v16_indicators(indicator_id: str | None = None, *, offset: int = 0,
                               limit: int = 20) -> dict[str, Any]:
    """Return a bounded index or one detail after rechecking the pinned asset."""
    if type(offset) is not int or not 0 <= offset <= ROW_COUNT:
        raise PublicIOCV16Error("Invalid public IOC offset")
    if type(limit) is not int or not 1 <= limit <= 25:
        raise PublicIOCV16Error("Invalid public IOC limit")
    match = None
    if indicator_id is not None:
        if type(indicator_id) is not str:
            raise PublicIOCV16Error("Unknown public IOC ID")
        match = IOC_ID.fullmatch(indicator_id)
        if match is None or not 1 <= int(match.group(1)) <= ROW_COUNT:
            raise PublicIOCV16Error("Unknown public IOC ID")
        if offset != 0 or limit != 20:
            raise PublicIOCV16Error("Detail lookup cannot be paginated")
    rows = _read_asset()
    result: dict[str, Any] = {
        "schema_version": "citadel-public-iocs/1.6",
        "catalog": "CITADEL first-party Bitrise incident report indicators",
        "source_publisher": "Bitrise",
        "source_url": REPORT_URL,
        "asset_url": ASSET_URL,
        "report_version": "1.6",
        "tlp": "CLEAR",
        "asset_sha256": ASSET_SHA256,
        "source_status": "first_party_public_incident_report",
        "raw_telemetry_included": False,
        "artex_attribution_from_match": "not_established",
        "use_boundary": (
            "Published indicators are leads for time-bounded analyst review. "
            "They do not prove ARTEX, AI use, compromise, or intent and must not "
            "trigger automatic blocking."
        ),
    }
    if match is not None:
        number = int(match.group(1))
        result["indicator"] = {"indicator_id": indicator_id, **rows[number - 1]}
        return result
    result.update({
        "total": ROW_COUNT,
        "offset": offset,
        "limit": limit,
        "next_offset": offset + limit if offset + limit < ROW_COUNT else None,
        "indicators": [
            {
                "indicator_id": f"bitrise-v16-{number:03d}",
                "indicator_type": row["type"],
                "indicator": row["value"],
                "first_seen_utc": row["first_seen"],
                "last_seen_utc": row["last_seen"],
                "confidence": row["confidence"],
                "siem_use": row["use"],
                "scope": row["scope"],
                "new_in_report": row["new"],
            }
            for number, row in enumerate(rows, 1)
            if offset < number <= offset + limit
        ],
    })
    return result


__all__ = ["PublicIOCV16Error", "get_bitrise_v16_indicators"]
