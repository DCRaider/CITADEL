"""Pinned, offline, first-party Bitrise incident indicators for analyst context.

The publisher's CSV is public TLP:CLEAR intelligence, not raw victim events.
An indicator match is a lead for review, not ARTEX or AI attribution. This
module never matches events, executes regexes, contacts a feed, or blocks.
"""

from __future__ import annotations

import csv
from datetime import datetime
import hashlib
import io
import os
from pathlib import Path
import re
import stat
from typing import Any


ASSET_PATH = Path(__file__).with_name("real_incidents") / "bitrise_advisory_1_0_iocs.csv"
ASSET_SHA256 = "6d746e64bcef15ad83048c0f2fd92c11f3b38b080d45a6a4a76425ef051a799d"
MAX_ASSET_BYTES = 16 * 1024
ROW_COUNT = 48
ADVISORY_URL = "https://bitrise.io/security-advisory-november-2026"
ASSET_URL = (
    "https://cdn.prod.website-files.com/5db35de024bb983af1b4e151/"
    "6afd850826bea27fa6507232_bitrise-incident-public-iocs.csv"
)
REPORT_URL = "https://bitrise.io/artex-incident-report"
FIELDS = (
    "indicator_type", "indicator", "first_seen_utc", "last_seen_utc",
    "role", "confidence", "siem_use", "notes", "tlp", "advisory_version",
)
INDICATOR_TYPES = frozenset({
    "api_sequence", "ci_job_name", "ci_job_name_regex", "domain_context",
    "email", "email_regex", "hostname_label_substring", "ipv4", "log_string",
    "repo_url_context", "url_path_regex", "url_path_set",
    "url_path_substring", "url_substring", "user_agent", "user_agent_regex",
    "user_agent_substring", "username",
})
UTC_SECOND = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
IOC_ID = re.compile(r"bitrise-\d{3}\Z")


class PublicIOCError(ValueError):
    """The selected IOC is invalid or the pinned source data is unavailable."""


def _bounded_text(value: Any, field: str, *, maximum: int, optional: bool = False) -> str:
    if (type(value) is not str or (not optional and not value)
            or len(value) > maximum
            or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value)):
        raise PublicIOCError(f"Invalid public IOC {field}")
    return value


def _instant(value: Any, field: str) -> datetime:
    raw = _bounded_text(value, field, maximum=20)
    if UTC_SECOND.fullmatch(raw) is None:
        raise PublicIOCError(f"Invalid public IOC {field}")
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise PublicIOCError(f"Invalid public IOC {field}") from exc


def _read_asset() -> list[dict[str, str]]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        if ASSET_PATH.is_symlink():
            raise PublicIOCError("Public IOC asset must be a regular file")
        descriptor = os.open(ASSET_PATH, flags)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_ASSET_BYTES:
                raise PublicIOCError("Public IOC asset has invalid type or size")
            raw = os.read(descriptor, MAX_ASSET_BYTES + 1)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise PublicIOCError("Public IOC asset unavailable") from exc
    if len(raw) > MAX_ASSET_BYTES or hashlib.sha256(raw).hexdigest() != ASSET_SHA256:
        raise PublicIOCError("Public IOC asset differs from pinned digest")
    try:
        source = raw.decode("utf-8-sig")
        reader = csv.DictReader(io.StringIO(source, newline=""), strict=True)
        if tuple(reader.fieldnames or ()) != FIELDS:
            raise PublicIOCError("Public IOC CSV fields changed")
        records = list(reader)
    except (UnicodeDecodeError, csv.Error) as exc:
        raise PublicIOCError("Public IOC asset is not valid UTF-8 CSV") from exc
    if len(records) != ROW_COUNT:
        raise PublicIOCError("Public IOC row count changed")
    seen: set[tuple[str, str]] = set()
    for row in records:
        if set(row) != set(FIELDS):
            raise PublicIOCError("Public IOC row fields changed")
        kind = _bounded_text(row["indicator_type"], "type", maximum=32)
        if kind not in INDICATOR_TYPES:
            raise PublicIOCError("Unknown public IOC type")
        indicator = _bounded_text(row["indicator"], "value", maximum=240)
        pair = (kind, indicator)
        if pair in seen:
            raise PublicIOCError("Duplicate public IOC")
        seen.add(pair)
        first = _instant(row["first_seen_utc"], "first seen")
        last = _instant(row["last_seen_utc"], "last seen")
        if last < first:
            raise PublicIOCError("Public IOC time window is reversed")
        _bounded_text(row["role"], "role", maximum=300)
        _bounded_text(row["notes"], "notes", maximum=300, optional=True)
        if row["confidence"] not in {"low", "medium", "high"}:
            raise PublicIOCError("Unknown public IOC confidence")
        if row["siem_use"] not in {"match", "correlate", "context"}:
            raise PublicIOCError("Unknown public IOC SIEM use")
        if row["tlp"] != "CLEAR" or row["advisory_version"] != "1.0":
            raise PublicIOCError("Public IOC provenance changed")
    return records


def get_public_iocs(indicator_id: str | None = None, *, offset: int = 0,
                    limit: int = 20) -> dict[str, Any]:
    """Read a fixed local IOC index or detail; never run the indicators.

    IDs and pagination are bounded. The CSV digest and schema are rechecked on
    every call, so tampering fails closed. No live feed or telemetry query runs.
    """
    if type(offset) is not int or offset < 0 or offset > ROW_COUNT:
        raise PublicIOCError("Invalid public IOC offset")
    if type(limit) is not int or not 1 <= limit <= 25:
        raise PublicIOCError("Invalid public IOC limit")
    if indicator_id is not None and (type(indicator_id) is not str
                                  or IOC_ID.fullmatch(indicator_id) is None):
        raise PublicIOCError("Unknown public IOC ID")
    rows = _read_asset()
    result: dict[str, Any] = {
        "schema_version": "citadel-public-iocs/1.0",
        "catalog": "CITADEL first-party Bitrise incident indicators",
        "source_publisher": "Bitrise",
        "source_url": ADVISORY_URL,
        "asset_url": ASSET_URL,
        "related_report_url": REPORT_URL,
        "advisory_version": "1.0",
        "tlp": "CLEAR",
        "asset_sha256": ASSET_SHA256,
        "source_status": "first_party_public_preliminary_advisory",
        "raw_telemetry_included": False,
        "artex_attribution_from_match": "not_established",
        "use_boundary": (
            "Published indicators are leads for time-bounded analyst review. "
            "They do not prove ARTEX, AI use, compromise, or intent and must not "
            "trigger automatic blocking."
        ),
    }
    if indicator_id is not None:
        if offset != 0 or limit != 20:
            raise PublicIOCError("Detail lookup cannot be paginated")
        number = int(indicator_id.removeprefix("bitrise-"))
        if not 1 <= number <= len(rows):
            raise PublicIOCError("Unknown public IOC ID")
        result["indicator"] = {"indicator_id": indicator_id, **rows[number - 1]}
        return result
    result["total"] = len(rows)
    result["offset"] = offset
    result["limit"] = limit
    result["next_offset"] = offset + limit if offset + limit < len(rows) else None
    result["indicators"] = [
        {
            "indicator_id": f"bitrise-{number:03d}",
            "indicator_type": row["indicator_type"],
            "indicator": row["indicator"],
            "first_seen_utc": row["first_seen_utc"],
            "last_seen_utc": row["last_seen_utc"],
            "confidence": row["confidence"],
            "siem_use": row["siem_use"],
        }
        for number, row in enumerate(rows, 1)
        if offset < number <= offset + limit
    ]
    return result


__all__ = ["PublicIOCError", "get_public_iocs"]
