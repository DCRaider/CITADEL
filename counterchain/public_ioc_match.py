"""Field-scoped, time-bounded overlap with pinned public Bitrise indicators.

This is operator-side enrichment for already normalized events. An overlap is
not an ARTEX or AI attribution, an incident case, or a response action. The
published CSV is revalidated by ``get_public_iocs`` on every call. Substring,
regular-expression, path, and general log-text indicators are never run.
"""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any

from .public_iocs import get_public_iocs


SCHEMA_VERSION = "citadel-public-ioc-match/1.0"
MAX_EVENTS = 10_000
MAX_MATCHES = 100
STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z\Z")
FIELD_BY_TYPE = {
    "ipv4": "source_ip",
    "user_agent": "user_agent",
    "username": "actor",
    "email": "actor",
}


class IOCMatchError(ValueError):
    """Normalized events are not safe for bounded IOC comparison."""


def _time(value: Any) -> datetime:
    if type(value) is not str or STAMP.fullmatch(value) is None:
        raise IOCMatchError("Event timestamp must be normalized UTC")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(
            timezone.utc
        )
    except ValueError as exc:
        raise IOCMatchError("Event timestamp is invalid") from exc


def _field(value: Any, name: str, maximum: int) -> str:
    if value is None or value == "":
        return ""
    if (type(value) is not str or len(value) > maximum
            or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value)):
        raise IOCMatchError(f"Event {name} is invalid")
    return value


def match_public_iocs(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Return cited exact-field overlaps within the publisher's seen window.

    The caller keeps event bytes on its operator side. This result contains
    only bounded event IDs and identifiers of the public indicator records.
    It is deliberately separate from CounterChain's behavioral case engine.
    """
    if type(events) is not list or len(events) > MAX_EVENTS:
        raise IOCMatchError("Event list must contain at most 10,000 rows")

    first = get_public_iocs(offset=0, limit=25)
    second = get_public_iocs(offset=25, limit=25)
    if (first["total"] != 48 or second["total"] != 48
            or first["asset_sha256"] != second["asset_sha256"]
            or len(first["indicators"]) + len(second["indicators"]) != 48):
        raise IOCMatchError("Public IOC catalog changed during comparison")
    index: dict[tuple[str, str], list[tuple[dict[str, Any], datetime, datetime]]] = {}
    for row in first["indicators"] + second["indicators"]:
        kind = row["indicator_type"]
        if row["siem_use"] != "match" or kind not in FIELD_BY_TYPE:
            continue
        field = FIELD_BY_TYPE[kind]
        key = (field, row["indicator"])
        index.setdefault(key, []).append((
            row, _time(row["first_seen_utc"]), _time(row["last_seen_utc"])
        ))

    total = 0
    matches: list[dict[str, Any]] = []
    for event in events:
        if type(event) is not dict:
            raise IOCMatchError("Each event must be a normalized object")
        event_id = _field(event.get("event_id"), "ID", 128)
        if not event_id:
            raise IOCMatchError("Event ID is missing")
        observed_at = _time(event.get("timestamp"))
        for field, maximum in (("source_ip", 45), ("user_agent", 512),
                               ("actor", 512)):
            value = _field(event.get(field), field, maximum)
            if not value:
                continue
            for row, first_seen, last_seen in index.get((field, value), ()):
                if not first_seen <= observed_at <= last_seen:
                    continue
                total += 1
                if len(matches) < MAX_MATCHES:
                    matches.append({
                        "event_id": event_id,
                        "indicator_id": row["indicator_id"],
                        "field": field,
                        "source_url": first["source_url"],
                        "publisher_confidence": row["confidence"],
                        "first_seen_utc": row["first_seen_utc"],
                        "last_seen_utc": row["last_seen_utc"],
                    })
    return {
        "schema_version": SCHEMA_VERSION,
        "status": "public_ioc_overlap_for_review",
        "source_publisher": first["source_publisher"],
        "source_url": first["source_url"],
        "asset_sha256": first["asset_sha256"],
        "event_count": len(events),
        "match_count": total,
        "matches": matches,
        "truncated": total > len(matches),
        "artex_attribution": "not_established",
        "automatic_response": False,
        "use_boundary": (
            "Exact public IOC overlap is a time-bounded analyst lead, not a "
            "CounterChain behavioral case or proof of AI, ARTEX, compromise, "
            "or intent. Verify protected originals and authorized activity; "
            "never block automatically from this result."
        ),
    }


__all__ = ["IOCMatchError", "match_public_iocs"]
