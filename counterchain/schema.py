"""Bounded normalization of source events for CounterChain ingestion.

The four Signal Gate event types remain supported. FBI-derived API and cloud
capability observations add optional, source-bound detection inputs.
"""

from __future__ import annotations

import json

from .detector import InputError, _parse_event


MAX_BATCH_EVENTS = 100
MAX_EVENT_BYTES = 16_384


class SchemaError(ValueError):
    """An ingest batch or source event does not meet the normalized contract."""


def _normalize_event(row: object, index: int) -> dict[str, str | int | None]:
    try:
        encoded = json.dumps(
            row, ensure_ascii=False, allow_nan=False, sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise SchemaError(f"event {index}: expected a JSON-serializable object") from exc
    if len(encoded) > MAX_EVENT_BYTES:
        raise SchemaError(f"event {index}: exceeds {MAX_EVENT_BYTES} bytes")

    try:
        event = _parse_event(row, index)
    except (InputError, TypeError, ValueError, RecursionError) as exc:
        raise SchemaError(str(exc)) from exc

    normalized: dict[str, str | int | None] = {
        "event_id": event.event_id,
        "timestamp": event.timestamp.isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "event_type": event.event_type,
        "source_ip": event.source_ip,
        "target": event.target,
        "actor": event.actor,
        "path": event.path,
        "action": event.action,
        "outcome": event.outcome,
        "source": event.source,
        "raw_ref": event.raw_ref,
        "source_index": event.source_index,
        "source_type": event.source_type,
        "query_version": event.query_version,
    }
    # Preserve the original serialized shape for baseline events. Stored event
    # IDs can then be replayed idempotently across a schema upgrade.
    if event.event_type == "api_request":
        normalized["session_id"] = event.session_id
        normalized["record_sequence"] = event.record_sequence
    if event.event_type == "cloud_capability_check":
        normalized["check_kind"] = event.check_kind
        if event.object_id:
            normalized["object_id"] = event.object_id
    if event.source_record_sha256:
        normalized["source_record_sha256"] = event.source_record_sha256
    if event.user_agent:
        normalized["user_agent"] = event.user_agent
    if event.api_version:
        normalized["api_version"] = event.api_version
    if event.http_status is not None:
        normalized["http_status"] = event.http_status
    return normalized


def normalize_event(row: object) -> dict[str, str | int | None]:
    """Validate one event and return a canonical JSON-safe record."""
    return _normalize_event(row, 1)


def normalize_batch(rows: object) -> list[dict[str, str | int | None]]:
    """Validate a 1–100 event batch and preserve its order and event IDs.

    Duplicate IDs are passed through for the database layer to handle
    idempotently or reject if the contents conflict.
    """
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_BATCH_EVENTS:
        raise SchemaError(f"events must be an array of 1 to {MAX_BATCH_EVENTS} objects")
    return [_normalize_event(row, index) for index, row in enumerate(rows, 1)]
