"""Bounded, offline SIEM export preview for operator-selected CITADEL data.

This adapter is a deterministic *mapping*, not a collector or an authenticity
check. Only the caller can decide that a file and its feed label are trusted.
No source text is used as an instruction, query, path, or response action.
The returned events must stay on the operator side of the model tool boundary.
"""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import hashlib
import io
import ipaddress
import json
import math
import re
from typing import Any, Iterator

from .schema import SchemaError, normalize_event


SCHEMA_VERSION = "citadel-siem-export/1.0"
MAX_EXPORT_BYTES = 8 * 1024 * 1024
MAX_ROWS = 10_000
MAX_ROW_BYTES = 64 * 1024
MAX_ERRORS = 20
FORMATS = frozenset({"jsonl", "json", "csv"})
PROFILES = frozenset({"normalized", "splunk_web", "splunk_auth", "aws_cloudtrail"})
FEED_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}\Z")
SUCCESS = frozenset({"success", "succeeded", "allowed", "allow", "passed", "pass"})
FAILURE = frozenset({"failure", "failed", "denied", "deny", "blocked", "block"})


class ExportError(ValueError):
    """An export envelope cannot be safely parsed or mapped."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class _RowError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise ValueError("non-finite JSON value")


def _json_row(raw: str) -> Any:
    return json.loads(raw, object_pairs_hook=_strict_pairs,
                      parse_constant=_reject_constant)


def _rows(raw: bytes, export_format: str) -> Iterator[tuple[int, Any]]:
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ExportError("invalid_encoding", "Export must be UTF-8 text") from exc
    if export_format == "jsonl":
        for number, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            if len(line.encode("utf-8")) > MAX_ROW_BYTES:
                yield number, _RowError("row_too_large", "Row exceeds 64 KiB")
                continue
            try:
                yield number, _json_row(line)
            except (ValueError, RecursionError) as exc:
                yield number, _RowError("invalid_json", "Row is not strict JSON")
        return
    if export_format == "json":
        try:
            document = _json_row(text)
        except (ValueError, RecursionError) as exc:
            raise ExportError("invalid_json", "Export is not strict JSON") from exc
        if isinstance(document, dict) and set(document) == {"results"}:
            document = document["results"]
        if isinstance(document, dict):
            document = [document]
        if not isinstance(document, list):
            raise ExportError("invalid_json", "JSON export must contain objects")
        if len(document) > MAX_ROWS:
            raise ExportError("row_limit", "Export exceeds 10,000 rows")
        for number, row in enumerate(document, 1):
            yield number, row
        return
    try:
        reader = csv.reader(io.StringIO(text, newline=""), strict=True)
        header = next(reader, None)
        if header is None:
            return
        if (not 1 <= len(header) <= 100 or any(not name or len(name) > 128
                                               for name in header)
                or len(set(header)) != len(header)):
            raise ExportError("invalid_csv", "CSV header is invalid or repeated")
        for number, values in enumerate(reader, 2):
            if len(values) != len(header):
                yield number, _RowError("invalid_csv", "CSV row has a different field count")
            else:
                yield number, dict(zip(header, values))
    except csv.Error as exc:
        raise ExportError("invalid_csv", "CSV export is malformed") from exc


def _plain(value: Any, *, maximum: int = 512) -> str:
    if (type(value) is not str or not value.strip() or len(value) > maximum
            or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value)):
        raise _RowError("invalid_mapping", "A required mapped field is missing or invalid")
    return value.strip()


def _pick_value(row: dict[str, Any], aliases: tuple[str, ...], *,
                required: bool = True) -> Any:
    values = [row[key] for key in aliases if key in row and row[key] not in (None, "")]
    if not values:
        if required:
            raise _RowError("missing_field", "A required mapped field is missing")
        return ""
    first = values[0]
    if any(value != first for value in values[1:]):
        raise _RowError("ambiguous_field", "Mapped aliases disagree")
    return first


def _pick(row: dict[str, Any], aliases: tuple[str, ...], *,
          required: bool = True, maximum: int = 512) -> str:
    value = _pick_value(row, aliases, required=required)
    return _plain(value, maximum=maximum) if value != "" else ""


def _timestamp(value: Any) -> str:
    try:
        if type(value) in (int, float) or (type(value) is str and
                                            re.fullmatch(r"[0-9]{9,10}(?:\.[0-9]{1,6})?", value)):
            number = float(value)
            if not math.isfinite(number) or not 0 <= number <= 4_102_444_800:
                raise ValueError
            stamp = datetime.fromtimestamp(number, timezone.utc)
        else:
            text = _plain(value, maximum=40)
            if "T" not in text or not (text.endswith("Z") or
                                        re.search(r"[+-][0-9]{2}:[0-9]{2}\Z", text)):
                raise ValueError
            stamp = datetime.fromisoformat(text.replace("Z", "+00:00"))
            if stamp.tzinfo is None:
                raise ValueError
        return stamp.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    except (OverflowError, TypeError, ValueError) as exc:
        raise _RowError("invalid_timestamp", "Timestamp needs UTC or an explicit timezone") from exc


def _status(value: Any) -> int:
    if type(value) is int:
        status = value
    elif type(value) is str and re.fullmatch(r"[1-5][0-9][0-9]", value):
        status = int(value)
    else:
        raise _RowError("invalid_status", "HTTP status must be an integer from 100 to 599")
    if not 100 <= status <= 599:
        raise _RowError("invalid_status", "HTTP status must be an integer from 100 to 599")
    return status


def _outcome(value: Any) -> str:
    value = _plain(value, maximum=32).lower()
    if value in SUCCESS:
        return "success"
    if value in FAILURE:
        return "failure"
    raise _RowError("invalid_outcome", "Auth outcome is not in the fixed mapping")


def _digest(row: dict[str, Any]) -> str:
    try:
        data = json.dumps(row, sort_keys=True, ensure_ascii=False,
                          allow_nan=False, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise _RowError("invalid_row", "Row is not a bounded JSON object") from exc
    if len(data) > MAX_ROW_BYTES:
        raise _RowError("row_too_large", "Row exceeds 64 KiB")
    return hashlib.sha256(data).hexdigest()


def _identity(row: dict[str, Any], feed_id: str, record_sha256: str,
              *, cloudtrail: bool = False) -> tuple[str, str]:
    provider_id = _pick(
        row, ("eventID",) if cloudtrail else ("event_id", "_cd", "id"),
        required=cloudtrail, maximum=256,
    )
    if provider_id:
        token = hashlib.sha256(provider_id.encode("utf-8")).hexdigest()[:32]
    else:
        token = record_sha256[:32]
    return f"{feed_id}:{token}", f"export:{feed_id}:sha256:{record_sha256[:24]}"


def _base(row: dict[str, Any], feed_id: str, record_sha256: str,
          *, cloudtrail: bool = False) -> dict[str, Any]:
    event_id, raw_ref = _identity(row, feed_id, record_sha256,
                                  cloudtrail=cloudtrail)
    return {
        "event_id": event_id, "source": feed_id, "raw_ref": raw_ref,
        "query_version": SCHEMA_VERSION,
        "source_record_sha256": record_sha256,
    }


def _map_splunk_web(row: dict[str, Any], feed_id: str, digest: str) -> dict[str, Any]:
    event = _base(row, feed_id, digest)
    event.update({
        "event_type": "web_request",
        "timestamp": _timestamp(_pick_value(row, ("_time", "timestamp"))),
        "source_ip": _pick(row, ("src_ip", "clientip", "source_ip"), maximum=45),
        "target": _pick(row, ("target", "dest", "dest_host", "server_name")),
        "path": _pick(row, ("uri_path", "path", "url_path"), maximum=2048),
        "http_status": _status(_pick_value(row, ("status", "http_status"))),
        "source_index": _pick(row, ("index", "_index", "source_index")),
        "source_type": _pick(row, ("sourcetype", "source_type")),
    })
    agent = _pick(row, ("user_agent", "http_user_agent"), required=False)
    if agent:
        event["user_agent"] = agent
    return event


def _map_splunk_auth(row: dict[str, Any], feed_id: str, digest: str) -> dict[str, Any]:
    event = _base(row, feed_id, digest)
    event.update({
        "event_type": "auth",
        "timestamp": _timestamp(_pick_value(row, ("_time", "timestamp"))),
        "source_ip": _pick(row, ("src_ip", "clientip", "source_ip"), maximum=45),
        "target": _pick(row, ("target", "dest", "dest_host")),
        "actor": _pick(row, ("user", "actor", "username")),
        "outcome": _outcome(_pick(row, ("outcome", "result", "action"), maximum=32)),
    })
    index = _pick(row, ("index", "_index", "source_index"), required=False)
    source_type = _pick(row, ("sourcetype", "source_type"), required=False)
    if index:
        event["source_index"] = index
    if source_type:
        event["source_type"] = source_type
    return event


def _map_cloudtrail(row: dict[str, Any], feed_id: str,
                    digest: str) -> tuple[dict[str, Any], bool, bool]:
    identity = row.get("userIdentity")
    if type(identity) is not dict:
        raise _RowError("missing_field", "Cloud audit identity is missing")
    actor = _pick(identity, ("arn",), required=False) or _pick(identity, ("principalId",))
    resources = row.get("resources", [])
    if resources is None:
        resources = []
    if type(resources) is not list or len(resources) > 100:
        raise _RowError("invalid_mapping", "Cloud audit resources are invalid")
    resource_arns = []
    for resource in resources:
        if type(resource) is not dict:
            raise _RowError("invalid_mapping", "Cloud audit resources are invalid")
        arn = resource.get("ARN")
        if arn is not None:
            resource_arns.append(_plain(arn))
    distinct = set(resource_arns)
    if len(distinct) > 1:
        raise _RowError("ambiguous_field", "Cloud audit has multiple target resources")
    unresolved_target = not distinct
    if distinct:
        target = next(iter(distinct))
    else:
        # CloudTrail often omits a resource ARN. An account-wide target would
        # join unrelated API operations into a false multi-event sequence.
        account = _pick(row, ("recipientAccountId",), maximum=32)
        target = f"aws-account:{account}:unresolved:{digest[:24]}"
    error = row.get("errorCode")
    if error is not None and error != "":
        _plain(error, maximum=128)
    event = _base(row, feed_id, digest, cloudtrail=True)
    event.update({
        "event_type": "cloud_api",
        "timestamp": _timestamp(_pick(row, ("eventTime",))),
        "target": target,
        "actor": actor,
        "action": _pick(row, ("eventName",)),
        "outcome": "failure" if error else "success",
        "source_index": _pick(row, ("awsRegion",), required=False),
        "source_type": "aws:cloudtrail",
    })
    source_ip = row.get("sourceIPAddress")
    non_ip_source = False
    if type(source_ip) is str:
        try:
            event["source_ip"] = str(ipaddress.ip_address(source_ip))
        except ValueError:
            non_ip_source = True  # CloudTrail may use service-origin labels.
    return event, unresolved_target, non_ip_source


def preview_export(raw: bytes, *, format: str, profile: str,
                   feed_id: str) -> dict[str, Any]:
    """Preview fixed mappings; return events only if *every* row is valid.

    This does not ingest, authenticate source records, run Splunk searches,
    write the case store, or expose model-callable paths. The caller must keep
    returned event data private and apply its own operator authorization.
    """
    if type(raw) is not bytes or not raw or len(raw) > MAX_EXPORT_BYTES:
        raise ExportError("invalid_file", "Export must be nonempty and at most 8 MiB")
    if (type(format) is not str or format not in FORMATS
            or type(profile) is not str or profile not in PROFILES):
        raise ExportError("unsupported_format", "Export format or profile is unsupported")
    if type(feed_id) is not str or FEED_PATTERN.fullmatch(feed_id) is None:
        raise ExportError("invalid_feed", "Feed ID must be 1 to 32 safe characters")

    mapped: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    row_count = rejected = unresolved_target_rows = non_ip_source_rows = 0
    for number, candidate in _rows(raw, format):
        row_count += 1
        if row_count > MAX_ROWS:
            raise ExportError("row_limit", "Export exceeds 10,000 rows")
        try:
            if isinstance(candidate, _RowError):
                raise candidate
            if type(candidate) is not dict:
                raise _RowError("invalid_row", "Row must be a JSON object")
            digest = _digest(candidate)
            if (profile in {"splunk_web", "splunk_auth"}
                    and type(candidate.get("result")) is dict):
                result = candidate["result"]
                candidate = result
                digest = _digest(candidate)
            unresolved_target = non_ip_source = False
            if profile == "normalized":
                if "source" not in candidate:
                    event = {**candidate, "source": feed_id}
                elif candidate["source"] == feed_id:
                    event = candidate
                else:
                    raise _RowError("source_mismatch", "Row source does not match selected feed")
            elif profile == "splunk_web":
                event = _map_splunk_web(candidate, feed_id, digest)
            elif profile == "splunk_auth":
                event = _map_splunk_auth(candidate, feed_id, digest)
            else:
                event, unresolved_target, non_ip_source = _map_cloudtrail(
                    candidate, feed_id, digest)
            if unresolved_target:
                unresolved_target_rows += 1
            if non_ip_source:
                non_ip_source_rows += 1
            if any(type(value) is str and any(ord(char) < 32 or
                                                127 <= ord(char) <= 159
                                                for char in value)
                   for value in event.values()):
                raise _RowError("invalid_control", "Mapped field has control characters")
            mapped.append(normalize_event(event))
        except (_RowError, SchemaError) as exc:
            rejected += 1
            if len(errors) < MAX_ERRORS:
                if isinstance(exc, _RowError):
                    code, message = exc.code, str(exc)
                else:
                    code, message = "event_contract", "Row does not meet the normalized event contract"
                errors.append({"row": number, "code": code, "message": message})

    if row_count == 0:
        raise ExportError("empty_export", "Export has no data rows")
    caveats = [
        "Source labels and export bytes are operator supplied; mapping does not authenticate the collector.",
        "A behavior match cannot establish AI use, ARTEX identity, or intent.",
    ]
    if unresolved_target_rows:
        caveats.append(
            "CloudTrail rows without one resource ARN use record-specific unresolved targets; they cannot form a multi-event resource sequence."
        )
    if non_ip_source_rows:
        caveats.append(
            "Some CloudTrail sourceIPAddress values were service labels, so normalized source_ip is blank."
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "format": format, "profile": profile, "feed_id": feed_id,
        "row_count": row_count, "candidate_event_count": len(mapped),
        "rejected_count": rejected, "errors": errors,
        "errors_truncated": rejected > len(errors),
        "events": mapped if rejected == 0 else [],
        "caveats": caveats,
    }


__all__ = ["ExportError", "preview_export", "SCHEMA_VERSION"]
