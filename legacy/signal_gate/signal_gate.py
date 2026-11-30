#!/usr/bin/env python3
"""Read-only, deterministic correlation of normalized security events.

This is a small prototype, not an AI-attribution detector or an enforcement point.
Run ``python signal_gate.py events.jsonl`` to emit JSON findings on stdout.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys
from typing import Callable


MAX_EVENTS = 100_000
MAX_LINE_BYTES = 1_048_576
MAX_FILE_BYTES = 67_108_864
TIMESTAMP_PATTERN = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)
ALLOWED_KEYS = {
    "event_id", "timestamp", "event_type", "source_ip", "target",
    "actor", "path", "action", "outcome", "source", "raw_ref",
    "source_index", "source_type", "query_version",
}
EVENT_TYPES = {"web_request", "auth", "cloud_api", "sensitive_action"}


@dataclass(frozen=True)
class Event:
    event_id: str
    timestamp: datetime
    event_type: str
    source_ip: str
    target: str
    actor: str = ""
    path: str = ""
    action: str = ""
    outcome: str = ""
    source: str = ""
    raw_ref: str = ""
    source_index: str = ""
    source_type: str = ""
    query_version: str = ""


class InputError(ValueError):
    """Invalid normalized event input."""


def _string(row: dict, key: str, line_no: int, *, required: bool = False,
            maximum: int = 512) -> str:
    value = row.get(key, "")
    if not isinstance(value, str) or (required and not value.strip()):
        raise InputError(f"line {line_no}: {key} must be a non-empty string" if required
                         else f"line {line_no}: {key} must be a string")
    if len(value) > maximum:
        raise InputError(f"line {line_no}: {key} exceeds {maximum} characters")
    return value


def _parse_event(row: object, line_no: int) -> Event:
    if not isinstance(row, dict):
        raise InputError(f"line {line_no}: expected a JSON object")
    unknown = sorted(set(row) - ALLOWED_KEYS)
    if unknown:
        raise InputError(f"line {line_no}: unknown fields: {', '.join(unknown)}")

    event_id = _string(row, "event_id", line_no, required=True, maximum=128)
    timestamp_text = _string(row, "timestamp", line_no, required=True, maximum=40)
    if not TIMESTAMP_PATTERN.fullmatch(timestamp_text):
        raise InputError(f"line {line_no}: timestamp must be RFC 3339 with a timezone")
    try:
        timestamp = datetime.fromisoformat(timestamp_text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise InputError(f"line {line_no}: invalid timestamp") from exc
    timestamp = timestamp.astimezone(timezone.utc)

    event_type = _string(row, "event_type", line_no, required=True)
    if event_type not in EVENT_TYPES:
        raise InputError(f"line {line_no}: unsupported event_type {event_type!r}")
    source_ip = _string(row, "source_ip", line_no,
                        required=event_type in {"web_request", "auth"}, maximum=45)
    if source_ip:
        try:
            source_ip = str(ipaddress.ip_address(source_ip))
        except ValueError as exc:
            raise InputError(f"line {line_no}: source_ip must be an IP address") from exc
    target = _string(row, "target", line_no, required=True)
    actor = _string(row, "actor", line_no, required=event_type != "web_request")
    path = _string(row, "path", line_no, required=event_type == "web_request",
                   maximum=2048)
    action = _string(row, "action", line_no,
                     required=event_type in {"cloud_api", "sensitive_action"})
    outcome = _string(row, "outcome", line_no, required=event_type != "web_request")
    source = _string(row, "source", line_no)
    raw_ref = _string(row, "raw_ref", line_no, maximum=2048)
    source_index = _string(row, "source_index", line_no)
    source_type = _string(row, "source_type", line_no)
    query_version = _string(row, "query_version", line_no)

    if event_type == "web_request" and not path.startswith("/"):
        raise InputError(f"line {line_no}: web_request path must start with /")
    if event_type in {"auth", "cloud_api", "sensitive_action"} and outcome not in {"success", "failure"}:
        raise InputError(f"line {line_no}: outcome must be success or failure")
    if event_type == "web_request" and (actor or action or outcome):
        raise InputError(f"line {line_no}: web_request cannot carry actor, action, or outcome")
    if event_type == "auth" and (path or action):
        raise InputError(f"line {line_no}: auth cannot carry path or action")
    if event_type in {"cloud_api", "sensitive_action"} and path:
        raise InputError(f"line {line_no}: cloud events cannot carry path")

    return Event(event_id, timestamp, event_type, source_ip, target,
                 actor, path, action, outcome, source, raw_ref,
                 source_index, source_type, query_version)


def read_events(path: Path) -> list[Event]:
    events: list[Event] = []
    seen: set[str] = set()
    total_bytes = 0
    with path.open("rb") as stream:
        line_no = 0
        while True:
            raw = stream.readline(MAX_LINE_BYTES + 1)
            if not raw:
                break
            line_no += 1
            total_bytes += len(raw)
            if total_bytes > MAX_FILE_BYTES:
                raise InputError(f"input exceeds {MAX_FILE_BYTES} bytes")
            if len(raw) > MAX_LINE_BYTES:
                raise InputError(f"line {line_no}: exceeds {MAX_LINE_BYTES} bytes")
            if not raw.strip():
                continue
            if len(events) >= MAX_EVENTS:
                raise InputError(f"input exceeds {MAX_EVENTS} events")
            try:
                row = json.loads(raw)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise InputError(f"line {line_no}: invalid UTF-8 JSON") from exc
            event = _parse_event(row, line_no)
            if event.event_id in seen:
                raise InputError(f"line {line_no}: duplicate event_id {event.event_id!r}")
            seen.add(event.event_id)
            events.append(event)
    return sorted(events, key=lambda e: (e.timestamp, e.event_id))


def _episodes(events: list[Event], interval: timedelta) -> list[list[Event]]:
    """Partition a single entity's events after a gap greater than interval."""
    episodes: list[list[Event]] = []
    for event in events:
        if not episodes or event.timestamp - episodes[-1][-1].timestamp > interval:
            episodes.append([])
        episodes[-1].append(event)
    return episodes


def _first_burst(episode: list[Event], interval: timedelta, min_events: int,
                 min_distinct: int, key: Callable[[Event], str]) -> list[Event] | None:
    """Find the earliest qualifying sliding window in an episode."""
    left = 0
    counts: Counter[str] = Counter()
    for right, event in enumerate(episode):
        counts[key(event)] += 1
        while event.timestamp - episode[left].timestamp > interval:
            old_key = key(episode[left])
            counts[old_key] -= 1
            if counts[old_key] == 0:
                del counts[old_key]
            left += 1
        if right - left + 1 >= min_events and len(counts) >= min_distinct:
            return episode[left:right + 1]
    return None


def _iso(timestamp: datetime) -> str:
    return timestamp.isoformat().replace("+00:00", "Z")


def _finding(rule_id: str, label: str, priority: str, evidence: list[Event],
             entities: dict[str, str], summary: str, caveat: str) -> dict:
    ids = [event.event_id for event in evidence]
    digest = hashlib.sha256((rule_id + "\0" + "\0".join(ids)).encode()).hexdigest()[:12]
    return {
        "finding_id": f"sg_{digest}",
        "rule_id": rule_id,
        "label": label,
        "review_priority": priority,
        "start": _iso(min(event.timestamp for event in evidence)),
        "end": _iso(max(event.timestamp for event in evidence)),
        "entities": entities,
        "evidence_event_ids": ids,
        "evidence": [
            {
                "event_id": event.event_id,
                "timestamp": _iso(event.timestamp),
                "source": event.source,
                "source_index": event.source_index,
                "source_type": event.source_type,
                "query_version": event.query_version,
                "raw_ref": event.raw_ref,
            }
            for event in evidence
        ],
        "summary": summary,
        "caveat": caveat,
    }


def analyze(events: list[Event]) -> dict:
    events = sorted(events, key=lambda e: (e.timestamp, e.event_id))
    grouped: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for event in events:
        grouped[(event.source_ip, event.target)].append(event)

    findings: list[dict] = []
    recon_windows: list[tuple[tuple[str, str], list[Event]]] = []
    for (source_ip, target), entity_events in sorted(grouped.items()):
        web = [event for event in entity_events if event.event_type == "web_request"]
        for episode in _episodes(web, timedelta(seconds=60)):
            window = _first_burst(episode, timedelta(seconds=60), 10, 8,
                                  lambda event: event.path)
            if window:
                recon_windows.append(((source_ip, target), window))
                findings.append(_finding(
                    "WEB_PATH_DIVERSITY", "Rapid diverse web requests", "low",
                    window, {"source_ip": source_ip, "target": target},
                    f"{len(window)} requests to {len({e.path for e in window})} distinct paths within 60 seconds.",
                    "May be an authorized scanner, crawler, or user activity; no AI provenance is inferred.",
                ))

        failures = [event for event in entity_events
                    if event.event_type == "auth" and event.outcome == "failure"]
        for episode in _episodes(failures, timedelta(minutes=5)):
            window = _first_burst(episode, timedelta(minutes=5), 5, 5,
                                  lambda event: event.actor)
            if window:
                findings.append(_finding(
                    "AUTH_ACCOUNT_SPREAD", "Authentication failures across accounts", "medium",
                    window, {"source_ip": source_ip, "target": target},
                    f"{len(window)} failed logins across {len({e.actor for e in window})} accounts within 5 minutes.",
                    "A shared gateway or authorized test may produce this pattern; verify identity and context.",
                ))

    for (source_ip, target), recon in recon_windows:
        entity_events = grouped[(source_ip, target)]
        recon_end = recon[-1].timestamp
        successes = [event for event in entity_events
                     if event.event_type == "auth" and event.outcome == "success"
                     and recon_end < event.timestamp <= recon_end + timedelta(minutes=30)]
        for success in successes:
            actions = [event for event in entity_events
                       if event.event_type == "sensitive_action" and event.outcome == "success"
                       and event.actor == success.actor
                       and success.timestamp < event.timestamp <= success.timestamp + timedelta(minutes=10)]
            if not actions:
                continue
            action = actions[0]  # One finding per successful login, anchored to first action.
            findings.append(_finding(
                "RECON_AUTH_ACTION_SEQUENCE",
                "Reconnaissance, login, and sensitive action sequence", "medium",
                recon + [success, action],
                {"source_ip": source_ip, "target": target, "actor": success.actor},
                "Rapid path diversity was followed by a successful login and a sensitive action "
                "on the same target and actor.",
                "Joined only by source IP and target: a shared gateway could link unrelated users. "
                "Verify session, asset ownership, authorization, and raw audit records.",
            ))

    # Cloud audit can lack stable client IPs. Join only on the same actor and target.
    cloud_grouped: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for event in events:
        if event.event_type in {"cloud_api", "sensitive_action"}:
            cloud_grouped[(event.actor, event.target)].append(event)
    for (actor, target), entity_events in sorted(cloud_grouped.items()):
        failures = [event for event in entity_events
                    if event.event_type == "cloud_api" and event.outcome == "failure"]
        for episode in _episodes(failures, timedelta(minutes=10)):
            window = _first_burst(episode, timedelta(minutes=10), 5, 4,
                                  lambda event: event.action)
            if not window:
                continue
            findings.append(_finding(
                "CLOUD_API_DENIAL_SPREAD", "Cloud API denials across actions", "medium",
                window, {"actor": actor, "target": target},
                f"{len(window)} denied cloud API calls across "
                f"{len({e.action for e in window})} actions within 10 minutes.",
                "May reflect an authorized workflow with insufficient privileges; check audit context.",
            ))
            window_end = window[-1].timestamp
            actions = [event for event in entity_events
                       if event.event_type == "sensitive_action" and event.outcome == "success"
                       and window_end < event.timestamp <= window_end + timedelta(minutes=30)]
            if actions:
                findings.append(_finding(
                    "CLOUD_DENIAL_ACTION_SEQUENCE",
                    "Cloud API denials followed by a sensitive action", "high",
                    window + [actions[0]], {"actor": actor, "target": target},
                    "Denied cloud API calls across distinct actions were followed by a "
                    "successful sensitive action for the same actor and target.",
                    "Temporal correlation only; a shared role could represent different users. "
                    "Verify the actor, audit trail, and action authorization.",
                ))

    findings.sort(key=lambda f: (f["start"], f["rule_id"], f["finding_id"]))
    type_counts = Counter(event.event_type for event in events)
    coverage_warnings = [
        f"No {event_type} events were provided; rules requiring them could not be evaluated."
        for event_type in sorted(EVENT_TYPES) if type_counts[event_type] == 0
    ]
    return {
        "schema_version": "0.1",
        "events_processed": len(events),
        "event_type_counts": dict(sorted(type_counts.items())),
        "coverage_warnings": coverage_warnings,
        "findings": findings,
        "notes": [
            "Behavioral patterns do not establish AI use or malicious intent.",
            "Findings are read-only analyst leads; no response action is taken.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", type=Path, help="Normalized UTF-8 JSONL event file")
    parser.add_argument("--pretty", action="store_true", help="Indent output JSON")
    args = parser.parse_args()
    try:
        report = analyze(read_events(args.events))
    except (InputError, OSError) as exc:
        print(f"signal_gate: {exc}", file=sys.stderr)
        return 2
    json.dump(report, sys.stdout, indent=2 if args.pretty else None,
              ensure_ascii=False, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
