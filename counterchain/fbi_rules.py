"""Passive, evidence-backed behavior rules informed by FBI FLASH-20261113-001.

The FBI describes rapid cloud capability checks (PDF page 3), sequential API
enumeration (page 7), and compressed retries (page 9):
https://www.ic3.gov/CSA/2026/261113.pdf

These rules use only supplied normalized observations. They neither contact
targets nor identify ARTEX, another framework, or an AI operator.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from datetime import timedelta

from .detector import Event, _finding


def _api_sequence(events: list[Event]) -> list[dict]:
    grouped: dict[tuple[str, str, str, str], list[Event]] = defaultdict(list)
    for event in events:
        if event.event_type == "api_request" and isinstance(event.record_sequence, int):
            grouped[(event.source_ip, event.session_id, event.target, event.path)].append(event)

    findings: list[dict] = []
    for (source_ip, session_id, target, path), observations in sorted(grouped.items()):
        run: deque[Event] = deque()
        for event in sorted(observations, key=lambda item: (item.timestamp, item.event_id)):
            if run and event.record_sequence != run[-1].record_sequence + 1:
                run.clear()
            run.append(event)
            while run and event.timestamp - run[0].timestamp > timedelta(seconds=60):
                run.popleft()
            if len(run) < 8:
                continue
            witness = list(run)[:8]
            findings.append(_finding(
                "FBI_API_RECORD_SEQUENCE",
                "Rapid sequential API record requests", "medium", witness,
                {"source_ip": source_ip, "target": target,
                 "session_id": session_id, "path": path},
                "Eight consecutive record sequence values were observed in one "
                "source IP, session, target, and path within 60 seconds.",
                "Authorized exports, normal pagination, and denied lookups may "
                "match. Confirm which records were returned and the access "
                "policy; this does not establish ARTEX or AI use.",
            ))
            break  # At most one bounded witness per IP/session/target/path.
    return findings


def _capability_witness(window: list[Event]) -> list[Event]:
    """Select four distinct check/action pairs including two check kinds."""
    by_pair: dict[tuple[str, str], Event] = {}
    for event in window:
        by_pair.setdefault((event.check_kind, event.action), event)
    candidates = list(by_pair.values())
    first = candidates[0]
    other_kind = next(event for event in candidates if event.check_kind != first.check_kind)
    chosen = [first, other_kind]
    for event in candidates:
        if event not in chosen:
            chosen.append(event)
        if len(chosen) == 4:
            break
    return sorted(chosen, key=lambda item: (item.timestamp, item.event_id))


def _capability_checks(events: list[Event]) -> list[dict]:
    grouped: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for event in events:
        if event.event_type == "cloud_capability_check":
            grouped[(event.actor, event.target)].append(event)

    findings: list[dict] = []
    for (actor, target), observations in sorted(grouped.items()):
        window: deque[Event] = deque()
        pair_counts: Counter[tuple[str, str]] = Counter()
        kind_counts: Counter[str] = Counter()
        for event in sorted(observations, key=lambda item: (item.timestamp, item.event_id)):
            window.append(event)
            pair_counts[(event.check_kind, event.action)] += 1
            kind_counts[event.check_kind] += 1
            while event.timestamp - window[0].timestamp > timedelta(minutes=2):
                old = window.popleft()
                pair = (old.check_kind, old.action)
                pair_counts[pair] -= 1
                kind_counts[old.check_kind] -= 1
                if not pair_counts[pair]:
                    del pair_counts[pair]
                if not kind_counts[old.check_kind]:
                    del kind_counts[old.check_kind]
            if len(pair_counts) < 4 or len(kind_counts) < 2:
                continue
            witness = _capability_witness(list(window))
            findings.append(_finding(
                "FBI_CLOUD_CAPABILITY_SPREAD",
                "Rapid distinct cloud capability checks", "medium", witness,
                {"actor": actor, "target": target},
                "Four distinct cloud check/action pairs across at least two "
                "check kinds were observed for one actor and target within "
                "two minutes.",
                "Provisioning, deployment validation, or authorized testing may "
                "produce this pattern. Verify the actor and change context; "
                "this does not establish ARTEX or AI use.",
            ))
            break  # At most one bounded witness per actor/target.
    return findings


def _blob_test_pair(events: list[Event]) -> list[dict]:
    grouped: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for event in events:
        if (event.event_type == "cloud_capability_check" and event.outcome == "success"
                and event.object_id
                and event.check_kind in {"blob_test_write", "blob_test_delete"}):
            grouped[(event.actor, event.target)].append(event)

    findings: list[dict] = []
    for (actor, target), observations in sorted(grouped.items()):
        last_write_by_object: dict[str, Event] = {}
        for event in sorted(observations, key=lambda item: (item.timestamp, item.event_id)):
            if event.check_kind == "blob_test_write":
                last_write_by_object[event.object_id] = event
                continue
            last_write = last_write_by_object.get(event.object_id)
            if (last_write is not None
                    and timedelta(0) < event.timestamp - last_write.timestamp < timedelta(seconds=1)):
                findings.append(_finding(
                    "FBI_BLOB_TEST_WRITE_DELETE",
                    "Sub-second cloud blob test pair", "medium",
                    [last_write, event],
                    {"actor": actor, "target": target, "object_id": event.object_id},
                    "A blob test write was followed by a blob test delete "
                    "for the same actor, target, and source-supplied object ID "
                    "in under one second.",
                    "Authorized integration tests can produce this pattern. "
                    "Verify the object ID against original audit records and "
                    "review the change context; "
                    "this does not establish ARTEX or AI use.",
                ))
                break  # At most one bounded witness per actor/target.
    return findings


def detect_fbi(events: list[Event]) -> list[dict]:
    """Return deterministic, evidence-citing analyst leads for supplied events."""
    findings = (_api_sequence(events) + _capability_checks(events)
                + _blob_test_pair(events))
    findings.sort(key=lambda finding: (
        finding["start"], finding["rule_id"], finding["finding_id"]
    ))
    return findings
