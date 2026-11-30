"""Bundled, deterministic behavior detector for CounterChain.

This module intentionally mirrors Signal Gate rule output without depending on
the standalone Signal Gate CLI. It does not infer AI provenance or take action.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from bisect import bisect_right
import hashlib
import ipaddress
import re
from typing import Callable


TIMESTAMP_PATTERN = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)
ALLOWED_KEYS = {
    "event_id", "timestamp", "event_type", "source_ip", "target",
    "actor", "path", "action", "outcome", "source", "raw_ref",
    "source_index", "source_type", "query_version", "session_id",
    "record_sequence", "check_kind", "object_id", "source_record_sha256",
    "user_agent", "api_version", "http_status",
}
BASELINE_EVENT_TYPES = {"web_request", "auth", "cloud_api", "sensitive_action"}
EVENT_TYPES = BASELINE_EVENT_TYPES | {"api_request", "cloud_capability_check"}
CAPABILITY_CHECK_KINDS = {
    "dry_run", "arm_validate", "blob_test_write", "blob_test_delete", "kudu_check",
}
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
API_VERSION_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
RULE_VERSION = "2026-11-28.10"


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
    session_id: str = ""
    record_sequence: int | None = None
    check_kind: str = ""
    object_id: str = ""
    source_record_sha256: str = ""
    user_agent: str = ""
    api_version: str = ""
    http_status: int | None = None


@dataclass(frozen=True)
class BurstWitness:
    """Bounded threshold proof and counts for the complete first window."""

    evidence: tuple[Event, ...]
    observed_start: datetime
    observed_end: datetime
    observed_event_count: int
    observed_distinct_count: int

    def context(self) -> dict:
        cited_count = len(self.evidence)
        return {
            "scope": "supplied_normalized_events_for_rule_key",
            "start": _iso(self.observed_start),
            "end": _iso(self.observed_end),
            "duration_seconds": (self.observed_end - self.observed_start).total_seconds(),
            "event_count": self.observed_event_count,
            "distinct_key_count": self.observed_distinct_count,
            "witness_event_count": cited_count,
            "window_events_omitted_from_witness": self.observed_event_count - cited_count,
            "witness_is_subset": cited_count < self.observed_event_count,
            "witness_selection": "earliest_bounded_threshold_proof_with_window_endpoints",
        }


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
        raise InputError(f"line {line_no}: unknown event fields")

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
                        required=event_type in {"web_request", "auth", "api_request"},
                        maximum=45)
    if source_ip:
        try:
            source_ip = str(ipaddress.ip_address(source_ip))
        except ValueError as exc:
            raise InputError(f"line {line_no}: source_ip must be an IP address") from exc
    target = _string(row, "target", line_no, required=True)
    actor = _string(row, "actor", line_no,
                    required=event_type not in {"web_request", "api_request"})
    path = _string(row, "path", line_no,
                   required=event_type in {"web_request", "api_request"},
                   maximum=2048)
    action = _string(row, "action", line_no,
                     required=event_type in {"cloud_api", "sensitive_action",
                                             "cloud_capability_check"})
    outcome = _string(row, "outcome", line_no,
                      required=event_type != "web_request")
    source = _string(row, "source", line_no)
    raw_ref = _string(row, "raw_ref", line_no, maximum=2048)
    source_index = _string(row, "source_index", line_no)
    source_type = _string(row, "source_type", line_no)
    query_version = _string(row, "query_version", line_no)
    session_id = _string(row, "session_id", line_no,
                         required=event_type == "api_request", maximum=256)
    record_sequence = row.get("record_sequence")
    if event_type == "api_request":
        if (isinstance(record_sequence, bool) or not isinstance(record_sequence, int)
                or record_sequence < 0):
            raise InputError(f"line {line_no}: record_sequence must be a non-negative integer")
    elif record_sequence is not None:
        raise InputError(f"line {line_no}: record_sequence requires api_request")
    check_kind = _string(row, "check_kind", line_no,
                         required=event_type == "cloud_capability_check", maximum=64)
    if event_type == "cloud_capability_check":
        if check_kind not in CAPABILITY_CHECK_KINDS:
            raise InputError(f"line {line_no}: unsupported check_kind {check_kind!r}")
    elif check_kind:
        raise InputError(f"line {line_no}: check_kind requires cloud_capability_check")
    object_id = _string(
        row, "object_id", line_no,
        required=event_type == "cloud_capability_check"
        and check_kind in {"blob_test_write", "blob_test_delete"},
        maximum=512,
    )
    if object_id and any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in object_id):
        raise InputError(f"line {line_no}: object_id must be bounded plain text")
    if event_type != "cloud_capability_check" and object_id:
        raise InputError(f"line {line_no}: object_id requires cloud_capability_check")
    source_record_sha256 = _string(row, "source_record_sha256", line_no,
                                   maximum=64)
    if source_record_sha256 and not SHA256_PATTERN.fullmatch(source_record_sha256):
        raise InputError(f"line {line_no}: source_record_sha256 must be lowercase SHA-256 hex")
    user_agent = _string(row, "user_agent", line_no, maximum=512)
    if user_agent and event_type not in {"web_request", "api_request"}:
        raise InputError(f"line {line_no}: user_agent requires a web or API request")
    api_version = _string(row, "api_version", line_no, maximum=128)
    if api_version and event_type != "cloud_api":
        raise InputError(f"line {line_no}: api_version requires cloud_api")
    if api_version and not API_VERSION_PATTERN.fullmatch(api_version):
        raise InputError(f"line {line_no}: api_version must be an opaque version identifier")
    http_status = row.get("http_status")
    if http_status is not None:
        if (type(http_status) is not int or not 100 <= http_status <= 599
                or event_type not in {"web_request", "api_request", "cloud_api"}):
            raise InputError(f"line {line_no}: http_status must be an HTTP code for a web, API, or cloud request")
        if event_type != "web_request" and (
            (outcome == "success" and http_status >= 400)
            or (outcome == "failure" and http_status < 400)
        ):
            raise InputError(f"line {line_no}: http_status contradicts outcome")

    if event_type in {"web_request", "api_request"} and not path.startswith("/"):
        raise InputError(f"line {line_no}: {event_type} path must start with /")
    if event_type != "web_request" and outcome not in {"success", "failure"}:
        raise InputError(f"line {line_no}: outcome must be success or failure")
    if event_type == "web_request" and (actor or action or outcome):
        raise InputError(f"line {line_no}: web_request cannot carry actor, action, or outcome")
    if event_type == "auth" and (path or action):
        raise InputError(f"line {line_no}: auth cannot carry path or action")
    if event_type in {"cloud_api", "sensitive_action", "cloud_capability_check"} and path:
        raise InputError(f"line {line_no}: cloud events cannot carry path")
    if event_type == "api_request" and action:
        raise InputError(f"line {line_no}: api_request cannot carry action")
    if event_type != "api_request" and session_id:
        raise InputError(f"line {line_no}: session_id requires api_request")

    return Event(event_id, timestamp, event_type, source_ip, target,
                 actor, path, action, outcome, source, raw_ref,
                 source_index, source_type, query_version, session_id,
                 record_sequence, check_kind, object_id, source_record_sha256,
                 user_agent, api_version, http_status)


def _episodes(events: list[Event], interval: timedelta) -> list[list[Event]]:
    """Partition a single entity's events after a gap greater than interval."""
    episodes: list[list[Event]] = []
    for event in events:
        if not episodes or event.timestamp - episodes[-1][-1].timestamp > interval:
            episodes.append([])
        episodes[-1].append(event)
    return episodes


def _first_burst(episode: list[Event], interval: timedelta, min_events: int,
                 min_distinct: int, key: Callable[[Event], str]) -> BurstWitness | None:
    """Find the earliest qualifying window and cite a bounded threshold proof.

    The first and last observations anchor the same window timestamps as the
    previous full-window witness. Additional events prove the count and
    distinct-key thresholds. Every omitted event remains counted in context.
    """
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
            selected: dict[str, Event] = {
                episode[left].event_id: episode[left],
                event.event_id: event,
            }
            selected_keys = {key(item) for item in selected.values()}
            for index in range(left, right + 1):
                if len(selected_keys) >= min_distinct:
                    break
                candidate = episode[index]
                candidate_key = key(candidate)
                if candidate_key not in selected_keys:
                    selected[candidate.event_id] = candidate
                    selected_keys.add(candidate_key)
            for index in range(left, right + 1):
                if len(selected) >= min_events:
                    break
                candidate = episode[index]
                selected.setdefault(candidate.event_id, candidate)
            evidence = tuple(sorted(selected.values(),
                                    key=lambda item: (item.timestamp, item.event_id)))
            assert len(evidence) <= min_events + 2
            assert len(evidence) >= min_events
            assert len({key(item) for item in evidence}) >= min_distinct
            return BurstWitness(
                evidence=evidence,
                observed_start=episode[left].timestamp,
                observed_end=event.timestamp,
                observed_event_count=right - left + 1,
                observed_distinct_count=len(counts),
            )
    return None


def _iso(timestamp: datetime) -> str:
    return timestamp.isoformat().replace("+00:00", "Z")


def _finding(rule_id: str, label: str, priority: str, evidence: list[Event],
             entities: dict[str, str], summary: str, caveat: str) -> dict:
    ids = [event.event_id for event in evidence]
    digest = hashlib.sha256(
        (RULE_VERSION + "\0" + rule_id + "\0" + "\0".join(ids)).encode()
    ).hexdigest()[:12]
    return {
        "finding_id": f"sg_{digest}",
        "rule_id": rule_id,
        "rule_version": RULE_VERSION,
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
                **({"object_id": event.object_id} if event.object_id else {}),
                **({"api_version": event.api_version} if event.api_version else {}),
                **({"http_status": event.http_status}
                   if event.http_status is not None else {}),
                "source_record_sha256": event.source_record_sha256,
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
    recon_windows: list[tuple[tuple[str, str], BurstWitness]] = []
    for (source_ip, target), entity_events in sorted(grouped.items()):
        web = [event for event in entity_events if event.event_type == "web_request"]
        for episode in _episodes(web, timedelta(seconds=60)):
            burst = _first_burst(episode, timedelta(seconds=60), 10, 8,
                                 lambda event: event.path)
            if burst:
                recon_windows.append(((source_ip, target), burst))
                finding = _finding(
                    "WEB_PATH_DIVERSITY", "Rapid diverse web requests", "low",
                    list(burst.evidence), {"source_ip": source_ip, "target": target},
                    f"{burst.observed_event_count} requests to "
                    f"{burst.observed_distinct_count} distinct paths within 60 seconds; "
                    f"{len(burst.evidence)} cited events prove the threshold.",
                    "May be an authorized scanner, crawler, or user activity; no AI provenance is inferred.",
                )
                finding["observed_window"] = burst.context()
                findings.append(finding)

        failures = [event for event in entity_events
                    if event.event_type == "auth" and event.outcome == "failure"]
        for episode in _episodes(failures, timedelta(minutes=5)):
            burst = _first_burst(episode, timedelta(minutes=5), 5, 5,
                                 lambda event: event.actor)
            if burst:
                finding = _finding(
                    "AUTH_ACCOUNT_SPREAD", "Authentication failures across accounts", "medium",
                    list(burst.evidence), {"source_ip": source_ip, "target": target},
                    f"{burst.observed_event_count} failed logins across "
                    f"{burst.observed_distinct_count} accounts within 5 minutes; "
                    f"{len(burst.evidence)} cited events prove the threshold.",
                    "A shared gateway or authorized test may produce this pattern; verify identity and context.",
                )
                finding["observed_window"] = burst.context()
                findings.append(finding)

    followup_indexes: dict[tuple[str, str], tuple[
        list[Event], list[datetime], dict[str, tuple[list[Event], list[datetime]]]
    ]] = {}
    for (source_ip, target), recon in recon_windows:
        entity_key = (source_ip, target)
        if entity_key not in followup_indexes:
            auth_successes: list[Event] = []
            actions_by_actor: dict[str, list[Event]] = defaultdict(list)
            for candidate in grouped[entity_key]:
                if candidate.event_type == "auth" and candidate.outcome == "success":
                    auth_successes.append(candidate)
                elif (candidate.event_type == "sensitive_action"
                      and candidate.outcome == "success"):
                    actions_by_actor[candidate.actor].append(candidate)
            followup_indexes[entity_key] = (
                auth_successes,
                [candidate.timestamp for candidate in auth_successes],
                {actor: (actions, [candidate.timestamp for candidate in actions])
                 for actor, actions in actions_by_actor.items()},
            )
        auth_successes, auth_times, action_indexes = followup_indexes[entity_key]
        recon_end = recon.observed_end
        first_index = bisect_right(auth_times, recon_end)
        after_window_index = bisect_right(auth_times, recon_end + timedelta(minutes=30))
        pair_count = 0
        selected_pair: tuple[Event, Event] | None = None
        first_matching_login_at: datetime | None = None
        for index in range(first_index, after_window_index):
            success = auth_successes[index]
            action_index = action_indexes.get(success.actor)
            if action_index is None:
                continue
            actions, action_times = action_index
            action_position = bisect_right(action_times, success.timestamp)
            if action_position >= len(actions):
                continue
            action = actions[action_position]  # Same first action as the prior rule.
            if action.timestamp > success.timestamp + timedelta(minutes=10):
                continue
            pair_count += 1
            if first_matching_login_at is None:
                first_matching_login_at = success.timestamp
            if (selected_pair is None or
                    (action.timestamp, action.event_id, success.timestamp, success.event_id)
                    > (selected_pair[1].timestamp, selected_pair[1].event_id,
                       selected_pair[0].timestamp, selected_pair[0].event_id)):
                selected_pair = (success, action)
        if selected_pair is None:
            continue
        success, action = selected_pair
        finding = _finding(
            "RECON_AUTH_ACTION_SEQUENCE",
            "Reconnaissance, login, and sensitive action sequence", "medium",
            list(recon.evidence) + [success, action],
            {"source_ip": source_ip, "target": target,
             "representative_actor": success.actor},
            f"Rapid path diversity was followed by {pair_count} observed successful "
            "login-to-first-sensitive-action pairs on the same source IP and target. "
            "One pair with the latest matching action is cited.",
            "Joined only by source IP and target: a shared gateway could link unrelated "
            "users. This finding aggregates pairs; omitted pairs are not individually "
            "cited. Verify session, asset ownership, authorization, and raw audit records.",
        )
        finding["observed_recon_window"] = recon.context()
        finding["observed_followups"] = {
            "scope": "supplied_normalized_events_for_source_ip_and_target",
            "successful_logins_in_30_minute_window": after_window_index - first_index,
            "matched_login_first_action_pairs": pair_count,
            "cited_pair_count": 1,
            "pairs_omitted_from_witness": pair_count - 1,
            "pair_witness_is_subset": pair_count > 1,
            "pair_witness_selection": "pair_with_latest_matching_action",
            "first_matching_login_at": _iso(first_matching_login_at),
            "last_matching_action_at": _iso(action.timestamp),
            "recon_to_login_limit_minutes": 30,
            "login_to_action_limit_minutes": 10,
        }
        findings.append(finding)

    # Cloud audit can lack stable client IPs. Join only on the same actor and target.
    cloud_grouped: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for event in events:
        if event.event_type in {"cloud_api", "sensitive_action"}:
            cloud_grouped[(event.actor, event.target)].append(event)
    for (actor, target), entity_events in sorted(cloud_grouped.items()):
        failures = [event for event in entity_events
                    if event.event_type == "cloud_api" and event.outcome == "failure"]
        for episode in _episodes(failures, timedelta(minutes=10)):
            burst = _first_burst(episode, timedelta(minutes=10), 5, 4,
                                 lambda event: event.action)
            if not burst:
                continue
            finding = _finding(
                "CLOUD_API_DENIAL_SPREAD", "Cloud API denials across actions", "medium",
                list(burst.evidence), {"actor": actor, "target": target},
                f"{burst.observed_event_count} denied cloud API calls across "
                f"{burst.observed_distinct_count} actions within 10 minutes; "
                f"{len(burst.evidence)} cited events prove the threshold.",
                "May reflect an authorized workflow with insufficient privileges; check audit context.",
            )
            finding["observed_window"] = burst.context()
            findings.append(finding)
            window_end = burst.observed_end
            actions = [event for event in entity_events
                       if event.event_type == "sensitive_action" and event.outcome == "success"
                       and window_end < event.timestamp <= window_end + timedelta(minutes=30)]
            if actions:
                finding = _finding(
                    "CLOUD_DENIAL_ACTION_SEQUENCE",
                    "Cloud API denials followed by a sensitive action", "high",
                    list(burst.evidence) + [actions[0]],
                    {"actor": actor, "target": target},
                    "Denied cloud API calls across distinct actions were followed by a "
                    "successful sensitive action for the same actor and target.",
                    "Temporal correlation only; a shared role could represent different users. "
                    "Verify the actor, audit trail, and action authorization.",
                )
                finding["observed_denial_window"] = burst.context()
                findings.append(finding)

    findings.sort(key=lambda f: (f["start"], f["rule_id"], f["finding_id"]))
    type_counts = Counter(event.event_type for event in events)
    coverage_warnings = [
        f"No {event_type} events were provided; rules requiring them could not be evaluated."
        for event_type in sorted(BASELINE_EVENT_TYPES) if type_counts[event_type] == 0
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


