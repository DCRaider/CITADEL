"""Case-local review of contextual intent-ID leaks in cited telemetry.

Wiz Research describes `i<N>` identifiers leaking from ARTEX-family and
Cairn-family harnesses into defender-visible names and request metadata. Bare
numbers are noisy. This module reports only strictly anchored, bounded marker
shapes in cited normalized event fields. Its observations cannot establish a
framework, an installation, an operator, intent, or an AI model's reasoning.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
import re
from typing import Any

from .ai_assessment import RULES as REVIEWED_RULES


INTENT_TRACE_VERSION = "2026-11-30.1"
SOURCE_URL = "https://www.wiz.io/blog/agentic-offensive-frameworks-intent-ids-artex-cairn"
MAX_TIMELINE = 200
MAX_FINDINGS = 50
MAX_IDS_PER_FINDING = 512
MAX_HITS = 128
MAX_FIELD_LENGTH = 512
MAX_MATCHES_PER_FIELD = 4
FIELDS = ("path", "actor", "target", "user_agent", "session_id", "object_id")

# Match only formats with contextual anchors in the same value. An unadorned
# i123 and query-string-only occurrence are deliberately excluded.
_TASK_PATH = re.compile(
    r"(?:^|/)tasks/[A-Za-z0-9_.-]{1,64}/i(?P<number>[0-9]{1,10})(?=$|/)", re.I,
)
_PREFIX = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:artex|pentest|probe|canary)"
    r"(?:[-_.][A-Za-z0-9]{1,24}){0,2}[-_.]i(?P<number>[0-9]{1,10})"
    r"(?=$|[^A-Za-z0-9])", re.I,
)
_SUFFIX = re.compile(
    r"(?<![A-Za-z0-9])i(?P<number>[0-9]{1,10})"
    r"(?:[-_.])?(?:artex|pentest|probe|canary)(?![A-Za-z0-9])", re.I,
)
_PATTERNS = (("task_path", _TASK_PATH),
             ("anchored_prefix", _PREFIX),
             ("anchored_suffix", _SUFFIX))


def _id(value: object) -> str | None:
    if (not isinstance(value, str) or not 1 <= len(value) <= 128
            or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value)):
        return None
    return value


def _time(value: object) -> datetime | None:
    if not isinstance(value, str) or not 1 <= len(value) <= 40:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.astimezone(timezone.utc) if parsed.tzinfo is not None else None


def _markers(value: object, field: str) -> list[tuple[str, int, str]]:
    if not isinstance(value, str) or not 1 <= len(value) <= MAX_FIELD_LENGTH:
        return []
    text = value.split("?", 1)[0] if field == "path" else value
    found = []
    seen: set[tuple[int, str]] = set()
    for anchor, expression in _PATTERNS:
        for match in expression.finditer(text):
            digits = match.group("number")
            number = int(digits)
            key = (number, digits)
            if key in seen:
                continue
            seen.add(key)
            found.append(("i" + digits, number, anchor))
            if len(found) >= MAX_MATCHES_PER_FIELD:
                return found
    return found


def _cited_timeline(case: dict) -> tuple[list[tuple[datetime, dict]], dict]:
    raw_timeline = case.get("timeline")
    raw_findings = case.get("findings")
    partial = bool(case.get("timeline_truncated") or case.get("findings_truncated"))
    if not isinstance(raw_timeline, list) or not isinstance(raw_findings, list):
        return [], {"partial": True, "reason": "missing_case_evidence", "cited": 0}
    if len(raw_timeline) > MAX_TIMELINE or len(raw_findings) > MAX_FINDINGS:
        partial = True
    timeline: dict[str, tuple[datetime, dict]] = {}
    seen_ids: set[str] = set()
    for row in raw_timeline[:MAX_TIMELINE]:
        if not isinstance(row, dict):
            partial = True
            continue
        event_id = _id(row.get("event_id"))
        at = _time(row.get("timestamp"))
        if event_id is None:
            partial = True
            continue
        if event_id in seen_ids:
            # A citation cannot safely select either of two rows sharing one
            # ID, even if the timestamps happen to agree.
            timeline.pop(event_id, None)
            partial = True
            continue
        seen_ids.add(event_id)
        if at is None:
            partial = True
            continue
        timeline[event_id] = (at, row)
    cited: set[str] = set()
    for finding in raw_findings[:MAX_FINDINGS]:
        if not isinstance(finding, dict) or finding.get("rule_id") not in REVIEWED_RULES:
            continue
        ids = finding.get("evidence_event_ids")
        evidence = finding.get("evidence")
        if not isinstance(ids, list) or not isinstance(evidence, list):
            partial = True
            continue
        evidence_times: dict[str, set[datetime | None]] = defaultdict(set)
        for row in evidence[:MAX_IDS_PER_FINDING]:
            if isinstance(row, dict) and (event_id := _id(row.get("event_id"))):
                evidence_times[event_id].add(_time(row.get("timestamp")))
        referenced = {
            event_id for event_id, times in evidence_times.items()
            if event_id in timeline and times == {timeline[event_id][0]}
        }
        for raw_id in ids[:MAX_IDS_PER_FINDING]:
            event_id = _id(raw_id)
            if event_id in referenced:
                cited.add(event_id)
            else:
                partial = True
        if len(ids) > MAX_IDS_PER_FINDING or len(evidence) > MAX_IDS_PER_FINDING:
            partial = True
    rows = sorted(
        ((timeline[event_id][0], timeline[event_id][1]) for event_id in cited),
        key=lambda item: (item[0], item[1]["event_id"]),
    )
    return rows, {"partial": partial, "reason": (
        "incomplete_or_truncated_citations" if partial else None),
        "cited": len(cited)}


def _sequence_summary(hits: list[dict], *, partial: bool) -> dict:
    # A repeated number in multiple fields/events may be the same worker. Only
    # first sighting of each numeric ID participates in the order check.
    first: dict[int, tuple[datetime, str]] = {}
    spellings: dict[int, set[str]] = defaultdict(set)
    for hit in hits:
        number = hit["intent_number"]
        spellings[number].add(hit["marker"])
        at = _time(hit["observed_at"])
        if at is not None and (number not in first or at < first[number][0]):
            first[number] = (at, hit["marker"])
    by_time: dict[datetime, set[int]] = defaultdict(set)
    for number, (at, _marker) in first.items():
        by_time[at].add(number)
    ambiguous_time = any(len(numbers) > 1 for numbers in by_time.values())
    ambiguous_format = any(len(names) > 1 for names in spellings.values())
    ordered = [number for at in sorted(by_time) for number in sorted(by_time[at])]
    status = (
        "unavailable_partial_citations" if partial else
        "unavailable_same_timestamp" if ambiguous_time else
        "unavailable_mixed_marker_formats" if ambiguous_format else
        "insufficient_distinct_ids" if len(ordered) < 3 else
        "rising_observed_order" if all(b > a for a, b in zip(ordered, ordered[1:])) else
        "non_monotonic_observed_order"
    )
    gaps = [
        {"from_marker": first[a][1], "to_marker": first[b][1],
         "intervening_sequence_values": b - a - 1}
        for a, b in zip(ordered, ordered[1:]) if b > a + 1
    ] if status == "rising_observed_order" else []
    return {
        "status": status,
        "distinct_numeric_ids": len(first),
        "repeated_sighting_count": max(0, len(hits) - len(first)),
        "first_observed_marker": first[ordered[0]][1] if ordered else None,
        "last_observed_marker": first[ordered[-1]][1] if ordered else None,
        "max_intervening_sequence_values": (
            max((item["intervening_sequence_values"] for item in gaps), default=0)
            if status == "rising_observed_order" else None
        ),
        "gap_examples": gaps[:8],
        "same_timestamp_multiple_ids": ambiguous_time,
        "same_number_multiple_marker_formats": ambiguous_format,
        "interpretation": (
            "Observed case-local numeric order only. Shared ARTEX-family "
            "counters also include facts, findings, hints, and digests. Gaps "
            "do not count unseen intents or prove other targets; collisions, "
            "forks, resets, spoofing, and source clock error remain possible."
        ),
    }


def build_intent_artifact_trace(case: dict) -> dict:
    """Return bounded contextual marker sightings from one canonical case."""
    if not isinstance(case, dict):
        case = {}
    rows, citation = _cited_timeline(case)
    hits: list[dict[str, Any]] = []
    overflow = False
    oversize_fields = 0
    for at, event in rows:
        event_id = event["event_id"]
        for field in FIELDS:
            value = event.get(field)
            if isinstance(value, str) and len(value) > MAX_FIELD_LENGTH:
                oversize_fields += 1
                continue
            for marker, number, anchor in _markers(value, field):
                if len(hits) >= MAX_HITS:
                    overflow = True
                    break
                hits.append({
                    "marker": marker,
                    "intent_number": number,
                    "anchor_kind": anchor,
                    "field": field,
                    "event_id": event_id,
                    "observed_at": at.isoformat().replace("+00:00", "Z"),
                    "provenance_status": "source_supplied_unverified",
                })
            if overflow:
                break
        if overflow:
            break
    partial = citation["partial"] or overflow or oversize_fields > 0
    status = (
        "partial" if partial else
        "contextual_markers_observed" if hits else
        "no_contextual_marker_in_cited_events" if rows else
        "no_reviewed_cited_events"
    )
    evidence_ids = list(dict.fromkeys(hit["event_id"] for hit in hits))
    return {
        "schema_version": "1.0",
        "trace_version": INTENT_TRACE_VERSION,
        "incident_id": _id(case.get("incident_id")),
        "source": SOURCE_URL,
        "source_published_on": "2026-11-25",
        "source_reviewed_on": "2026-11-30",
        "source_integrity": "mutable_web_article_not_pinned_snapshot",
        "scope": "one_case_cited_normalized_events_only",
        "status": status,
        "citation_status": citation["reason"] or (
            "hit_limit_reached" if overflow else
            "field_limit_exceeded" if oversize_fields else
            "complete_returned_citations"
        ),
        "cited_events_examined": citation["cited"],
        "hit_limit": MAX_HITS,
        "hits_truncated": overflow,
        "oversize_fields_skipped": oversize_fields,
        "hits": hits,
        "evidence_event_ids": evidence_ids,
        "sequence": _sequence_summary(hits, partial=partial),
        "attribution": {
            "artex_use": "unproven",
            "ai_use": "unproven",
            "operator_identity": "unproven",
            "reason": (
                "Contextual i<N> strings are user-controllable and shared "
                "by ARTEX-family forks and other frameworks; a matching name "
                "does not authenticate a harness or operator."
            ),
        },
        "cross_case_or_ip_correlation_performed": False,
        "automatic_response": False,
    }
