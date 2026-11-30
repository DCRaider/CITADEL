"""Bounded, evidence-linked forecasts of the next *observable* case stage.

Public ARTEX reporting suggests candidate behaviors, but does not supply an
artifact-labelled positive/negative corpus from which to estimate P(ARTEX).
This module therefore separates source-backed watch hypotheses from empirical
transition shares learned only from earlier local cases. A share is conditional
on a *different cited stage having been observed*; it is neither a hazard rate
nor a framework attribution probability. Nothing in this module issues an
action or interprets source text as an instruction.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from itertools import islice
import json
from math import sqrt
from statistics import median
from typing import Iterable

from .artex_lens import STAGES, build_artex_lens


FORECAST_VERSION = "2026-11-30.1"
MAX_REFERENCE_CASES = 500
MAX_TIMELINE = 200
MAX_STAGE_EVIDENCE = 24
MIN_OBSERVED_TRANSITIONS = 20
_Z_95 = 1.959963984540054
_STAGE_INDEX = {row["stage_id"]: index for index, row in enumerate(STAGES)}
_STAGE_BY_ID = {row["stage_id"]: row for row in STAGES}

BITRISE_REPORT = "https://bitrise.io/artex-incident-report"

# Candidate *defensive watches* derived from reported workflow patterns. These
# edges are not a learned transition matrix and are never given probabilities.
_WATCH = {
    "rapid_recon": (
        ("identity_use", "Check whether the same verified session or principal begins authenticating after the cited enumeration.", BITRISE_REPORT),
        ("adaptive_retries", "Check cloud control-plane logs for denied capability checks followed by changed requests from the same verified principal.", BITRISE_REPORT),
    ),
    "adaptive_retries": (
        ("sensitive_access", "Check for later secret reads in the affected cloud scope; verify key and principal linkage before calling this a progression.", BITRISE_REPORT),
    ),
    "identity_use": (
        ("sensitive_access", "Check for sensitive reads or exports tied to the verified identity and session.", BITRISE_REPORT),
    ),
    "privilege_or_credential_change": (),
    "sensitive_access": (
        ("vendor_cross_tenant", "Check downstream tenant access only with independently verified application and tenant links.", BITRISE_REPORT),
    ),
    "vendor_cross_tenant": (),
    "artifact_integrity": (),
}


def _time(value: object) -> datetime | None:
    if not isinstance(value, str) or not 1 <= len(value) <= 40:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _id(value: object) -> str | None:
    if (not isinstance(value, str) or not 1 <= len(value) <= 128
            or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value)):
        return None
    return value


def _observed_sequence(case: object) -> tuple[list[dict], str | None]:
    """Use only rule-cited lens IDs that appear in the returned timeline.

    Simultaneous different stages have no defensible order. Truncated evidence
    cannot establish the latest stage. Both conditions cause abstention.
    """
    if not isinstance(case, dict):
        return [], "invalid_case"
    if case.get("timeline_truncated") or case.get("findings_truncated"):
        return [], "truncated_case_evidence"
    raw_timeline = case.get("timeline")
    if not isinstance(raw_timeline, list) or len(raw_timeline) > MAX_TIMELINE:
        return [], "unbounded_or_missing_timeline"
    timeline = {}
    for row in raw_timeline:
        if not isinstance(row, dict):
            return [], "invalid_timeline_row"
        event_id = _id(row.get("event_id"))
        at = _time(row.get("timestamp"))
        if event_id is None or at is None:
            return [], "invalid_timeline_row"
        if event_id in timeline:
            return [], "duplicate_timeline_event_id"
        timeline[event_id] = at
    lens = build_artex_lens(case)
    by_time: dict[datetime, dict[str, list[str]]] = {}
    for stage in lens["stages"]:
        stage_id = stage["stage_id"]
        if stage_id not in _STAGE_BY_ID or stage["status"] != "observed":
            continue
        if stage.get("evidence_truncated"):
            return [], "truncated_stage_citations"
        ids = stage.get("evidence_event_ids")
        if not isinstance(ids, list):
            continue
        for raw_id in ids[:MAX_STAGE_EVIDENCE]:
            event_id = _id(raw_id)
            if event_id not in timeline:
                return [], "missing_cited_timeline_event"
            by_time.setdefault(timeline[event_id], {}).setdefault(stage_id, []).append(event_id)
    sequence = []
    for at in sorted(by_time):
        stages = by_time[at]
        if len(stages) != 1:
            return [], "ambiguous_simultaneous_stages"
        stage_id, ids = next(iter(stages.items()))
        if sequence and sequence[-1]["stage_id"] == stage_id:
            sequence[-1]["last_at"] = at
            sequence[-1]["evidence_event_ids"] = list(dict.fromkeys(
                sequence[-1]["evidence_event_ids"] + ids
            ))[-MAX_STAGE_EVIDENCE:]
        else:
            sequence.append({
                "stage_id": stage_id,
                "first_at": at,
                "last_at": at,
                "evidence_event_ids": list(dict.fromkeys(ids))[:MAX_STAGE_EVIDENCE],
            })
    if not sequence:
        return [], "no_cited_stage_in_timeline"
    return sequence, None


def _wilson_95(successes: int, total: int) -> list[float]:
    if total <= 0:
        return [0.0, 1.0]
    p = successes / total
    z2 = _Z_95 * _Z_95
    center = (p + z2 / (2 * total)) / (1 + z2 / total)
    half = _Z_95 * sqrt((p * (1 - p) + z2 / (4 * total)) / total) / (1 + z2 / total)
    return [round(max(0.0, center - half), 3), round(min(1.0, center + half), 3)]


def _watch_cards(stage_id: str) -> list[dict]:
    cards = []
    for next_id, rationale, source in _WATCH.get(stage_id, ()):
        stage = _STAGE_BY_ID[next_id]
        cards.append({
            "next_observable_stage": next_id,
            "title": stage["title"],
            "reasoning_hypothesis": rationale,
            "required_feeds": list(stage["required_feeds"]),
            "source": source,
            "likelihood": "not_estimated_from_public_report",
            "meaning": (
                "The public source reports relevant behavior but does not "
                "validate this ordered transition. Watch hypothesis only."
            ),
        })
    return cards


def _entity_key(case: dict) -> str | None:
    """Conservatively treat repeated entity keys as one cohort member."""
    entity = case.get("entity")
    if not isinstance(entity, dict) or not entity or len(entity) > 8:
        return None
    if not all(isinstance(key, str) and 0 < len(key) <= 32
               and isinstance(value, str) and 0 < len(value) <= 256
               for key, value in entity.items()):
        return None
    value = json.dumps(entity, ensure_ascii=False, sort_keys=True,
                       separators=(",", ":"))
    return value if len(value) <= 1_024 else None


def build_behavior_forecast(case: dict, reference_cases: Iterable[dict] = ()) -> dict:
    """Forecast the next distinct *cited stage*, conditional on observation.

    Reference cases must be earlier than the target case and supplied by the
    caller from the same approved corpus mode. This function enforces the same
    security domain and one case per stable entity key, but cannot prove that
    different entities are statistically independent. Cases without a later
    cited stage are right censored and excluded from the conditional
    denominator. The result never estimates whether a transition will occur,
    attacker intent, AI use, or ARTEX use.
    """
    sequence, abstention = _observed_sequence(case)
    case_id = _id(case.get("incident_id")) if isinstance(case, dict) else None
    result = {
        "schema_version": "1.0",
        "forecast_version": FORECAST_VERSION,
        "incident_id": case_id,
        "status": "abstained" if abstention else "sparse_reference",
        "abstention_reason": abstention,
        "basis": "rule_cited_stage_timestamps_in_returned_case_timeline",
        "current_stage": None,
        "current_stage_evidence_event_ids": [],
        "current_stage_observed_at": None,
        "watch_hypotheses": [],
        "conditional_next_stage_estimates": [],
        "reference_summary": {
            "case_limit": MAX_REFERENCE_CASES,
            "cases_examined": 0,
            "eligible_same_stage_cases": 0,
            "observed_next_stage_cases": 0,
            "right_censored_cases": 0,
            "minimum_observed_transitions_for_estimate": MIN_OBSERVED_TRANSITIONS,
        },
        "statistical_scope": (
            "Shares, when available, are P(next cited stage = x | current cited "
            "stage = s, a later distinct cited stage was observed, eligible prior "
            "entity) in earlier local cases. They do not estimate whether any "
            "stage will occur within a future time window. Wilson intervals "
            "describe each marginal observed share under a case-independence "
            "assumption that cannot be verified from telemetry. They are not "
            "simultaneous multinomial intervals or ARTEX-specific calibration."
        ),
        "identity_inference": {
            "ai_use_probability": "not_estimated",
            "artex_use_probability": "not_estimated",
            "reason": "No verified positive and negative artifact-labelled cohort is available.",
        },
        "calibration_status": "not_validated_on_independent_artifact_labelled_cases",
        "automatic_response": False,
    }
    if abstention:
        return result

    current = sequence[-1]
    stage_id = current["stage_id"]
    result["current_stage"] = stage_id
    result["current_stage_evidence_event_ids"] = current["evidence_event_ids"]
    result["current_stage_observed_at"] = current["last_at"].isoformat().replace("+00:00", "Z")
    result["watch_hypotheses"] = _watch_cards(stage_id)

    target_at = _time(case.get("last_seen"))
    if target_at is None or target_at != max(
        _time(row["timestamp"]) for row in case["timeline"]
    ):
        result["status"] = "abstained"
        result["abstention_reason"] = "invalid_case_end_time"
        return result
    domain = case.get("security_domain")
    if not isinstance(domain, str) or not domain or len(domain) > 64:
        result["status"] = "abstained"
        result["abstention_reason"] = "missing_security_domain"
        return result
    target_entity = _entity_key(case)
    if target_entity is None:
        result["status"] = "abstained"
        result["abstention_reason"] = "missing_stable_entity_key"
        return result
    if any(_time(row["timestamp"]) > current["last_at"]
           for row in case["timeline"]):
        result["status"] = "abstained"
        result["abstention_reason"] = "uncited_events_after_last_stage"
        return result

    counts: Counter[str] = Counter()
    elapsed: dict[str, list[float]] = {}
    censored = 0
    eligible = 0
    examined = 0
    seen_ids: set[str] = set()
    seen_entities: set[str] = {target_entity}
    candidates = []
    for reference in islice(reference_cases, MAX_REFERENCE_CASES):
        examined += 1
        if not isinstance(reference, dict):
            continue
        reference_id = _id(reference.get("incident_id"))
        if reference_id is None or reference_id == case_id or reference_id in seen_ids:
            continue
        seen_ids.add(reference_id)
        if reference.get("security_domain") != domain:
            continue
        reference_at = _time(reference.get("last_seen"))
        if reference_at is None or reference_at >= current["last_at"]:
            continue
        reference_entity = _entity_key(reference)
        if reference_entity is None:
            continue
        candidates.append((reference_at, reference_id, reference_entity, reference))
    # Deduplicate entities consistently even if a caller's listing order
    # changes. The latest earlier case for an entity is retained.
    candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
    for reference_at, _reference_id, reference_entity, reference in candidates:
        if reference_entity in seen_entities:
            continue
        seen_entities.add(reference_entity)
        reference_sequence, error = _observed_sequence(reference)
        if error:
            continue
        reference_timeline_end = max(_time(row["timestamp"])
                                     for row in reference["timeline"])
        if reference_at != reference_timeline_end:
            continue
        source_index = next((index for index, item in enumerate(reference_sequence)
                             if item["stage_id"] == stage_id), None)
        if source_index is None:
            continue
        eligible += 1
        if source_index + 1 == len(reference_sequence):
            censored += 1
            continue
        successor = reference_sequence[source_index + 1]
        next_id = successor["stage_id"]
        counts[next_id] += 1
        elapsed.setdefault(next_id, []).append(max(
            0.0, (successor["first_at"] - reference_sequence[source_index]["last_at"]).total_seconds()
        ))

    observed = sum(counts.values())
    result["reference_summary"] = {
        "case_limit": MAX_REFERENCE_CASES,
        "cases_examined": examined,
        "eligible_same_stage_cases": eligible,
        "observed_next_stage_cases": observed,
        "right_censored_cases": censored,
        "minimum_observed_transitions_for_estimate": MIN_OBSERVED_TRANSITIONS,
    }
    if observed < MIN_OBSERVED_TRANSITIONS:
        result["abstention_reason"] = "too_few_distinct_entity_observed_transitions"
        return result

    result["status"] = "conditional_estimate"
    result["abstention_reason"] = None
    result["conditional_next_stage_estimates"] = [
        {
            "next_stage": next_id,
            "title": _STAGE_BY_ID[next_id]["title"],
            "observed_reference_cases": count,
            "conditional_share": round(count / observed, 3),
            "wilson_95_interval": _wilson_95(count, observed),
            "median_elapsed_seconds_among_observed": round(median(elapsed[next_id]), 3),
            "elapsed_time_scope": "observed_transitions_only_not_a_time_to_event_forecast",
        }
        for next_id, count in sorted(
            counts.items(), key=lambda item: (-item[1], _STAGE_INDEX[item[0]])
        )
    ]
    return result
