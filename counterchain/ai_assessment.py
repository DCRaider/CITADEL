"""Bounded, case-local assessment of behaviors reported in agentic intrusions.

This module reviews existing CounterChain findings. It does not detect an LLM,
identify ARTEX, join separate cases, contact a source, or authorize response.
Only fixed rule IDs and their cited event IDs can establish an observed signal.
"""

from __future__ import annotations

import re
from typing import Any

from .artex_lens import STAGES


ASSESSMENT_VERSION = "2026-11-28.3"
MAX_FINDINGS = 50
MAX_TIMELINE_EVENTS = 200
MAX_IDS_PER_SIGNAL = 24
MAX_SIGNALS = 50
MAX_HEADER_MARKERS = 24
MAX_NAME_HINTS = 24
PROBE_NAME = re.compile(r"artex-probe-[0-9]{5}(?:\.[A-Za-z0-9]{1,12})?", re.IGNORECASE)
GTIG_SOURCE = (
    "https://cloud.google.com/blog/topics/threat-intelligence/"
    "artex-and-friends-enter-agentic-offensive-frameworks"
)
SOURCE_URLS = (
    "https://www.ic3.gov/CSA/2026/261113.pdf",
    "https://www.microsoft.com/en-us/security/blog/2026/11/25/"
    "what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/",
    "https://cloud.google.com/blog/topics/threat-intelligence/"
    "artex-and-friends-enter-agentic-offensive-frameworks",
    "https://www.ncsc.gov.uk/blogs/familiar-weaknesses-exploited-faster-"
    "defending-against-agentic-cyber-attacks",
)

# These are analyst interpretations of existing deterministic rules. A rule
# match does not authenticate its source or determine which tool produced it.
RULES = {
    "WEB_PATH_DIVERSITY": (
        "rapid_surface_mapping", "Rapid requests across distinct web paths",
        "An approved crawler or scanner can map paths quickly.",
    ),
    "AUTH_ACCOUNT_SPREAD": (
        "credential_attempts", "Failed authentication across accounts",
        "A sanctioned test or shared gateway can produce this pattern.",
    ),
    "RECON_AUTH_ACTION_SEQUENCE": (
        "stage_progression", "Web reconnaissance, successful login, and a sensitive action",
        "A source-IP join can combine unrelated users behind a shared gateway.",
    ),
    "CLOUD_API_DENIAL_SPREAD": (
        "permission_probing", "Denied cloud operations across actions",
        "An authorized deployment can test permissions across operations.",
    ),
    "CLOUD_DENIAL_ACTION_SEQUENCE": (
        "stage_progression", "Cloud denials followed by a successful sensitive action",
        "A shared role can represent separate operators or an approved change.",
    ),
    "CLOUD_API_FAILURE_TO_SUCCESS": (
        "retry_after_failure", "Repeated cloud failures followed by success",
        "An administrator can correct a parameter or permission manually.",
    ),
    "PRIVILEGE_CHANGE_THEN_DISCOVERY": (
        "stage_progression", "Privilege or credential change followed by cloud read",
        "An approved administrative change can have the same sequence.",
    ),
    "CLOUD_CAPABILITY_PRIVILEGE_SECRET_SEQUENCE": (
        "stage_progression", "Capability checks, privilege change, and secret read",
        "An approved deployment or administrator can produce the same sequence.",
    ),
    "FBI_API_RECORD_SEQUENCE": (
        "rapid_record_enumeration", "Consecutive API record requests",
        "Normal pagination or an approved export can enumerate records.",
    ),
    "FBI_CLOUD_CAPABILITY_SPREAD": (
        "permission_probing", "Distinct cloud capability checks in a short window",
        "Deployment validation or authorized testing can check many capabilities.",
    ),
    "FBI_BLOB_TEST_WRITE_DELETE": (
        "rapid_cloud_test", "Successful same-object blob test write and delete",
        "An integration test can write and delete the same object quickly.",
    ),
    "MICROSOFT_CLOUD_API_VERSION_RETRY": (
        "retry_after_failure", "Cloud API version changed after HTTP 400 before success",
        "An approved administrator or integration can correct an API version.",
    ),
    "MSFT_WEB_PATH_4XX_BURST": (
        "rapid_surface_mapping", "At least 100 distinct paths and 50 client errors in one minute",
        "Approved crawling, shared egress, and broken integrations can create this pattern.",
    ),
}
RAPID_RULES = frozenset({
    "WEB_PATH_DIVERSITY", "CLOUD_API_DENIAL_SPREAD",
    "CLOUD_API_FAILURE_TO_SUCCESS", "FBI_API_RECORD_SEQUENCE",
    "FBI_CLOUD_CAPABILITY_SPREAD", "FBI_BLOB_TEST_WRITE_DELETE",
    "MICROSOFT_CLOUD_API_VERSION_RETRY",
    "MSFT_WEB_PATH_4XX_BURST",
})
PROGRESSION_RULES = frozenset({
    "RECON_AUTH_ACTION_SEQUENCE", "CLOUD_DENIAL_ACTION_SEQUENCE",
    "PRIVILEGE_CHANGE_THEN_DISCOVERY",
    "CLOUD_CAPABILITY_PRIVILEGE_SECRET_SEQUENCE",
})
STAGE_IDS = frozenset(stage["stage_id"] for stage in STAGES)


def _id(value: Any, *, maximum: int = 128) -> str | None:
    if (not isinstance(value, str) or not value.strip() or len(value) > maximum
            or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value)):
        return None
    return value


def _ids(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return list(dict.fromkeys(
        item for raw in value[:512] if (item := _id(raw)) is not None
    ))


def _nonnegative(value: Any) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not 0 <= value <= 1_000_000_000:
        return None
    return value


def _header_kind(value: Any) -> str | None:
    """Recognize only two reported default prefixes; never return raw headers."""
    if not isinstance(value, str) or len(value) > 512:
        return None
    normalized = value.lower()
    if normalized.startswith("artex-enrich/"):
        return "artex_enrich_default_header"
    if normalized.startswith("norma/"):
        return "norma_default_header"
    return None


def build_ai_assessment(incident: dict) -> dict:
    """Describe supported case-local behavior and the limits of attribution.

    The caller supplies a CounterChain get_incident result. Rule signals require
    a reviewed rule ID and event IDs independently present in the finding's
    evidence references or returned timeline. A partial citation is disclosed.
    No input text changes the fixed interpretation or authority boundary.
    """
    if not isinstance(incident, dict):
        incident = {}
    raw_findings = incident.get("findings")
    findings = raw_findings[:MAX_FINDINGS] if isinstance(raw_findings, list) else []
    raw_timeline = incident.get("timeline")
    timeline = raw_timeline[:MAX_TIMELINE_EVENTS] if isinstance(raw_timeline, list) else []
    timeline_by_id = {
        event_id: event for event in timeline
        if isinstance(event, dict) and (event_id := _id(event.get("event_id")))
    }

    signals = []
    cited_ids: set[str] = set()
    benign = []
    rapid_ids: list[str] = []
    progression_ids: list[str] = []
    progression_rules: list[str] = []
    for finding in findings:
        if not isinstance(finding, dict) or len(signals) >= MAX_SIGNALS:
            continue
        rule_id = finding.get("rule_id")
        if not isinstance(rule_id, str) or rule_id not in RULES:
            continue
        claimed_ids = _ids(finding.get("evidence_event_ids"))
        if not claimed_ids:
            continue
        evidence_rows = finding.get("evidence")
        evidence_ids = {
            event_id for row in evidence_rows[:512]
            if isinstance(row, dict) and (event_id := _id(row.get("event_id")))
        } if isinstance(evidence_rows, list) else set()
        supported_ids = [
            event_id for event_id in claimed_ids[:MAX_IDS_PER_SIGNAL]
            if event_id in evidence_ids or event_id in timeline_by_id
        ]
        if not supported_ids:
            continue
        complete = len(supported_ids) == len(claimed_ids)
        kind, title, alternative = RULES[rule_id]
        signal = {
            "rule_id": rule_id,
            "rule_version": _id(finding.get("rule_version"), maximum=64),
            "signal_kind": kind,
            "title": title,
            "status": "observed" if complete else "partial_evidence",
            "evidence_event_ids": supported_ids,
            "citation_status": "complete" if complete else "partial",
            "benign_alternative": alternative,
            "provenance_status": "source_supplied_unverified",
        }
        signals.append(signal)
        cited_ids.update(supported_ids)
        if alternative not in benign:
            benign.append(alternative)
        if complete and rule_id in RAPID_RULES:
            rapid_ids.extend(supported_ids)
        if complete and rule_id in PROGRESSION_RULES:
            progression_ids.extend(supported_ids)
            progression_rules.append(rule_id)

    header_markers = []
    published_name_hints = []
    for event in timeline:
        if not isinstance(event, dict):
            continue
        event_id = _id(event.get("event_id"))
        if event_id not in cited_ids:
            continue
        marker = _header_kind(event.get("user_agent"))
        if marker is not None and len(header_markers) < MAX_HEADER_MARKERS:
            header_markers.append({
                "marker": marker, "event_id": event_id,
                "status": "reported_default_header_unverified",
                "caveat": (
                    "This source-supplied header can be spoofed or changed; "
                    "it does not prove ARTEX or AI use."
                ),
            })
        if len(published_name_hints) >= MAX_NAME_HINTS:
            continue
        path = event.get("path")
        basename = path.split("?", 1)[0].rsplit("/", 1)[-1] if isinstance(path, str) else ""
        if event.get("event_type") == "web_request" and PROBE_NAME.fullmatch(basename):
            published_name_hints.append({
                "marker": "reported_artex_probe_filename_shape",
                "event_id": event_id,
                "observation": "cited_web_path_name_only_not_a_verified_file",
                "status": "mutable_source_supplied_hint",
                "source": GTIG_SOURCE,
            })
        actor = event.get("actor")
        if actor == "ArtexProbe" and len(published_name_hints) < MAX_NAME_HINTS:
            published_name_hints.append({
                "marker": "reported_artex_probe_account_name",
                "event_id": event_id,
                "observation": "cited_actor_name_only_not_account_creation_proof",
                "status": "mutable_source_supplied_hint",
                "source": GTIG_SOURCE,
            })

    coverage = incident.get("coverage")
    coverage = coverage if isinstance(coverage, dict) else {}
    coverage_status = coverage.get("status")
    if (not isinstance(coverage_status, str) or
            coverage_status not in {"healthy", "late", "missing", "degraded", "unknown"}):
        coverage_status = "unknown"
    gaps = []
    if coverage_status != "healthy":
        gaps.append("Collection completeness is not independently established.")
    feeds = coverage.get("expected_feeds")
    feeds = feeds[:50] if isinstance(feeds, list) else []
    if not feeds:
        gaps.append("No verified expected-feed coverage manifest is available.")
    for feed in feeds:
        if not isinstance(feed, dict) or feed.get("heartbeat_state") == "observed":
            continue
        feed_id = _id(feed.get("feed_id"), maximum=64)
        if feed_id is not None:
            gaps.append(f"Expected feed {feed_id} has no observed fresh heartbeat.")
    if incident.get("timeline_truncated") or incident.get("findings_truncated"):
        gaps.append("Returned case evidence is truncated; inspect cited source records.")
    if any(signal["citation_status"] == "partial" for signal in signals):
        gaps.append("At least one recognized finding has only partial returned citations.")

    lens = incident.get("artex_lens")
    lens = lens if isinstance(lens, dict) else {}
    lens_stages = lens.get("stages")
    lens_stages = lens_stages[:32] if isinstance(lens_stages, list) else []
    unknown_stages = [
        stage_id for stage in lens_stages
        if isinstance(stage, dict)
        and isinstance((stage_id := stage.get("stage_id")), str)
        and stage_id in STAGE_IDS
        and stage.get("status") == "unknown"
    ]
    tempo = incident.get("tempo")
    tempo = tempo if isinstance(tempo, dict) else {}
    burst = tempo.get("max_60_second_window")
    burst = burst if isinstance(burst, dict) else {}

    return {
        "schema_version": "1.0",
        "assessment_version": ASSESSMENT_VERSION,
        "title": "Case-local agentic activity assessment",
        "scope": "one_incident_only",
        "incident_id": _id(incident.get("incident_id")),
        "behavioral_class": (
            "multi_step_behavioral_lead" if progression_ids else
            "rapid_automation_compatible_lead" if rapid_ids else
            "other_behavioral_lead" if signals else "no_supported_signal"
        ),
        "rapid_behavior": {
            "status": "observed" if rapid_ids else "not_established",
            "evidence_event_ids": list(dict.fromkeys(rapid_ids))[:MAX_IDS_PER_SIGNAL],
            "note": "Speed is compatible with automation but does not identify an AI operator.",
        },
        "stage_progression": {
            "status": "observed_in_case" if progression_ids else "unknown",
            "rule_ids": list(dict.fromkeys(progression_rules)),
            "evidence_event_ids": list(dict.fromkeys(progression_ids))[:MAX_IDS_PER_SIGNAL],
            "note": (
                "These are source-supplied, rule-cited transitions within one case. "
                "A temporal join does not establish a single operator or malicious intent."
            ),
        },
        "signals": signals,
        "tool_associated_headers": header_markers,
        "published_name_hints": published_name_hints,
        "tempo_context": {
            "case_span_seconds": _nonnegative(tempo.get("case_span_seconds")),
            "busiest_60_second_window_count": _nonnegative(burst.get("event_count")),
            "basis": "cited_events_in_returned_timeline_only",
        },
        "unknown_stages": unknown_stages,
        "coverage_status": coverage_status,
        "coverage_gaps": gaps,
        "benign_alternatives": benign[:16],
        "attribution": {
            "ai_use": "unproven",
            "artex_use": "unproven",
            "reason": (
                "Victim-side web, identity, and cloud behavior plus a mutable HTTP "
                "header cannot identify the planning model or offensive framework."
            ),
            "requires_for_corroboration": [
                "Protected original source records and collector/query provenance",
                "Stable session, principal, and asset links across relevant feeds",
                "Authorized scanner, deployment, and administrator context",
                "Direct forensic tool artifacts with independently reviewed identity and custody",
            ],
        },
        "research_basis": list(SOURCE_URLS),
        "authority": "read_only_analyst_context_no_response_execution",
    }
