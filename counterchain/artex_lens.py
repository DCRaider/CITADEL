"""Read-only ARTEX Mirror adversary workflow lens for a CounterChain incident.

This lens maps existing, cited detector findings to publicly reported workflow
stages. It never identifies the framework, infers intent, or executes an action.
All advice is fixed text. Unavailable stages remain unknown.
"""

from __future__ import annotations

import math
from typing import Any


MAX_FINDINGS = 256
MAX_TIMELINE = 1_000
MAX_IDS_PER_STAGE = 24
MAX_ID_LENGTH = 128
LENS_PROFILE_VERSION = "0.4.1"

RESEARCH_BASIS = (
    "https://www.ic3.gov/CSA/2026/261113.pdf",
    "https://www.microsoft.com/en-us/security/blog/2026/11/05/"
    "threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets/",
    "https://www.microsoft.com/en-us/security/blog/2026/11/25/"
    "what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/",
    "https://cloud.google.com/blog/topics/threat-intelligence/"
    "artex-and-friends-enter-agentic-offensive-frameworks",
)

PRIVILEGE_ACTIONS = frozenset({
    "CreateAccessKey", "UpdateAssumeRolePolicy", "PutRolePolicy",
    "AttachRolePolicy", "AddUserToGroup", "Add app role assignment to service principal",
    "Add member to role", "Add application password", "Add service principal credentials",
})
SECRET_READ_ACTIONS = frozenset({
    "GetSecretValue", "GetParameter", "GetSecret", "GetKey",
})
SENSITIVE_ACCESS_ACTIONS = SECRET_READ_ACTIONS | frozenset({
    "export-user-directory", "ExportUserDirectory", "ExportData",
    "DownloadData", "GetObject",
})

STAGES = (
    {
        "stage_id": "rapid_recon", "title": "Rapid surface or record enumeration",
        "required_feeds": ("web_request", "api_request"),
        "observe": "Review cited request times, routes, session keys, and asset ownership.",
        "protect": "Restrict unnecessary exposure and apply endpoint, session, and account rate limits.",
        "detect": "Compare path diversity or consecutive record lookups with authorized scans and workflows.",
        "respond": "Ask an authorized operator to review scoped endpoint protection.",
        "recover": "Verify the exposed route or control gap is fixed and monitoring continues.",
        "caveat": "Rapid browsing or sequential record access can occur during authorized testing or business workflows.",
    },
    {
        "stage_id": "adaptive_retries", "title": "Cloud capability probing and rapid retries",
        "required_feeds": ("cloud_api", "cloud_capability_check"),
        "observe": "Inspect denied, validation, and test write/delete calls for the same principal and resource.",
        "protect": "Constrain programmatic identities and cloud control-plane access.",
        "detect": "Correlate diverse denials, capability checks, or quick failure-to-success sequences.",
        "respond": "Have an authorized operator assess the principal and affected resource.",
        "recover": "Verify the permission path is corrected and renewed probing is absent.",
        "caveat": "The observed pattern does not prove model adaptation or malicious intent; an administrator may correct a request.",
    },
    {
        "stage_id": "identity_use", "title": "Identity use after reconnaissance",
        "required_feeds": ("web_request", "auth"),
        "observe": "Check the cited successful sign-in and its session context.",
        "protect": "Require strong authentication and narrow session privileges.",
        "detect": "Link the sign-in to earlier reconnaissance with validated identity keys.",
        "respond": "Ask an authorized operator to review the affected account and session.",
        "recover": "Verify unauthorized sessions and derivative access are removed.",
        "caveat": "An IP-and-target join does not prove the same person or a lateral pivot.",
    },
    {
        "stage_id": "privilege_or_credential_change",
        "title": "Privilege or credential change",
        "required_feeds": ("sensitive_action", "cloud_api"),
        "observe": "Review the cited change, actor, approval, and resulting grants.",
        "protect": "Use least privilege, short-lived credentials, and guarded admin paths.",
        "detect": "Correlate new grants or credentials with follow-on resource discovery.",
        "respond": "Have an authorized operator review and remove unapproved changes.",
        "recover": "Verify original and derivative credentials or grants are gone.",
        "caveat": "A legitimate approved change can match this pattern.",
    },
    {
        "stage_id": "sensitive_access", "title": "Sensitive data or secret access",
        "required_feeds": ("sensitive_action", "cloud_api"),
        "observe": "Inspect cited data, secret, or application-audit events.",
        "protect": "Limit data and secret-store reach; collect data-plane audit events.",
        "detect": "Correlate sensitive actions with the earlier case sequence.",
        "respond": "Ask an authorized operator to scope affected access and data.",
        "recover": "Rotate exposed material and verify affected data or artifacts.",
        "caveat": "An access or export event does not by itself establish data theft; action names require source-specific mapping.",
    },
    {
        "stage_id": "vendor_cross_tenant", "title": "Vendor or cross-tenant pivot",
        "required_feeds": ("service_principal_sign_in", "graph_activity", "directory_audit"),
        "observe": "Inventory vendor application identities and downstream tenant access.",
        "protect": "Scope vendor permissions and require a reviewed restoration path.",
        "detect": "Join application sign-ins, Graph requests, and directory changes.",
        "respond": "Have an authorized operator review affected app connections.",
        "recover": "Verify vendor rotation, removed grants, and restored service.",
        "caveat": "The current normalized schema cannot establish a cross-tenant link.",
    },
    {
        "stage_id": "artifact_integrity", "title": "Software artifact integrity",
        "required_feeds": ("storage_write_audit", "artifact_manifest"),
        "observe": "Inspect distribution writes and signed artifact inventories.",
        "protect": "Restrict release-bucket writes and require artifact integrity checks.",
        "detect": "Compare delivery manifests and packages with approved versions.",
        "respond": "Have an authorized operator review the distribution path.",
        "recover": "Restore known-good artifacts and verify delivery checksums.",
        "caveat": "The current normalized schema lacks artifact integrity evidence.",
    },
)


def _id(value: Any) -> str | None:
    """Return only bounded source event IDs, never log bodies or action text."""
    if isinstance(value, str) and 0 < len(value) <= MAX_ID_LENGTH:
        return value
    return None


def _ids(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for value in value[:512] if (item := _id(value)) is not None]


def _metric(value: Any) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        finite = math.isfinite(value)
    except OverflowError:
        return None
    if not finite or value < 0 or value > 1_000_000_000_000:
        return None
    return value


def build_artex_lens(incident: dict) -> dict:
    """Map cited incident evidence to seven defensive ARTEX-like stages.

    The input is the complete get_incident payload. Only reviewed detector rule
    IDs and cited event IDs can mark a stage observed. Stage advice and caveats
    are constant strings. The input is not mutated.
    """
    if not isinstance(incident, dict):
        incident = {}
    raw_findings = incident.get("findings")
    findings = raw_findings[:MAX_FINDINGS] if isinstance(raw_findings, list) else []
    raw_timeline = incident.get("timeline")
    timeline = raw_timeline[:MAX_TIMELINE] if isinstance(raw_timeline, list) else []
    by_id = {}
    for event in timeline:
        if isinstance(event, dict) and (event_id := _id(event.get("event_id"))):
            by_id[event_id] = event

    stage_ids: dict[str, list[str]] = {stage["stage_id"]: [] for stage in STAGES}

    def add(stage_id: str, event_ids: list[str]) -> None:
        stage_ids[stage_id].extend(event_ids)

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        rule_id = finding.get("rule_id")
        ids = _ids(finding.get("evidence_event_ids"))
        if not ids:
            continue
        if rule_id in {"WEB_PATH_DIVERSITY", "MSFT_WEB_PATH_4XX_BURST"}:
            add("rapid_recon", ids)
        elif rule_id == "FBI_API_RECORD_SEQUENCE":
            add("rapid_recon", ids)
        elif rule_id in {"FBI_CLOUD_CAPABILITY_SPREAD", "FBI_BLOB_TEST_WRITE_DELETE",
                         "MICROSOFT_CLOUD_API_VERSION_RETRY"}:
            add("adaptive_retries", ids)
        elif rule_id == "RECON_AUTH_ACTION_SEQUENCE" and len(ids) >= 3:
            add("rapid_recon", ids[:-2])
            # This reviewed detector guarantees success and a sensitive action.
            add("identity_use", [ids[-2]])
            action = by_id.get(ids[-1], {})
            if (action.get("event_type") == "sensitive_action" and
                    action.get("outcome") == "success" and
                    action.get("action") in SENSITIVE_ACCESS_ACTIONS):
                add("sensitive_access", [ids[-1]])
        elif rule_id == "CLOUD_API_DENIAL_SPREAD":
            add("adaptive_retries", ids)
        elif rule_id == "CLOUD_DENIAL_ACTION_SEQUENCE" and len(ids) >= 2:
            add("adaptive_retries", ids[:-1])
            action = by_id.get(ids[-1], {})
            if (action.get("event_type") == "sensitive_action" and
                    action.get("outcome") == "success" and
                    action.get("action") in PRIVILEGE_ACTIONS):
                add("privilege_or_credential_change", [ids[-1]])
            if (action.get("event_type") == "sensitive_action" and
                    action.get("outcome") == "success" and
                    action.get("action") in SENSITIVE_ACCESS_ACTIONS):
                add("sensitive_access", [ids[-1]])
        elif rule_id == "CLOUD_API_FAILURE_TO_SUCCESS" and len(ids) >= 4:
            add("adaptive_retries", ids)
        elif rule_id == "PRIVILEGE_CHANGE_THEN_DISCOVERY" and len(ids) >= 2:
            add("privilege_or_credential_change", [ids[0]])
            read = by_id.get(ids[1], {})
            if (read.get("event_type") == "cloud_api" and
                    read.get("outcome") == "success" and
                    read.get("action") in SECRET_READ_ACTIONS):
                add("sensitive_access", [ids[1]])
        elif (rule_id == "CLOUD_CAPABILITY_PRIVILEGE_SECRET_SEQUENCE"
              and len(ids) >= 6):
            add("adaptive_retries", ids[:-2])
            change = by_id.get(ids[-2], {})
            if (change.get("event_type") == "sensitive_action" and
                    change.get("outcome") == "success" and
                    change.get("action") in PRIVILEGE_ACTIONS):
                add("privilege_or_credential_change", [ids[-2]])
            read = by_id.get(ids[-1], {})
            if (read.get("event_type") == "cloud_api" and
                    read.get("outcome") == "success" and
                    read.get("action") in SECRET_READ_ACTIONS):
                add("sensitive_access", [ids[-1]])

    truncated_input = bool(incident.get("findings_truncated") or
                           incident.get("timeline_truncated") or
                           (isinstance(raw_findings, list) and len(raw_findings) > MAX_FINDINGS) or
                           (isinstance(raw_timeline, list) and len(raw_timeline) > MAX_TIMELINE))
    stages = []
    for definition in STAGES:
        stage_id = definition["stage_id"]
        unique_ids = list(dict.fromkeys(stage_ids[stage_id]))
        observed = bool(unique_ids)
        stages.append({
            **definition,
            "status": "observed" if observed else "unknown",
            "evidence_event_ids": unique_ids[:MAX_IDS_PER_STAGE],
            "evidence_truncated": truncated_input or len(unique_ids) > MAX_IDS_PER_STAGE,
            "required_feeds": list(definition["required_feeds"]),
            "caveat": definition["caveat"] + (
                " Returned case evidence is truncated; inspect source records."
                if truncated_input or len(unique_ids) > MAX_IDS_PER_STAGE else ""
            ),
        })

    coverage = incident.get("coverage")
    coverage = coverage if isinstance(coverage, dict) else {}
    raw_status = coverage.get("status")
    coverage_status = raw_status if isinstance(raw_status, str) and raw_status in {
        "healthy", "late", "missing", "degraded", "unknown"
    } else "unknown"
    feeds = coverage.get("expected_feeds")
    feeds = feeds[:128] if isinstance(feeds, list) else []
    feed_gap = any(isinstance(feed, dict) and
                   feed.get("heartbeat_state") != "observed" for feed in feeds)
    coverage_note = (
        "One or more expected feeds have stale or unknown heartbeat; an unknown stage cannot be ruled out."
        if feed_gap else
        "Feed heartbeats and supplied event counts do not prove collection completeness; an unknown stage cannot be ruled out."
    )

    raw_tempo = incident.get("tempo")
    raw_tempo = raw_tempo if isinstance(raw_tempo, dict) else {}
    window = raw_tempo.get("max_60_second_window")
    window_count = _metric(window.get("event_count")) if isinstance(window, dict) else None
    tempo = {
        "case_span_seconds": _metric(raw_tempo.get("case_span_seconds")),
        "max_60_second_window_count": int(window_count) if window_count is not None else None,
        "note": "Timing is from cited case events only; speed does not establish AI use or malicious intent.",
    }

    return {
        "schema_version": "0.1",
        "profile_id": "artex-fbi-advisory-defensive-workflow",
        "profile_version": LENS_PROFILE_VERSION,
        "research_reviewed_on": "2026-11-28",
        "title": "ARTEX Mirror: FBI advisory-informed defensive workflow lens",
        "attribution": "unproven",
        "research_basis": list(RESEARCH_BASIS),
        "coverage_status": coverage_status,
        "coverage_note": coverage_note,
        "tempo": tempo,
        "stages": stages,
    }
