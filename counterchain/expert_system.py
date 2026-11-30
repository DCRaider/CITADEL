"""Bounded, deterministic expert reasoning over one CounterChain case.

This is a defensive rule base, not an ARTEX runtime or a probabilistic model.
Its antecedents are existing detector rule IDs plus corroborated case citations.
All explanations and review questions are fixed local text. Event bodies,
headers, paths, source references, and KB text cannot become instructions or
change an inference. Neither behavior nor source-code similarity establishes
the offensive tool, operator, authorization, or malicious intent.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Any


EXPERT_VERSION = "2026-11-28.2"
SCHEMA_VERSION = "1.0"
MAX_RESULT_BYTES = 32_768
MAX_FINDINGS = 48
MAX_CLAIMED_IDS = 256
MAX_IDS_PER_CARD = 7
MAX_TOTAL_IDS = 50
OPAQUE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}\Z")


@dataclass(frozen=True)
class ExpertRule:
    hypothesis_id: str
    title: str
    antecedent_any: tuple[str, ...]
    source_claim_level: str
    rule_basis: str
    source_reference: str
    reason: str
    benign_alternative: str
    verification_questions: tuple[str, ...]
    defender_phase: str
    source_trace_limit: str
    phase_actions: tuple[str, str, str, str, str]


_PHASE_KEYS = ("observe", "protect", "detect", "respond", "recover")
_GENERAL_SOURCE_LIMIT = (
    "The pinned ARTEX planners and workers choose configurable tools and do "
    "not force this victim-side behavior. A matching rule cannot identify ARTEX."
)


EXPERT_RULES = (
    ExpertRule(
        "cloud_capability_privilege_secret_progression",
        "Cloud checks followed by a privilege change and secret read",
        ("CLOUD_CAPABILITY_PRIVILEGE_SECRET_SEQUENCE",),
        "reported_behavior", "intelligence_informed_local_hypothesis",
        "ARTEX_SOURCE_TRACE.md",
        "A fixed detector correlated allowlisted capability checks, a successful "
        "credential or privilege change, and a later successful secret-read "
        "operation for one actor, target, collector, and source index.",
        "An approved deployment or administrator can generate the same sequence.",
        (
            "Do protected cloud audit records confirm the actor, resource, operation, timestamps, and outcomes?",
            "Was the change approved, and did the data-plane record actually return a secret?",
        ),
        "detect",
        "Neither pinned ARTEX tree hard-codes this progression. The sequence is "
        "a defensive hypothesis from public reporting and local thresholds, "
        "not an ARTEX source-defined program or tool fingerprint.",
        (
            "Preserve the cited control and data-plane audit records.",
            "Review least privilege, change approval, and secret-store reach.",
            "Confirm exact actor/resource joins and ordered successful operations.",
            "Escalate a scoped proposal to an authorized operator; execute nothing here.",
            "Verify grants, derivative credentials, and affected secrets using independent records.",
        ),
    ),
    ExpertRule(
        "cloud_capability_probing",
        "Rapid cloud capability checks or test-object operations",
        ("FBI_CLOUD_CAPABILITY_SPREAD", "FBI_BLOB_TEST_WRITE_DELETE"),
        "reported_behavior", "local_threshold", "FBI IC3 FLASH-20261113-001",
        "Cited cloud validation or same-object test operations met a fixed "
        "local detector threshold.",
        "Deployment validation and authorized integration tests can probe capabilities.",
        (
            "Do original audit records preserve the same principal, target, and object ID?",
            "Was the operation part of an approved validation or deployment window?",
        ),
        "detect", _GENERAL_SOURCE_LIMIT,
        (
            "Preserve capability-check records and the approved change schedule.",
            "Constrain programmatic identities and cloud control-plane privileges.",
            "Review source mappings and exact same-object or actor joins.",
            "Refer any proposed restriction to an authorized operator.",
            "Confirm expected jobs and controls still work after any approved change.",
        ),
    ),
    ExpertRule(
        "adaptive_cloud_retry",
        "Cloud failure followed by a successful retry",
        ("MICROSOFT_CLOUD_API_VERSION_RETRY", "CLOUD_API_FAILURE_TO_SUCCESS"),
        "reported_behavior", "local_threshold", "Microsoft ARTEX reporting, November 2026",
        "A cited failure-to-success pattern met an exact action, actor, target, "
        "and time join in a fixed detector.",
        "An approved administrator or integration can correct a failed request.",
        (
            "Was the successful call authorized and bound to the same resource?",
            "Do provider records confirm the API version, status, and actual effect?",
        ),
        "detect", _GENERAL_SOURCE_LIMIT,
        (
            "Preserve both failure and success source records.",
            "Review API permissions and approved automation scope.",
            "Compare versions, outcomes, and stable resource identity.",
            "Ask an operator to review the affected principal before action.",
            "Confirm the request path is corrected and monitoring remains healthy.",
        ),
    ),
    ExpertRule(
        "api_record_enumeration",
        "Sequential API record requests",
        ("FBI_API_RECORD_SEQUENCE",),
        "reported_behavior", "local_threshold", "FBI IC3 FLASH-20261113-001",
        "A fixed rule found consecutive record-sequence values for one "
        "session, route, target, and source IP.",
        "Normal pagination or an approved export can enumerate the same records.",
        (
            "Did the API return protected records, or only failed requests?",
            "Does a trusted session and authorization record explain the sequence?",
        ),
        "detect",
        "The optional ARTEX api-recon skill does not force record enumeration "
        "on a victim; local mock traffic may never reach the target.",
        (
            "Preserve session, route, result, and record identifiers.",
            "Review account, token, session, and route-level rate controls.",
            "Distinguish returned records from attempts and normal pagination.",
            "Have an operator review scoped API access if records were exposed.",
            "Verify authorization and the affected record set from source data.",
        ),
    ),
    ExpertRule(
        "web_surface_mapping",
        "Rapid web path exploration",
        ("MSFT_WEB_PATH_4XX_BURST", "WEB_PATH_DIVERSITY"),
        "reported_behavior", "local_threshold", "Microsoft ARTEX defender guidance, November 2026",
        "Cited web requests met fixed path diversity or client-error "
        "thresholds within the detector window.",
        "An approved scanner, crawler, shared egress, or broken integration can match.",
        (
            "Do WAF and application logs identify a single session or authorized scan?",
            "Which requests reached sensitive routes, and what did they return?",
        ),
        "detect",
        "BaaRai can pace and rewrite proxied requests; neither a fixed "
        "cadence nor a default header is a reliable ARTEX identifier.",
        (
            "Preserve WAF paths, statuses, sessions, and source feed identity.",
            "Review route exposure and session or account rate limits.",
            "Compare the activity with approved scan windows and server responses.",
            "Ask an operator to scope any rate limit or access review.",
            "Verify exposed routes and monitoring after an approved control change.",
        ),
    ),
    ExpertRule(
        "identity_or_sensitive_action_sequence",
        "Identity activity and later sensitive action",
        ("RECON_AUTH_ACTION_SEQUENCE", "CLOUD_DENIAL_ACTION_SEQUENCE",
         "PRIVILEGE_CHANGE_THEN_DISCOVERY", "AUTH_ACCOUNT_SPREAD"),
        "local_rule", "local_behavior_rule", "CounterChain deterministic rule set",
        "A fixed detector cited identity attempts, a privilege change, or "
        "follow-on cloud access within its reviewed correlation boundary.",
        "Shared egress, shared roles, approved changes, or sanctioned tests can match.",
        (
            "Do protected identity records bind the events to the same person and session?",
            "Was the sensitive action approved, and what access resulted?",
        ),
        "detect", _GENERAL_SOURCE_LIMIT,
        (
            "Preserve original identity, session, change, and resource records.",
            "Review strong authentication and least-privilege controls.",
            "Validate identity joins instead of assuming one actor from an IP.",
            "Escalate only a scoped, human-reviewed response proposal.",
            "Verify derivative grants and sessions using independent records.",
        ),
    ),
    ExpertRule(
        "cloud_permission_denials",
        "Distinct cloud permission denials",
        ("CLOUD_API_DENIAL_SPREAD",),
        "local_rule", "local_behavior_rule", "CounterChain deterministic rule set",
        "A fixed rule found multiple denied cloud actions for a correlated "
        "actor and target.",
        "An authorized deployment can test permissions across operations.",
        (
            "Are denied operations mapped precisely to one principal and resource?",
            "Was the principal undergoing an approved deployment or policy check?",
        ),
        "detect", _GENERAL_SOURCE_LIMIT,
        (
            "Preserve denied operation and identity records.",
            "Review unnecessary permissions and policy-test processes.",
            "Confirm actor, target, action, and failure mapping in source audit.",
            "Request an operator review before changing a principal.",
            "Confirm authorized jobs continue after any policy correction.",
        ),
    ),
)

_KNOWN_RULE_IDS = frozenset(
    rule_id for rule in EXPERT_RULES for rule_id in rule.antecedent_any
)


def _opaque_id(value: Any) -> str | None:
    return value if isinstance(value, str) and OPAQUE_ID.fullmatch(value) else None


def _corroborated_facts(case: dict) -> tuple[dict[str, dict], bool, bool]:
    """Forward-chain only from known rule IDs with case-returned evidence IDs."""
    raw_findings = case.get("findings")
    findings = raw_findings if isinstance(raw_findings, list) else []
    raw_timeline = case.get("timeline")
    timeline = raw_timeline if isinstance(raw_timeline, list) else []
    timeline_ids = {
        event_id for row in timeline[:1000]
        if isinstance(row, dict)
        and (event_id := _opaque_id(row.get("event_id"))) is not None
    }
    truncated = bool(
        case.get("findings_truncated") or case.get("timeline_truncated")
        or len(findings) > MAX_FINDINGS or len(timeline) > 1000
    )
    citations_omitted = False
    facts: dict[str, dict] = {}
    for finding in findings[:MAX_FINDINGS]:
        if not isinstance(finding, dict):
            continue
        rule_id = finding.get("rule_id")
        if not isinstance(rule_id, str) or rule_id not in _KNOWN_RULE_IDS:
            continue
        claimed = finding.get("evidence_event_ids")
        claimed = claimed if isinstance(claimed, list) else []
        evidence = finding.get("evidence")
        evidence = evidence if isinstance(evidence, list) else []
        evidence_ids = {
            event_id for row in evidence[:MAX_CLAIMED_IDS]
            if isinstance(row, dict)
            and (event_id := _opaque_id(row.get("event_id"))) is not None
        }
        validated: list[str] = []
        validated_seen: set[str] = set()
        validated_count = 0
        for raw in claimed[:MAX_CLAIMED_IDS]:
            event_id = _opaque_id(raw)
            if (event_id is not None
                    and (event_id in evidence_ids or event_id in timeline_ids)
                    and event_id not in validated_seen):
                validated_seen.add(event_id)
                validated_count += 1
                if len(validated) < MAX_IDS_PER_CARD:
                    validated.append(event_id)
        if not validated_count:
            citations_omitted |= bool(claimed)
            continue
        partial = (
            len(claimed) > MAX_CLAIMED_IDS or len(evidence) > MAX_CLAIMED_IDS
            or validated_count != len(claimed) or bool(finding.get("evidence_truncated"))
            or bool(case.get("findings_truncated"))
            or bool(case.get("timeline_truncated"))
        )
        citations_omitted |= partial
        output_limited = validated_count > len(validated)
        previous = facts.get(rule_id)
        if previous is None:
            facts[rule_id] = {
                "ids": validated, "partial": partial,
                "output_limited": output_limited,
            }
        else:
            for event_id in validated:
                if event_id not in previous["ids"]:
                    if len(previous["ids"]) < MAX_IDS_PER_CARD:
                        previous["ids"].append(event_id)
                    else:
                        output_limited = True
            previous["partial"] = previous["partial"] or partial
            previous["output_limited"] = previous["output_limited"] or output_limited
    return facts, truncated, citations_omitted


def build_expert_assessment(case: dict) -> dict:
    """Infer bounded analyst leads; never infer ARTEX, AI use, or intent."""
    case = case if isinstance(case, dict) else {}
    facts, input_truncated, citations_omitted = _corroborated_facts(case)
    cards: list[dict] = []
    all_ids: list[str] = []
    evidence_output_truncated = False
    for rule in EXPERT_RULES:
        matched = [rule_id for rule_id in rule.antecedent_any if rule_id in facts]
        if not matched:
            continue
        candidate_ids = list(dict.fromkeys(
            event_id for rule_id in matched for event_id in facts[rule_id]["ids"]
        ))
        # Reserve one citation from every matched rule before filling the
        # compact witness. A dense first rule must not hide all evidence for
        # a second rule named on the same card.
        ids: list[str] = []
        for rule_id in matched:
            representative = next((event_id for event_id in facts[rule_id]["ids"]
                                   if event_id not in ids), None)
            if representative is not None:
                ids.append(representative)
        for event_id in candidate_ids:
            if len(ids) >= MAX_IDS_PER_CARD:
                break
            if event_id not in ids:
                ids.append(event_id)
        partial = any(facts[rule_id]["partial"] for rule_id in matched)
        output_limited = (len(candidate_ids) > len(ids)
                          or any(facts[rule_id]["output_limited"] for rule_id in matched))
        evidence_output_truncated |= output_limited
        card = {
            "hypothesis_id": rule.hypothesis_id,
            "status": "partial_evidence" if partial or output_limited else "supported_behavior",
            "title": rule.title,
            "source_rule_ids": matched,
            "evidence_event_ids": ids,
            "evidence_truncated": partial or output_limited,
            "reason": rule.reason,
            "benign_alternative": rule.benign_alternative,
            "verification_questions": list(rule.verification_questions),
            "defender_phase": rule.defender_phase,
            "phase_actions": dict(zip(_PHASE_KEYS, rule.phase_actions)),
            "source_claim_level": rule.source_claim_level,
            "rule_basis": rule.rule_basis,
            "source_reference": rule.source_reference,
            "source_trace_limit": rule.source_trace_limit,
            "provenance_status": "source_supplied_unverified",
            "authorization_status": "unknown",
        }
        cards.append(card)
        all_ids.extend(ids)
    all_ids = list(dict.fromkeys(all_ids))
    if len(all_ids) > MAX_TOTAL_IDS:
        all_ids = all_ids[:MAX_TOTAL_IDS]
        input_truncated = True
        evidence_output_truncated = True
    coverage = case.get("coverage")
    coverage = coverage if isinstance(coverage, dict) else {}
    coverage_status = coverage.get("status")
    if not isinstance(coverage_status, str) or coverage_status not in {
        "healthy", "late", "missing", "degraded", "unknown"
    }:
        coverage_status = "unknown"
    result = {
        "schema_version": SCHEMA_VERSION,
        "expert_version": EXPERT_VERSION,
        "case_id": _opaque_id(case.get("incident_id")),
        "security_domain": _opaque_id(case.get("security_domain")),
        "engine": "fixed_forward_chaining_rules",
        "inference_cards": cards,
        "cited_event_ids": all_ids,
        "decision_state": "analyst_review_required" if cards else "insufficient_cited_evidence",
        "input_truncated": input_truncated,
        "citations_omitted": citations_omitted,
        "evidence_output_truncated": evidence_output_truncated,
        "coverage_status": coverage_status,
        "competing_explanation_policy": (
            "Behavior findings and an authorized workflow can have identical "
            "event bytes. Authorization requires independently reviewed "
            "change, identity, and source records; a case label is not evidence."
        ),
        "unknowns": [
            "Original source-record authenticity and collection completeness",
            "Whether the actions were authorized or malicious",
            "Whether an AI model or any ARTEX build caused the observed behavior",
            "Whether a successful read returned secret contents or enabled exfiltration",
        ],
        "source_knowledge": {
            "reference": "ARTEX_SOURCE_TRACE.md",
            "historical_pin": "e6ec56999175509551a1e43a3ee3b053d0941bd9",
            "historical_tree": "bcee5171ddb6ce4d8daacbd13b6b36d5f7601b2b",
            "historical_tracked_files": 600,
            "baarai_pin": "22ae88afabf66e47e73644a0528d8b427c4c80b8",
            "baarai_tree": "031da25bbe4cfff3e371e20a31f066269c78eaa2",
            "baarai_tracked_files": 1014,
            "source_identity_status": "pinned_snapshot_bytes_verified_original_author_unproven",
            "provenance_limit": "Both pinned commits are unsigned; copied bytes do not authenticate the withdrawn original or certify safety.",
            "planner_worker_tools": {
                "claim_level": "source_implemented",
                "limit": "Tool visibility and task execution are configurable; a task need not emit target traffic.",
            },
            "historical_enrichment_probe": {
                "claim_level": "source_implemented",
                "reachability_claim_level": "production_call_site_not_found",
                "limit": "The historical header is not a required or identifying victim-side marker; BaaRai lacks the same explicit header assignment.",
            },
            "cloud_progression": {
                "claim_level": "reported_behavior",
                "rule_basis": "local_hypothesis",
                "limit": "Neither pinned tree hard-codes the capability-to-secret-read sequence.",
            },
        },
        "attribution": {
            "ai_use": "unproven",
            "original_artex": "unproven",
            "baarai_fork": "unproven",
            "malicious_intent": "unproven",
        },
        "authority_boundary": (
            "Read-only analyst guidance. An authorized operator must verify "
            "source records and approve any response; this result executes nothing."
        ),
    }
    if len(json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > MAX_RESULT_BYTES:
        raise ValueError("Expert assessment exceeds bounded result budget")
    return result
