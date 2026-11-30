"""Compact, citation-preserving case context for an LLM tool call.

The full incident read is available for human drill-down. This projection
keeps a model's first case read small and preserves explicit truncation flags
and IDs needed for a subsequent case-bound evidence request.
"""

from __future__ import annotations

import json
from typing import Any


BRIEF_VERSION = "1.3"
MAX_BRIEF_BYTES = 32_768
MAX_FINDINGS = 12
MAX_IDS_PER_FINDING = 6
MAX_EVIDENCE_IDS = 50
MAX_ALTERNATIVES = 8
MAX_COVERAGE_GAPS = 8


def _strings(value: Any, limit: int, width: int = 256) -> list[str]:
    if not isinstance(value, list):
        return []
    return [
        item[:width] for item in value[:limit]
        if isinstance(item, str) and item.strip()
    ]


def build_model_case_brief(case: dict) -> dict:
    """Project one server-produced incident into bounded model context."""
    findings = case.get("findings")
    findings = findings if isinstance(findings, list) else []
    compact_findings = []
    all_ids: list[str] = []
    evidence_truncated = False
    for finding in findings[:MAX_FINDINGS]:
        if not isinstance(finding, dict):
            continue
        claimed = _strings(finding.get("evidence_event_ids"), MAX_EVIDENCE_IDS, 128)
        ids = list(dict.fromkeys(claimed))[:MAX_IDS_PER_FINDING]
        evidence_truncated |= len(claimed) > len(ids)
        compact_findings.append({
            "rule_id": finding.get("rule_id"),
            "rule_version": finding.get("rule_version"),
            "review_priority": finding.get("review_priority"),
            "evidence_event_ids": ids,
            "evidence_ids_truncated": len(claimed) > len(ids),
        })
        for event_id in ids:
            if event_id not in all_ids:
                all_ids.append(event_id)
    if len(all_ids) > MAX_EVIDENCE_IDS:
        all_ids = all_ids[:MAX_EVIDENCE_IDS]
        evidence_truncated = True
    assessment = case.get("ai_adversary_assessment")
    assessment = assessment if isinstance(assessment, dict) else {}
    attribution = assessment.get("attribution")
    attribution = attribution if isinstance(attribution, dict) else {}
    coverage = case.get("coverage")
    coverage = coverage if isinstance(coverage, dict) else {}
    entity = case.get("entity")
    entity = entity if isinstance(entity, dict) else {}
    source_entity = {
        str(key)[:64]: str(value)[:256]
        for key, value in list(entity.items())[:8]
    }
    brief = {
        "schema_version": BRIEF_VERSION,
        "incident_id": case.get("incident_id"),
        "security_domain": case.get("security_domain"),
        "status": case.get("status"),
        "active": case.get("active"),
        "review_priority": case.get("review_priority"),
        "first_seen": case.get("first_seen"),
        "last_seen": case.get("last_seen"),
        "source_entity_unverified": source_entity,
        "coverage_status": coverage.get("status", "unknown"),
        "coverage_gaps": _strings(assessment.get("coverage_gaps"), MAX_COVERAGE_GAPS),
        "findings": compact_findings,
        "findings_truncated": bool(case.get("findings_truncated")
                                   or len(findings) > MAX_FINDINGS),
        "evidence_event_ids": all_ids,
        "evidence_ids_truncated": evidence_truncated,
        "assessment": {
            "behavioral_class": assessment.get("behavioral_class", "unknown"),
            "rapid_behavior_status": (
                assessment.get("rapid_behavior", {}).get("status", "unknown")
                if isinstance(assessment.get("rapid_behavior"), dict) else "unknown"
            ),
            "stage_progression_status": (
                assessment.get("stage_progression", {}).get("status", "unknown")
                if isinstance(assessment.get("stage_progression"), dict) else "unknown"
            ),
            "ai_use": attribution.get("ai_use", "unproven"),
            "artex_use": attribution.get("artex_use", "unproven"),
            "benign_alternatives": _strings(
                assessment.get("benign_alternatives"), MAX_ALTERNATIVES
            ),
        },
        "next_read_tools": [
            "counterchain_get_behavior_forecast",
            "counterchain_get_intent_artifact_trace",
            "counterchain_get_expert_assessment",
            "counterchain_get_evidence", "counterchain_get_incident",
            "counterchain_get_attribution_dossier",
            "counterchain_get_rapid_guard",
        ],
        "interpretation": (
            "Source-supplied behavioral lead. Confirm cited audit records; "
            "AI, ARTEX, compromise, and intent remain unproven."
        ),
    }
    if len(json.dumps(brief, ensure_ascii=False).encode("utf-8")) > MAX_BRIEF_BYTES:
        # Valid source fields are already bounded, but fail closed if a future
        # schema change would exceed the model-context budget.
        raise ValueError("Model case brief exceeds bounded context budget")
    return brief
