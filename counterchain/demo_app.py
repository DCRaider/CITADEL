#!/usr/bin/env python3
"""Local CounterChain demo and optional offline field-capture comparison.

This app does not connect to Splunk, Ollama, cloud APIs, or response systems.
Approval and recovery controls update only its local demo SQLite database.
Field captures are checked and replayed into separate temporary stores.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
from queue import Empty, Queue
import re
import sys
from threading import Thread
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
from typing import Any


WORK_ROOT = Path(__file__).resolve().parents[1]
if str(WORK_ROOT) not in sys.path:
    sys.path.insert(0, str(WORK_ROOT))

from counterchain.core import CounterChain, CounterChainError  # noqa: E402
from counterchain.lab_store import LabStore, LabStoreError  # noqa: E402
from counterchain.rapid_guard import RapidGuardStore, RapidGuardError  # noqa: E402
from counterchain.advisory_profile import get_artex_profile  # noqa: E402
from counterchain.artex_attribution import (  # noqa: E402
    AttributionDossierStore, AttributionError,
)
from counterchain.artex_defensive_twin import (  # noqa: E402
    TwinScenarioError, execute_scenario, load_scenario,
)
from counterchain.real_incidents import get_casebook  # noqa: E402


DEMO_EVENTS = Path(__file__).with_name("demo_events.jsonl")
BENIGN_EVENTS = Path(__file__).with_name("demo_benign_events.jsonl")
FBI_EVENTS = Path(__file__).with_name("demo_fbi_events.jsonl")
MICROSOFT_EVENTS = Path(__file__).with_name("demo_microsoft_events.jsonl")
MICROSOFT_WEB_EVENTS = Path(__file__).with_name("demo_microsoft_web_events.jsonl")
LAB_RUN = Path(__file__).with_name("demo_lab_run.json")
IDENTITY_FIXTURE = Path(__file__).with_name("demo_attribution.json")
DEFAULT_DB = Path(__file__).resolve().parent / "data" / "demo.sqlite"
CHECK_LABELS = {
    "response_completed": "Response action completed",
    "no_continued_abuse": "No continued abuse observed",
    "access_validated": "Access and credentials validated",
    "coverage_validated": "Monitoring coverage validated",
    "owner_signoff": "System owner sign-off",
}
POSTURE_SCENARIO = (
    ("P-DEMO-01", "Portal API rate limit", "Gap in synthetic posture record",
     "Rate limit the authenticated account, API token, and session, in addition to source IP."),
    ("P-DEMO-02", "Privileged identity controls", "Review in synthetic posture record",
     "Confirm MFA and least-privilege scope for identities that can change cloud credentials."),
    ("P-DEMO-03", "Sensitive action logging", "Present in synthetic telemetry",
     "Retain the original credential and role-change events for investigation."),
)
DEMO_FEEDS = [
    {"feed_id": "demo-splunk-web", "source_name": "Synthetic Splunk WAF",
     "event_type": "web_request", "expected_interval_seconds": 300},
    {"feed_id": "demo-cloud-audit", "source_name": "Synthetic cloud audit",
     "event_type": "cloud_api", "expected_interval_seconds": 300},
]
DEFENDER_PROCESS = (
    ("Observe", "demo_events.jsonl and synthetic feed manifest/heartbeats",
     "timestamped event timeline and explicit coverage gaps"),
    ("Protect", "synthetic posture cards and protective action card",
     "control review for rate limits, MFA, least privilege, and logging"),
    ("Detect", "correlated findings, cited event IDs, and tempo metrics",
     "an analyst lead with chronology, source references, and caveats"),
    ("Respond", "scoped response card and operator decision record",
     "approval handoff or rejection; no containment executed"),
    ("Recover", "decision plus five operator check records and evidence refs",
     "blocked state or recovery_attested, never independent proof"),
)
GUIDED_PHASES = ("Observe", "Protect", "Detect", "Respond", "Recover")
GUIDED_STAGE_NOTES = {
    "Observe": (
        "Confirm cited event IDs, source references, and feed coverage before drawing a conclusion.",
        "counterchain_get_case_brief · counterchain_get_coverage",
        "Missing or quiet feeds cannot establish that activity stopped.",
    ),
    "Protect": (
        "Compare the proposed controls with approved posture and asset records.",
        "counterchain_get_defense_playbook · counterchain_get_incident",
        "The synthetic posture cards are not a finding about a real mission asset.",
    ),
    "Detect": (
        "Compare rule witnesses, expert hypotheses, and authorized automation.",
        "counterchain_get_expert_assessment · counterchain_get_evidence",
        "Fast activity does not prove AI, ARTEX, compromise, or malicious intent.",
    ),
    "Respond": (
        "Review the scoped action card and hand a proposal to an authorized operator.",
        "counterchain_get_incident · counterchain_get_defense_playbook",
        "The model cannot approve or execute containment; this GUI records a local simulation.",
    ),
    "Recover": (
        "Record five distinct verification checks and independent source evidence.",
        "counterchain_get_incident · counterchain_get_coverage",
        "A separate verifier must attest recovery; quiet logs alone are insufficient.",
    ),
}


def _json(value: object) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True)


def _entity(incident: dict[str, Any]) -> str:
    entity = incident.get("entity", "")
    return _json(entity) if isinstance(entity, (dict, list)) else str(entity)


def _entity_short(entity: object) -> str:
    if isinstance(entity, dict):
        origin = entity.get("actor") or entity.get("source_ip") or "unknown"
        target = entity.get("target") or "unknown"
        return f"{origin} → {target}"
    return str(entity)


def _citation_preview(values: object, limit: int = 6, *,
                      remainder_location: str = "case record") -> str:
    """Keep the GUI readable; the case read API retains every citation."""
    if not isinstance(values, list):
        return "none"
    preview = ", ".join(map(str, values[:limit])) or "none"
    remainder = len(values) - limit
    return (f"{preview} (+{remainder} more in {remainder_location})"
            if remainder > 0 else preview)


def _display_text(value: object, width: int = 500) -> str:
    """Bound one expert-system display field and flatten control characters."""
    if not isinstance(value, str):
        return "unknown"
    flattened = "".join(char if char.isprintable() else " " for char in value)
    return flattened if len(flattened) <= width else flattened[:width] + "… [truncated]"


def real_casebook_text(summary: object, detail: object = None) -> str:
    """Render published incident facts without treating them as raw sensor data."""
    lines = [
        "REAL INCIDENT CASEBOOK  ·  PUBLIC EVIDENCE",
        "Published and cited incident observations; no ARTEX runtime or target contact.",
        "These reports are not imported into the synthetic case database or field-parity scorer.",
        "Real ARTEX adversary parity: NOT ESTABLISHED.",
        "",
    ]
    if not isinstance(summary, dict):
        return "\n".join(lines + ["The bundled casebook is unavailable."])
    cases = summary.get("cases")
    cases = cases if isinstance(cases, list) else []
    lines.append(f"Available published cases: {len(cases)}")
    for case in cases[:8]:
        if isinstance(case, dict):
            lines.append(
                f"  {_display_text(case.get('case_id'), 80)}  ·  "
                f"{_display_text(case.get('title'), 180)}"
            )
    if not isinstance(detail, dict) or not isinstance(detail.get("case"), dict):
        lines += ["", "Select a case below to inspect its cited observations and limits."]
        return "\n".join(lines)
    case = detail["case"]
    attribution = case.get("attribution")
    attribution = attribution if isinstance(attribution, dict) else {}
    lines += [
        "",
        "=" * 72,
        f"Case: {_display_text(case.get('title'), 180)}",
        f"Case ID: {_display_text(case.get('case_id'), 80)}",
        f"ARTEX assessment: {_display_text(attribution.get('assessment'), 150)}",
        f"Attribution basis: {_display_text(attribution.get('evidence'), 600)}",
        f"Attribution limit: {_display_text(attribution.get('limit'), 600)}",
        f"Direct field replay eligible: {case.get('direct_replay_eligible') is True}",
        "",
        "Published observations:",
    ]
    observations = case.get("observations")
    observations = observations if isinstance(observations, list) else []
    for row in observations[:24]:
        if not isinstance(row, dict):
            continue
        lines += [
            f"  {_display_text(row.get('observation_id'), 80)} " 
            f"[{_display_text(row.get('evidence_kind'), 80)}]",
            f"    {_display_text(row.get('statement'), 650)}",
            f"    Source: {_display_text(row.get('source_url'), 350)}",
        ]
    if len(observations) > 24:
        lines.append(f"  +{len(observations) - 24} more observations in the casebook API")
    sources = case.get("sources")
    sources = sources if isinstance(sources, list) else []
    lines += ["", "Source records:"]
    for item in sources[:8]:
        if isinstance(item, dict):
            lines += [
                f"  {_display_text(item.get('publisher'), 100)} · "
                f"{_display_text(item.get('title'), 160)}",
                f"    {_display_text(item.get('url'), 350)}",
            ]
    gaps = case.get("gaps")
    gaps = gaps if isinstance(gaps, list) else []
    if gaps:
        lines += ["", "Evidence gaps:"]
        lines.extend(f"  • {_display_text(gap, 450)}" for gap in gaps[:12])
    lines += [
        "",
        "Use this case to ask what the defender should observe and verify.",
        "No report excerpt alone establishes detection recall, field latency, or AI autonomy.",
    ]
    return "\n".join(lines)


def guided_stage_note(phase: str) -> str:
    """One bounded operator/LLM briefing for the selected defensive phase."""
    if phase not in GUIDED_STAGE_NOTES:
        raise ValueError("Unsupported guided phase")
    task, reads, gate = GUIDED_STAGE_NOTES[phase]
    return (
        f"{phase.upper()}  ·  {task}\n"
        f"LLM reads: {reads}\n"
        f"Decision boundary: {gate}"
    )


def mission_brief_text(incident: dict[str, Any], coverage: object,
                       expert: object = None) -> str:
    """Condense the case into a cited, explicitly unverified demo handoff."""
    assessment = incident.get("ai_adversary_assessment") or {}
    attribution = assessment.get("attribution") or {}
    findings = [row for row in incident.get("findings", [])
                if isinstance(row, dict)]
    lines = [
        "CYBERSENTINEL  ·  GUIDED ARTEX DEFENSIVE MISSION",
        "Synthetic local exercise. No ARTEX runtime, target access, or live response.",
        "",
        f"Case: {incident.get('incident_id', '?')}",
        f"Entity: {_entity_short(incident.get('entity', '?'))}",
        f"Priority / status: {incident.get('review_priority', '?')} / "
        f"{incident.get('status', '?')}",
        f"Behavior findings: {len(findings)}",
        f"AI use: {attribution.get('ai_use', 'unproven')}; "
        f"ARTEX use: {attribution.get('artex_use', 'unproven')}",
        "",
        "Cited defender leads (source supplied, not independently authenticated):",
    ]
    if not findings:
        lines.append("  None on this case; review the coverage state before interpreting absence.")
    for finding in findings[:8]:
        lines.append(
            f"  {finding.get('rule_id', '?')}: "
            f"{_citation_preview(finding.get('evidence_event_ids', []), 4)}"
        )
        for evidence in (finding.get("evidence") or [])[:1]:
            if isinstance(evidence, dict):
                lines.append(
                    f"    {evidence.get('source', '?')}/"
                    f"{evidence.get('source_index', '?')}/"
                    f"{evidence.get('source_type', '?')}  "
                    f"raw_ref={evidence.get('raw_ref', '?')}"
                )
    if len(findings) > 8:
        lines.append(f"  +{len(findings) - 8} more findings in the case record")
    if isinstance(coverage, dict):
        lines += [
            "",
            f"Feed coverage: {coverage.get('status', 'unknown')}",
            "Coverage is source supplied; validate original feed health and completeness.",
        ]
    if isinstance(expert, dict):
        cards = expert.get("inference_cards")
        cards = cards if isinstance(cards, list) else []
        lines += ["", "Expert-system hypotheses (bounded, deterministic; not attribution):"]
        for card in cards[:4]:
            if not isinstance(card, dict):
                continue
            lines += [
                f"  {_display_text(card.get('hypothesis_id'))} "
                f"[{_display_text(card.get('status'))}]: "
                f"{_display_text(card.get('title'))}",
                f"    Evidence: {_citation_preview(card.get('evidence_event_ids', []), 4)}",
                f"    Benign alternative: {_display_text(card.get('benign_alternative'))}",
            ]
        if len(cards) > 4:
            lines.append(f"  +{len(cards) - 4} more cards in the Expert System tab")
        if expert.get("citations_omitted") or expert.get("evidence_output_truncated"):
            lines.append(
                "  Some citations were omitted or shortened; open the full case and original records."
            )
        lines.append(
            "Source review and case telemetry cannot authenticate an ARTEX build or operator."
        )
    lines += ["", "Walkthrough: Observe → Protect → Detect → Respond → Recover"]
    for number, phase in enumerate(GUIDED_PHASES, 1):
        lines += [f"{number}. {guided_stage_note(phase)}", ""]
    lines += [
        "The LLM has read-only case, evidence, coverage, and playbook tools.",
        "Operator actions and recovery attestations stay outside its authority.",
    ]
    return "\n".join(lines)


def expert_assessment_text(assessment: object) -> str:
    """Render fixed expert reasoning without turning source text into policy."""
    if not isinstance(assessment, dict):
        return (
            "EXPERT SYSTEM  ·  UNAVAILABLE\n"
            "The expert assessment could not be read. Review the cited case and feed coverage."
        )
    cards = assessment.get("inference_cards")
    cards = cards if isinstance(cards, list) else []
    attribution = assessment.get("attribution")
    attribution = attribution if isinstance(attribution, dict) else {}
    lines = [
        "EXPERT SYSTEM  ·  ARTEX-INFORMED DEFENSIVE REASONING",
        "Deterministic, cited analyst leads from this case. No ARTEX code or model runs here.",
        f"Case: {_display_text(assessment.get('case_id'))}",
        f"Coverage: {_display_text(assessment.get('coverage_status'))}",
        f"AI use: {_display_text(attribution.get('ai_use'))}; "
        f"original ARTEX: {_display_text(attribution.get('original_artex'))}; "
        f"malicious intent: {_display_text(attribution.get('malicious_intent'))}",
        "",
    ]
    knowledge = assessment.get("source_knowledge")
    if isinstance(knowledge, dict):
        lines += [
            "Pinned ARTEX source knowledge:",
            f"  Historical snapshot: {_display_text(knowledge.get('historical_pin'))}",
            f"  BaaRai continuation: {_display_text(knowledge.get('baarai_pin'))}",
            f"  Provenance: {_display_text(knowledge.get('provenance_limit'))}",
        ]
        for key, label in (
            ("planner_worker_tools", "Planner and worker tools"),
            ("historical_enrichment_probe", "Enrichment probe"),
            ("cloud_progression", "Cloud progression"),
        ):
            fact = knowledge.get(key)
            if isinstance(fact, dict):
                level = fact.get("reachability_claim_level") or fact.get("claim_level")
                lines.append(
                    f"  {label}: {_display_text(level).replace('_', ' ')}; "
                    f"{_display_text(fact.get('limit'))}"
                )
        lines.append("")
    if not cards:
        lines += [
            "No expert hypothesis is supported by the supplied case witness.",
            "Check feed coverage and the original source records before interpreting quiet telemetry.",
        ]
    for number, card in enumerate(cards[:12], 1):
        if not isinstance(card, dict):
            continue
        questions = card.get("verification_questions")
        questions = questions if isinstance(questions, list) else []
        lines += [
            f"{number}. {_display_text(card.get('title'))}",
            f"   Hypothesis: {_display_text(card.get('hypothesis_id'))}  ·  "
            f"Status: {_display_text(card.get('status'))}  ·  "
            f"Defender phase: {_display_text(card.get('defender_phase'))}",
            f"   Rules: {_citation_preview(card.get('source_rule_ids', []), 6)}",
            f"   Cited event IDs: {_citation_preview(card.get('evidence_event_ids', []), 6)}",
            f"   Reason: {_display_text(card.get('reason'))}",
            f"   Benign alternative: {_display_text(card.get('benign_alternative'))}",
            f"   Source basis: {_display_text(card.get('source_reference'))}  ·  "
            f"{_display_text(card.get('source_claim_level'))}  ·  "
            f"{_display_text(card.get('rule_basis'))}",
            f"   Source-trace limit: {_display_text(card.get('source_trace_limit'))}",
        ]
        if questions:
            lines.append("   Verify with an analyst:")
            lines.extend(f"     • {_display_text(question)}" for question in questions[:6])
        phase_actions = card.get("phase_actions")
        if isinstance(phase_actions, dict):
            lines.append("   Defender phase guidance:")
            for phase in ("observe", "protect", "detect", "respond", "recover"):
                if phase in phase_actions:
                    lines.append(
                        f"     {phase.title()}: {_display_text(phase_actions[phase])}"
                    )
        lines.append("")
    if len(cards) > 12:
        lines.append(f"+{len(cards) - 12} cards omitted from this display")
    limits = assessment.get("unknowns")
    if isinstance(limits, list) and limits:
        lines += ["Still unknown:"]
        lines.extend(f"  • {_display_text(limit)}" for limit in limits[:12])
    if assessment.get("input_truncated"):
        lines.append("Input was truncated; open the full case and retrieve cited records.")
    if assessment.get("citations_omitted"):
        lines.append("Some claimed citations were not corroborated by this case view.")
    if assessment.get("evidence_output_truncated"):
        lines.append("Some validated event IDs were omitted from bounded expert cards.")
    lines += [
        "",
        "See ARTEX_SOURCE_TRACE.md for the pinned source paths and reachability limits.",
        "An operator must validate original records and authorize any response.",
    ]
    return "\n".join(lines)


def rapid_guard_text(snapshot: object, replay: dict[str, Any] | None = None) -> str:
    """Show bounded keyed early leads without promoting them to incident cases."""
    if not isinstance(snapshot, dict):
        return "RAPID GUARD  ·  UNAVAILABLE\nThe synthetic lead store could not be read."
    leads = snapshot.get("leads")
    leads = leads if isinstance(leads, list) else []
    pending = snapshot.get("pending_repair_keys")
    pending_count = len(pending) if isinstance(pending, list) else (
        pending if type(pending) is int and pending >= 0 else 0
    )
    status = snapshot.get("status")
    lines = [
        "RAPID GUARD  ·  SYNTHETIC KEYED EARLY LEADS",
        "Fast local correlation from fixed test events. No network, target, model, or ARTEX runtime.",
        "These leads are NOT CounterChain incident cases or proof of AI, ARTEX, compromise, or intent.",
        "",
        f"Store status: {_display_text(status)}  ·  "
        f"Security domain: {_display_text(snapshot.get('security_domain'))}",
        f"Rule version: {_display_text(snapshot.get('rule_version'))}",
        f"Early leads: {snapshot.get('lead_total', 0)}  ·  "
        f"Shown: {len(leads)}  ·  Pending repair keys: {pending_count}",
        f"Collection coverage: {_display_text(snapshot.get('coverage_status'))}",
    ]
    if replay is not None:
        lines.append(
            f"Last local replay: {replay['synthetic_events']} generated "
            f"({replay['twin_events']} fixed twin + "
            f"{replay['auth_fixture_events']} invented auth), "
            f"{replay['eligible_events']} eligible, {replay['excluded_events']} excluded; "
            f"{replay['accepted']} accepted, {replay['duplicates']} duplicates."
        )
        if replay.get("synthetic_repaired_keys"):
            lines.append(
                f"Synthetic demo store upgraded: {replay['synthetic_repaired_keys']} "
                "keys repaired locally. Operational repair needs the separate operator role."
            )
    if status == "repair_pending":
        lines += [
            "REPAIR PENDING: affected keys are excluded until operator reconciliation.",
            "Do not interpret a missing lead as cleared activity while repair is pending.",
        ]
    if snapshot.get("next_offset") is not None:
        lines.append("More leads exist; this view shows only a bounded first page.")
    lines.append("")
    if not leads:
        lines += [
            "No early leads in this local snapshot.",
            "Quiet synthetic input does not establish complete collection or safety.",
        ]
    for number, lead in enumerate(leads[:20], 1):
        if not isinstance(lead, dict):
            continue
        attribution = lead.get("attribution")
        attribution = attribution if isinstance(attribution, dict) else {}
        entity = lead.get("entity")
        entity_label = _entity_short(entity) if isinstance(entity, dict) else "unknown"
        window = lead.get("observed_window")
        window = window if isinstance(window, dict) else {}
        metric_keys = (
            "request_count", "distinct_path_count", "http_4xx_count",
            "failed_auth_count", "distinct_account_count",
            "check_count", "distinct_check_action_pairs", "distinct_check_kinds",
            "elapsed_seconds", "duration_seconds", "window_events_omitted_from_witness",
        )
        metrics = ", ".join(
            f"{key}={_display_text(str(window[key]), 64)}"
            for key in metric_keys if type(window.get(key)) in (int, float)
        ) or "none supplied"
        lines += [
            f"{number}. {_display_text(lead.get('rule_id'))}  ·  "
            f"{_display_text(lead.get('lead_id'))}",
            f"   Status: {_display_text(lead.get('status'))}  ·  "
            f"Entity: {_display_text(entity_label)}",
            f"   Window: {_display_text(lead.get('first_seen'))} → "
            f"{_display_text(lead.get('last_seen'))}",
            f"   Window metrics: {metrics}",
            f"   Cited events: {_citation_preview(lead.get('evidence_event_ids'), 8, remainder_location='this lead')}",
            f"   Summary: {_display_text(lead.get('summary'))}",
            f"   Caveat: {_display_text(lead.get('caveat'))}",
            f"   AI use: {_display_text(attribution.get('ai_use'))}; "
            f"ARTEX use: {_display_text(attribution.get('artex_use'))}",
            "",
        ]
    lines += [
        "Analyst handoff: confirm original WAF, API, or cloud records and authorization.",
        "Use the regular CounterChain case workflow for incident decisions and response approval.",
    ]
    return "\n".join(lines)


def field_parity_text(report: object = None) -> str:
    """Render an offline capture comparison without promoting its label to fact."""
    lines = [
        "FIELD PARITY  ·  OFFLINE CAPTURE REVIEW",
        "No ARTEX executable or live target is used. Capture labels remain operator claims.",
        "A pinned log file can test detector coverage; it cannot authenticate an ARTEX operator.",
        "",
    ]
    if not isinstance(report, dict):
        lines += [
            "Status: NO VERIFIED ARTEX CAPTURE OR FIELD PARITY MEASUREMENT",
            "Choose Analyze local capture and supply a private manifest, its independently",
            "retained SHA-256 digest, and its exact security domain.",
            "The manifest must bind normalized telemetry, labels, and source references.",
            "No captured activity has been imported into the demo incident database.",
        ]
        return "\n".join(lines)

    capture = report.get("capture")
    capture = capture if isinstance(capture, dict) else {}
    parity = report.get("parity")
    parity = parity if isinstance(parity, dict) else {}
    lines += [
        "Status: " + _display_text(parity.get("status", report.get("status")), 120),
        "Capture ID: " + _display_text(capture.get("capture_id"), 120),
        "Security domain: " + _display_text(report.get("security_domain"), 64),
        "Provenance: " + _display_text(capture.get("provenance_status"), 120),
        "ARTEX identity: " + _display_text(capture.get("artex_identity_status"), 120),
        "Events / labels: " + str(capture.get("event_count", "?")) + " / "
        + str(capture.get("label_count", "?")),
        "Manifest SHA-256: " + _display_text(capture.get("manifest_sha256"), 64),
        "Telemetry SHA-256: " + _display_text(capture.get("telemetry_sha256"), 64),
        "Report SHA-256: " + _display_text(report.get("report_sha256"), 64),
        "",
        "Expected labels, rule matches, misses, and local timing follow.",
        "A miss can reflect collection gaps, normalization, or a rule gap; review original records.",
    ]
    metrics = report.get("metrics")
    metrics = metrics if isinstance(metrics, dict) else {}
    for heading, value in (
        ("Collection claim", capture.get("collection")),
        ("Parity assessment", parity),
        ("Rapid Guard leads", metrics.get("rapid", report.get("rapid"))),
        ("Full case engine", metrics.get("case_engine", report.get("case_engine"))),
        ("Capture timing", metrics.get("capture_timing")),
        ("Capture and replay", report.get("replay")),
        ("Per-label matches and misses", report.get("labels")),
        ("Missed labeled rules", report.get("misses")),
        ("Unscored observations", report.get("unscored")),
        ("Limits", report.get("limitations")),
    ):
        if heading == "Collection claim" and value is None:
            continue
        try:
            rendered = json.dumps(value, indent=2, sort_keys=True,
                                  ensure_ascii=True, allow_nan=False)
        except (TypeError, ValueError):
            rendered = "unavailable"
        if len(rendered) > 18_000:
            rendered = rendered[:18_000] + "\n... [section truncated for display]"
        lines += ["", heading + ":", rendered]
    lines += [
        "",
        "Timing above measures offline local replay processing. Supplied capture receipt",
        "times can inform source-to-collector lag only; deployed defender commit and audit",
        "clocks are also needed for source-to-lead latency. Real adversary speed parity is not established",
        "by a source-code match, synthetic twin, or a capture's unreviewed label.",
    ]
    result = "\n".join(lines)
    return result[:80_000] + ("\n... [display truncated]" if len(result) > 80_000 else "")


def _rapid_guard_demo_eligible(row: dict[str, Any]) -> bool:
    """Match the rapid intake's supported event classes for the fixed twin."""
    kind = row.get("event_type")
    source = row.get("source")
    has_source = isinstance(source, str) and bool(source.strip())
    if kind == "web_request":
        return type(row.get("http_status")) is int and has_source
    if kind == "auth":
        return row.get("outcome") == "failure" and has_source
    if kind == "cloud_capability_check":
        return True
    if kind == "cloud_api":
        version = row.get("api_version")
        return (
            type(row.get("http_status")) is int
            and row["http_status"] in {400, 200}
            and isinstance(version, str) and bool(version.strip())
            and has_source
        )
    return False


def synthetic_rapid_auth_events() -> list[dict[str, Any]]:
    """Five invented login failures for the local rapid-rule walkthrough only."""
    start = datetime(2026, 11, 28, 12, 10, tzinfo=timezone.utc)
    return [{
        "event_id": f"rapid-synthetic-auth-{number:03d}",
        "timestamp": (start + timedelta(seconds=number)).isoformat().replace("+00:00", "Z"),
        "event_type": "auth", "source_ip": "192.0.2.91",
        "target": "login-twin.demo.invalid", "actor": f"demo-account-{number:03d}",
        "outcome": "failure", "source": "synthetic_rapid_auth",
        "source_index": "demo_auth", "source_type": "synthetic_login",
        "raw_ref": f"synthetic:rapid-auth-{number:03d}",
    } for number in range(5)]


def replay_rapid_guard(store: RapidGuardStore) -> dict[str, Any]:
    """Feed the fixed twin plus an invented auth burst to the local rapid store."""
    run = execute_scenario(load_scenario())
    twin_events = run["events"]
    auth_events = synthetic_rapid_auth_events()
    events = twin_events + auth_events
    eligible = [row for row in events if _rapid_guard_demo_eligible(row)]
    accepted = duplicates = late = 0
    for offset in range(0, len(eligible), 100):
        result = store.ingest_events(eligible[offset:offset + 100])
        accepted += result["accepted"]
        duplicates += result["duplicates"]
        late += result["late_events"]
    snapshot = store.get_snapshot(offset=0, limit=20)
    repaired = 0
    if snapshot["pending_repair_keys"]:
        # This is a local synthetic-only schema upgrade exercise. Operational
        # Rapid Guard repair remains a separate operator-credential action.
        repair = store.rebuild_pending(limit_keys=10)
        repaired = repair["repaired_keys"]
        snapshot = store.get_snapshot(offset=0, limit=20)
    return {
        "twin_events": len(twin_events),
        "auth_fixture_events": len(auth_events),
        "synthetic_events": len(events),
        "eligible_events": len(eligible),
        "excluded_events": len(events) - len(eligible),
        "accepted": accepted,
        "duplicates": duplicates,
        "late_events": late,
        "synthetic_repaired_keys": repaired,
        "snapshot": snapshot,
    }


def observe_text(incident: dict[str, Any], coverage: object) -> str:
    lines = [
        "OBSERVE  ·  SYNTHETIC DEMO",
        "Source coverage supplied to this local case:",
        _json(coverage),
        "",
        "Timeline (UTC; IDs and references supplied by the demo source):",
    ]
    timeline = incident.get("timeline") or []
    if not timeline:
        lines.append("No timeline events are available for this case.")
    for event in timeline:
        if not isinstance(event, dict):
            continue
        parts = [str(event.get("timestamp", "?")), str(event.get("event_id", "?")),
                 str(event.get("event_type", "?"))]
        for key in ("actor", "action", "outcome", "object_id", "user_agent",
                    "api_version", "http_status",
                    "source_index", "source_type"):
            if event.get(key):
                parts.append(f"{key}={event[key]}")
        lines.append("  |  ".join(parts))
    lines += ["", "Coverage shown here reflects supplied demo records, not proof that a live source is complete."]
    return "\n".join(lines)


def protect_text(incident: dict[str, Any]) -> str:
    lines = [
        "PROTECT  ·  SYNTHETIC POSTURE SCENARIO",
        "These cards illustrate context a real posture or KB feed could supply. They are not claims",
        "about your organization's controls.", "",
    ]
    for card_id, title, status, suggestion in POSTURE_SCENARIO:
        lines += [f"{card_id}  ·  {title}", f"  {status}", f"  {suggestion}", ""]
    protect_cards = [card for card in incident.get("action_cards", [])
                     if isinstance(card, dict) and card.get("phase") == "protect"]
    if protect_cards:
        lines += ["Case-specific protective action cards:", _json(protect_cards)]
    lines.append("A real deployment should replace these posture assumptions with cited source records.")
    return "\n".join(lines)


def tempo_text(tempo: object) -> list[str]:
    """Format measured speed from cited events without implying AI attribution."""
    if not isinstance(tempo, dict) or not tempo.get("event_count"):
        return ["Tempo: no cited timing evidence in the returned timeline."]
    burst = tempo.get("max_60_second_window") or {}
    gap = tempo.get("shortest_inter_event_gap") or {}
    transitions = tempo.get("stage_transitions") or []
    lines = [
        "Tempo from cited synthetic events:",
        f"  {tempo['event_count']} events over {tempo.get('case_span_seconds', '?')} seconds "
        f"({_citation_preview(tempo.get('case_span_event_ids', []))})",
        f"  Busiest 60 seconds: {burst.get('event_count', '?')} events "
        f"[{_citation_preview(burst.get('event_ids', []))}]",
        f"  Shortest event gap: {gap.get('seconds', '?')} seconds "
        f"[{_citation_preview(gap.get('event_ids', []))}]",
        f"  Distinct paths: {tempo.get('distinct_paths', '?')}; "
        f"distinct cloud actions: {tempo.get('distinct_actions', '?')}",
    ]
    if tempo.get("record_sequence_event_ids"):
        lines.append(
            f"  Distinct record sequences: {tempo.get('distinct_record_sequences', '?')} "
            f"[{_citation_preview(tempo['record_sequence_event_ids'])}]"
        )
    if tempo.get("capability_event_ids"):
        lines.append(
            f"  Distinct cloud check kinds: {tempo.get('distinct_capability_kinds', '?')} "
            f"[{_citation_preview(tempo['capability_event_ids'])}]"
        )
    labels = {
        "web_recon_to_login": "Web probing → login",
        "login_to_sensitive_action": "Login → sensitive action",
        "cloud_denial_to_sensitive_action": "Cloud denial → sensitive action",
    }
    for transition in transitions:
        if not isinstance(transition, dict):
            continue
        lines.append(
            f"  {labels.get(transition.get('stage'), transition.get('stage', 'Stage transition'))}: "
            f"{transition.get('seconds', '?')} seconds "
            f"[{_citation_preview(transition.get('event_ids', []))}]"
        )
    if tempo.get("truncated"):
        lines.append("  Returned timeline is truncated; these timings are partial.")
    lines.append("  Observed speed is a lead, not proof of ARTEX or AI use.")
    return lines


def detect_text(incident: dict[str, Any]) -> str:
    lines = [
        "DETECT  ·  ANALYST LEAD",
        f"Case: {incident.get('incident_id', '?')}",
        f"Entity: {_entity(incident)}",
        f"Review priority: {incident.get('review_priority', '?')}",
        f"Status: {incident.get('status', '?')}",
        f"Summary: {incident.get('summary', '')}",
        "",
    ]
    lines += ["Observed findings and source event IDs:"]
    findings = incident.get("findings") or []
    if not findings:
        lines.append("No findings are associated with this case.")
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        lines += [
            f"{finding.get('finding_id', '?')}  ·  {finding.get('label', '?')}",
            f"  Rule: {finding.get('rule_id', '?')}",
            f"  Evidence IDs: {_citation_preview(finding.get('evidence_event_ids', []))}",
            f"  Reason: {finding.get('summary', '')}",
            f"  Caveat: {finding.get('caveat', '')}",
        ]
        evidence_rows = finding.get("evidence", [])
        for evidence in evidence_rows[:3]:
            if not isinstance(evidence, dict):
                continue
            lines.append(
                "  Source ref: "
                f"{evidence.get('event_id', '?')}  |  "
                f"{evidence.get('source', '?')}/{evidence.get('source_index', '?')}/"
                f"{evidence.get('source_type', '?')}  |  "
                f"raw_ref={evidence.get('raw_ref', '?')}"
            )
        if len(evidence_rows) > 3:
            lines.append(f"  +{len(evidence_rows) - 3} more source refs in case record")
        lines.append("")
    lines += tempo_text(incident.get("tempo"))
    lines.append("")
    assessment = incident.get("ai_adversary_assessment")
    if isinstance(assessment, dict):
        attribution = assessment.get("attribution") or {}
        lines += [
            "AI ADVERSARY ASSESSMENT  ·  CASE-LOCAL",
            f"Behavioral class: {assessment.get('behavioral_class', 'unknown')}",
            f"AI use: {attribution.get('ai_use', 'unproven')}; "
            f"ARTEX use: {attribution.get('artex_use', 'unproven')}",
            "Observed signals: " + ", ".join(
                f"{item.get('rule_id', '?')} [{_citation_preview(item.get('evidence_event_ids', []))}]"
                for item in assessment.get("signals", [])
                if isinstance(item, dict)
            ),
            "Tool-associated headers: " + _json(
                assessment.get("tool_associated_headers", [])
            ),
            "Benign alternatives: " + _json(
                assessment.get("benign_alternatives", [])
            ),
            "Coverage gaps: " + _json(assessment.get("coverage_gaps", [])),
            "",
        ]
    lines.append("This pattern does not prove ARTEX, AI use, or malicious intent.")
    return "\n".join(lines)


def ai_assessment_text(incident: dict[str, Any]) -> str:
    assessment = incident.get("ai_adversary_assessment") or {}
    attribution = assessment.get("attribution") or {}
    lines = [
        "AI ADVERSARY ASSESSMENT  ·  SOURCE-SUPPLIED EVIDENCE",
        "This describes behavior compatible with automation or agentic activity.",
        "It does not identify a model, operator, or ARTEX deployment.",
        "",
        f"Case: {assessment.get('incident_id', '?')}",
        f"Behavioral class: {assessment.get('behavioral_class', 'unknown')}",
        f"AI use: {attribution.get('ai_use', 'unproven')}",
        f"ARTEX use: {attribution.get('artex_use', 'unproven')}",
        "",
        "Cited signals:",
    ]
    for signal in assessment.get("signals", []):
        if not isinstance(signal, dict):
            continue
        lines += [
            f"  {signal.get('rule_id', '?')}  ·  {signal.get('title', '')}",
            f"    IDs: {_citation_preview(signal.get('evidence_event_ids', []))}",
            f"    Citation: {signal.get('citation_status', 'unknown')}",
            f"    Benign alternative: {signal.get('benign_alternative', '')}",
        ]
    lines += [
        "",
        "Rapid behavior: " + _json(assessment.get("rapid_behavior", {})),
        "Stage progression: " + _json(assessment.get("stage_progression", {})),
        "Reported tool headers (spoofable): " + _json(
            assessment.get("tool_associated_headers", [])
        ),
        "Published ARTEX name hints (mutable, source supplied): " + _json(
            assessment.get("published_name_hints", [])
        ),
        "Unknown stages: " + _json(assessment.get("unknown_stages", [])),
        "Coverage gaps: " + _json(assessment.get("coverage_gaps", [])),
        "Needed for corroboration: " + _json(
            attribution.get("requires_for_corroboration", [])
        ),
    ]
    return "\n".join(lines)


def prepare_synthetic_identity_fixture(
    fixture: dict[str, Any], case_id: str, first_seen: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Bind packaged fake metadata to one selected demo case and its timeline."""
    if fixture.get("security_domain") != "synthetic-lab":
        raise ValueError("Identity fixture is outside the synthetic-lab domain")
    raw_observations = fixture.get("observations")
    raw_reviews = fixture.get("simulated_reviews")
    if (not isinstance(raw_observations, list) or not raw_observations
            or not isinstance(raw_reviews, list)):
        raise ValueError("Identity fixture lacks observations or simulated reviews")

    def parse_utc(value: str) -> datetime:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError("Identity fixture timestamp must be UTC")
        return parsed.astimezone(timezone.utc)

    reference = parse_utc(first_seen)
    original_start = min(parse_utc(item["record"]["observed_at"])
                         for item in raw_observations)

    def shifted(value: str) -> str:
        return (reference + (parse_utc(value) - original_start)).isoformat(
            timespec="microseconds"
        ).replace("+00:00", "Z")

    ids: dict[str, str] = {}
    observations = []
    for item in raw_observations:
        record = dict(item["record"])
        original_id = record["evidence_id"]
        namespaced_id = f"{case_id}:{original_id}"
        ids[original_id] = namespaced_id
        record.update(
            case_id=case_id,
            evidence_id=namespaced_id,
            observed_at=shifted(record["observed_at"]),
            collected_at=shifted(record["collected_at"]),
        )
        observations.append({"record": record, "collector_id": item["collector_id"]})
    reviews = []
    for item in raw_reviews:
        review = dict(item)
        review["evidence_id"] = ids[review["evidence_id"]]
        review["review_ref"] = f"{case_id}:{review['review_ref']}"
        review["reviewed_at"] = shifted(review["reviewed_at"])
        reviews.append(review)
    return observations, reviews


def identity_text(incident: dict[str, Any], dossier: dict[str, Any]) -> str:
    """Present the dossier's evidence ceiling alongside behavioral assessment."""
    count = dossier.get("observation_count", 0)
    attribution = dossier.get("attribution") or {}
    lines = [
        "ARTEX IDENTITY DOSSIER  ·  SYNTHETIC LAB ONLY",
        "No ARTEX or BaaRai executable or build was obtained or verified for this dossier.",
        "This local synthetic-lab database is separate from the operational model dossier.",
        "The selected case ID is a demo link, not proof that source records belong to the case.",
        "",
        f"Case: {incident.get('incident_id', '?')}",
        f"Synthetic observations: {count}",
        f"Original ARTEX: {attribution.get('original_artex', 'unproven')}",
        f"BaaRai fork: {attribution.get('baarai_fork', 'unproven')}",
        f"AI tool use: {attribution.get('ai_use', 'unproven')}",
        f"Malicious intent: {attribution.get('malicious_intent', 'unproven')}",
        "",
    ]
    if not count:
        lines += [
            "Load the synthetic identity dossier to see how a spoofable header and",
            "simulated independent artifact reviews produce different evidence states.",
        ]
    else:
        lines += [
            "The BaaRai lineage state is a SIMULATED reviewer attestation, not a",
            "cryptographically verified supplier build or a real-world ARTEX finding.",
            "The source digests and custody references below are invented demo values.",
            "",
            "Synthetic evidence ledger:",
        ]
        for item in dossier.get("observations", []):
            review = item.get("review") or {}
            lines += [
                f"  {item.get('evidence_id')}  ·  {item.get('artifact_kind')}",
                f"    Claimed family: {item.get('claimed_family')}  ·  "
                f"source: {item.get('source_system_id')}/{item.get('source_record_id')}",
                f"    Simulated review: {review.get('decision', 'pending')} "
                f"by {review.get('reviewer_id', 'nobody')}",
            ]
        lines += [
            "",
            "Review basis: " + str((dossier.get("basis") or {}).get("status", "unknown")),
            "No payload, executable, or live response action is present in this dossier.",
        ]
    lines += ["", "=" * 72, "", ai_assessment_text(incident)]
    return "\n".join(lines)


def _defender_process_text(playbook: object) -> list[str]:
    """Show the fixed playbook's five phases or the equivalent demo fallback."""
    if isinstance(playbook, dict) and isinstance(playbook.get("phases"), list):
        lines = ["Fixed defender process: Observe → Protect → Detect → Respond → Recover"]
        for number, phase in enumerate(playbook["phases"], 1):
            if not isinstance(phase, dict):
                continue
            phase_id = str(phase.get("phase_id", "stage")).title()
            lines += [
                f"  {number}. {phase_id}: {phase.get('goal', '')}",
                "     Reads: " + json.dumps(phase.get("required_artifacts", []), ensure_ascii=False),
                "     Tools: " + json.dumps(phase.get("read_tools", []), ensure_ascii=False),
                f"     Output: {phase.get('permitted_output', '')}",
                f"     Authority: {phase.get('authority_boundary', '')}",
            ]
        return lines
    lines = ["Fixed defender process: Observe → Protect → Detect → Respond → Recover"]
    for number, (phase, reads, produces) in enumerate(DEFENDER_PROCESS, 1):
        lines.append(f"  {number}. {phase}  |  reads: {reads}  |  produces: {produces}")
    return lines


def artex_lens_text(incident: dict[str, Any], playbook: object = None) -> str:
    """Render defender training process and workflow evidence, never attribution."""
    lens = incident.get("artex_lens")
    if not isinstance(lens, dict):
        return "\n".join([
            "ARTEX DEFENDER KILL CHAIN  ·  ATTRIBUTION UNPROVEN",
            *_defender_process_text(playbook),
            "",
            "The structured adversary workflow lens is not available for this case.",
        ])
    stages = lens.get("stages") or []
    observed = sum(
        1 for stage in stages
        if isinstance(stage, dict) and stage.get("status") == "observed"
    )
    lines = ["ARTEX DEFENDER KILL CHAIN  ·  SYNTHETIC TRAINING  ·  ATTRIBUTION UNPROVEN"]
    lines += _defender_process_text(playbook)
    lines += [
        "",
        "ARTEX-like adversary workflow evidence (defensive hypothesis):",
        str(lens.get("title", "Defensive workflow lens")),
        f"Observed stages: {observed} / {len(stages)}; remaining stages are UNKNOWN, not cleared.",
        f"Coverage: {lens.get('coverage_status', 'unknown')}",
        str(lens.get("coverage_note", "")),
        "",
    ]
    tempo = lens.get("tempo") or {}
    if isinstance(tempo, dict):
        lines += [
            "Pace of supplied evidence:",
            f"  Case span: {tempo.get('case_span_seconds', 'unknown')} seconds",
            f"  Most events in 60 seconds: {tempo.get('max_60_second_window_count', 'unknown')}",
            f"  {tempo.get('note', '')}",
            "",
        ]
    for stage in stages:
        if not isinstance(stage, dict):
            continue
        status = str(stage.get("status", "unknown")).upper()
        lines += [
            f"{status}  ·  {stage.get('title', stage.get('stage_id', 'Stage'))}",
            f"  Stage ID: {stage.get('stage_id', '?')}",
            "  Evidence IDs: " + (
                ", ".join(map(str, stage.get("evidence_event_ids", []))) or "none supplied"
            ),
            "  Required feeds: " + (
                ", ".join(map(str, stage.get("required_feeds", []))) or "none listed"
            ),
        ]
        if stage.get("evidence_truncated"):
            lines.append("  Evidence list truncated; inspect source records.")
        for phase in ("observe", "protect", "detect", "respond", "recover"):
            if stage.get(phase):
                lines.append(f"  {phase.title()}: {stage[phase]}")
        if stage.get("caveat"):
            lines.append(f"  Caveat: {stage['caveat']}")
        lines.append("")
    if lens.get("research_basis"):
        lines += ["Research basis for this defensive mapping:"]
        lines += [f"  {url}" for url in lens["research_basis"]]
        lines.append("")
    lines.append("This lens guides defense against ARTEX-like workflows; it does not identify the tool used.")
    return "\n".join(lines)


def respond_text(incident: dict[str, Any]) -> str:
    lines = [
        "RESPOND  ·  SIMULATION ONLY",
        "Approve or reject a proposed handoff. This records a local decision; it does not",
        "revoke access, block traffic, or call a SOAR or cloud API.", "",
        "Action cards:",
    ]
    lines.append(_json(incident.get("action_cards") or []))
    lines += ["", "Recorded decisions:", _json(incident.get("decisions") or [])]
    return "\n".join(lines)


def recover_text(incident: dict[str, Any]) -> str:
    lines = [
        "RECOVER  ·  SIMULATION ONLY",
        f"Case status: {incident.get('status', '?')}",
        "Record a separate operator observation for each required check. A failed or missing",
        "check blocks recovery attestation; the app does not independently verify recovery.",
        "Quiet logs alone are insufficient.", "",
        "Required checks:",
    ]
    for check_id, title in CHECK_LABELS.items():
        lines.append(f"  {check_id}: {title}")
    lines += ["", "Recorded recovery checks:", _json(incident.get("recovery_checks") or [])]
    return "\n".join(lines)


def lab_text(profile: dict[str, Any], run: dict[str, Any] | None) -> str:
    """Render a supplied synthetic lab run without promoting it to attribution."""
    source = profile.get("source") or {}
    provenance = profile.get("provenance") or {}
    original = provenance.get("original_project") or {}
    continuation = provenance.get("community_continuation") or {}
    lines = [
        "ARTEX MIRROR LAB  ·  SYNTHETIC / UNVERIFIED",
        "No ARTEX code runs here. This is a local defender training fixture, not live telemetry",
        "or evidence that ARTEX or an AI system caused a real incident.",
        "",
        "Static FBI advisory profile:",
        f"  Profile: {profile.get('profile_id', '?')}  version {profile.get('profile_version', '?')}",
        f"  Advisory: {source.get('publisher', '?')} {source.get('advisory_id', '?')} ({source.get('published_on', '?')})",
        f"  Reference: {source.get('url', '?')}",
        f"  Original project: {original.get('status', 'not verified')}",
        f"  Community continuation: {continuation.get('relationship', 'not verified')}",
        f"  Imported code: {provenance.get('code_imported', 'unknown')}",
        f"  Lab category rule: {profile.get('lab_category_rule', 'Categories are training hints only.')}",
        "",
    ]
    if run is None:
        lines += [
            "No lab run selected. Load the bundled synthetic ARTEX Mirror run above.",
            "Unknown means the supplied run has no cited observation for that category;",
            "it does not prove the activity was absent.",
        ]
        return "\n".join(lines)

    manifest = run.get("manifest") or {}
    observations = run.get("observations") or []
    summary = run.get("summary") or {}
    stages = summary.get("stages") or []
    lines += [
        f"Selected run: {manifest.get('run_id', '?')}  ·  {manifest.get('scenario_id', '?')}",
        f"  Source kind: {manifest.get('source_kind', '?')}  ·  revision: {manifest.get('source_revision', '?')}",
        f"  Time: {manifest.get('started_at', '?')} to {manifest.get('ended_at', '?')}",
        f"  Scope: {_json(manifest.get('scope_targets', []))}",
        f"  Provenance status: {run.get('provenance_status', 'unverified')}",
        f"  Attribution: {run.get('attribution', 'unproven')}",
        f"  Capture check: {_json(run.get('capture_validation', 'not supplied'))}",
        "A matching capture digest checks this supplied JSON list only; source records",
        "and collection authority have not been independently verified.",
        "",
        "Category / stage observations from the local lab store:",
    ]
    for stage in stages:
        if not isinstance(stage, dict):
            continue
        lines.append(
            f"  {str(stage.get('status', 'unknown')).upper():8}  "
            f"{stage.get('stage_id', '?')}  ·  {stage.get('count', 0)} supplied event(s)"
        )
        if stage.get("basis"):
            lines.append(f"    Basis: {stage['basis']}")
    unknown = [str(stage.get("stage_id")) for stage in stages
               if isinstance(stage, dict) and stage.get("status") == "unknown"]
    lines += [
        "",
        "Unknown gaps: " + (", ".join(unknown) if unknown else "none in the eight lab categories"),
        "Unknown reflects this fixture's missing observations, not a cleared real environment.",
        "Category counts: " + _json(summary.get("category_counts", {})),
        "",
        "Supplied observations and source references (unverified):",
    ]
    for item in observations:
        if not isinstance(item, dict):
            continue
        lines += [
            f"  {item.get('event_id', '?')}  ·  {item.get('category', '?')}  ·  {item.get('timestamp', '?')}",
            f"    {item.get('actor', '?')} → {item.get('target', '?')}  ·  outcome {item.get('outcome', '?')}",
            f"    Supplied source ref: {item.get('source_ref', '?')}",
            f"    Supplied record digest: {item.get('source_record_sha256', '?')}",
        ]
    lines += [
        "",
        "FBI profile stages and related lab inputs (hints, not completed-stage verdicts):",
    ]
    for stage in profile.get("stages") or []:
        if not isinstance(stage, dict):
            continue
        lines.append(f"  {stage.get('stage_id', '?')}: {_json(stage.get('related_observation_categories', []))}")
    lines.append("The defender must confirm source records and coverage before using a lab pattern on a real case.")
    return "\n".join(lines)


class CounterChainDemo(tk.Tk):
    def __init__(self, db_path: Path = DEFAULT_DB) -> None:
        super().__init__()
        self.title("CITADEL · Local Defender Lab")
        self.geometry("1260x780")
        self.minsize(940, 620)
        self.db_path = db_path
        db_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.core = CounterChain(db_path)
        self.lab_store = LabStore(db_path.parent / "artex_lab.sqlite", security_domain="lab-demo")
        self.identity_store = AttributionDossierStore(
            db_path.parent / "artex_identity_demo.sqlite", security_domain="synthetic-lab"
        )
        self.rapid_guard = RapidGuardStore(
            db_path.parent / "rapid_guard_demo.sqlite", security_domain="local-demo"
        )
        self.rapid_replay: dict[str, Any] | None = None
        self.field_report: dict[str, Any] | None = None
        self._field_results: Queue[tuple[str, object]] = Queue()
        self._field_busy = False
        self.lab_profile = get_artex_profile()
        self.lab_run_id: str | None = None
        self.selected_id: str | None = None
        self.current_incident: dict[str, Any] | None = None
        self.current_expert: dict[str, Any] | None = None
        self.status = tk.StringVar(value="Ready. Load the bundled synthetic case to begin.")
        self.metrics = tk.StringVar(value="LOCAL DEMO  ·  No live feeds  ·  0 cases")
        self.card_var = tk.StringVar(value="respond_review_access")
        self.check_var = tk.StringVar(value="response_completed")
        self.approver_var = tk.StringVar(value="demo-operator")
        self.verifier_var = tk.StringVar(value="demo-verifier")
        self.evidence_var = tk.StringVar(value="synthetic-demo-observation")
        self.lab_run_var = tk.StringVar(value="")
        self.casebook_var = tk.StringVar(value="")
        self.casebook_summary: dict[str, Any] | None = None
        self.guide_active = False
        self.guide_index = 0
        self.guide_progress = tk.StringVar(
            value="Guided mission: start the fixed defensive twin to walk the five defender phases."
        )
        self.guide_instruction = tk.StringVar(
            value="Select a case or start the guided mission. All inputs here are synthetic."
        )
        self._build()
        self.refresh_cases()
        self.refresh_lab_runs()
        self.refresh_rapid_guard()
        self._set_view("Field Parity", field_parity_text())
        self.refresh_real_casebook()

    def _build(self) -> None:
        outer = ttk.Frame(self, padding=14)
        outer.pack(fill="both", expand=True)
        outer.columnconfigure(0, weight=1)
        outer.rowconfigure(3, weight=1)

        ttk.Label(outer, text="CITADEL",
                  font=("TkDefaultFont", 19, "bold")).grid(row=0, column=0, sticky="w")
        header = ttk.Frame(outer)
        header.grid(row=1, column=0, sticky="ew", pady=(2, 12))
        ttk.Label(header,
                  text="LOCAL REVIEW  ·  DEMO CASES SYNTHETIC  ·  FIELD CAPTURES SEPARATE  ·  NO ARTEX ATTRIBUTION",
                  foreground="#8a3c00").grid(row=0, column=0, columnspan=6, sticky="w")
        ttk.Button(header, text="Load attack-like scenario", command=self.load_demo).grid(
            row=1, column=0, sticky="w", pady=(8, 0))
        ttk.Button(header, text="Load benign baseline", command=self.load_benign).grid(
            row=1, column=1, sticky="w", padx=(8, 0), pady=(8, 0))
        ttk.Button(header, text="Load FBI telemetry scenario", command=self.load_fbi).grid(
            row=1, column=2, sticky="w", padx=(8, 0), pady=(8, 0))
        ttk.Button(header, text="Load adaptive retry", command=self.load_microsoft).grid(
            row=1, column=3, sticky="w", padx=(8, 0), pady=(8, 0))
        ttk.Button(header, text="Load web path hunt", command=self.load_microsoft_web).grid(
            row=1, column=4, sticky="w", padx=(8, 0), pady=(8, 0))
        ttk.Button(header, text="Refresh", command=self.refresh_cases).grid(
            row=1, column=5, sticky="w", padx=(8, 0), pady=(8, 0))
        ttk.Button(header, text="Run ARTEX defensive twin",
                   command=self.run_defensive_twin).grid(
            row=2, column=0, columnspan=2, sticky="w", pady=(8, 0))
        ttk.Label(header, text="Fixed synthetic steps · no original ARTEX runtime or target access",
                  foreground="#8a3c00").grid(
            row=2, column=2, columnspan=4, sticky="w", padx=(8, 0), pady=(8, 0))
        ttk.Button(header, text="Start guided mission",
                   command=self.start_guided_mission).grid(
            row=3, column=0, sticky="w", pady=(8, 0))
        self.guide_back = ttk.Button(
            header, text="Previous phase", command=lambda: self.move_guided_phase(-1),
            state="disabled"
        )
        self.guide_back.grid(row=3, column=1, sticky="w", padx=(8, 0), pady=(8, 0))
        self.guide_next = ttk.Button(
            header, text="Next phase", command=lambda: self.move_guided_phase(1),
            state="disabled"
        )
        self.guide_next.grid(row=3, column=2, sticky="w", padx=(8, 0), pady=(8, 0))
        ttk.Button(header, text="Cited mission brief",
                   command=self.show_mission_brief).grid(
            row=3, column=3, sticky="w", padx=(8, 0), pady=(8, 0))
        ttk.Label(header, textvariable=self.guide_progress, foreground="#154360",
                  wraplength=440).grid(
            row=3, column=4, columnspan=2, sticky="w", padx=(8, 0), pady=(8, 0))
        ttk.Button(header, text="Run synthetic Rapid Guard",
                   command=self.run_rapid_guard_demo).grid(
            row=4, column=0, columnspan=2, sticky="w", pady=(8, 0)
        )
        ttk.Label(header,
                  text="Fast keyed leads · fixed twin + invented auth · not cases or ARTEX attribution",
                  foreground="#8a3c00").grid(
            row=4, column=2, columnspan=4, sticky="w", padx=(8, 0), pady=(8, 0)
        )
        self.field_button = ttk.Button(
            header, text="Analyze local capture", command=self.analyze_field_capture
        )
        self.field_button.grid(row=5, column=0, columnspan=2, sticky="w", pady=(8, 0))
        ttk.Label(header,
                  text="Private pinned logs only · offline comparison · no ARTEX runtime",
                  foreground="#8a3c00").grid(
            row=5, column=2, columnspan=4, sticky="w", padx=(8, 0), pady=(8, 0)
        )
        ttk.Button(header, text="Explore real incident evidence",
                   command=self.show_real_casebook).grid(
            row=6, column=0, columnspan=2, sticky="w", pady=(8, 0))
        ttk.Label(header,
                  text="Cited public casebook · no raw replay or field parity claim",
                  foreground="#8a3c00").grid(
            row=6, column=2, columnspan=4, sticky="w", padx=(8, 0), pady=(8, 0))

        ttk.Label(outer, textvariable=self.metrics, font=("TkDefaultFont", 10, "bold"),
                  padding=(6, 4)).grid(row=2, column=0, sticky="ew", pady=(0, 10))

        panes = ttk.Panedwindow(outer, orient="horizontal")
        panes.grid(row=3, column=0, sticky="nsew")
        left = ttk.Frame(panes)
        left.rowconfigure(1, weight=1)
        left.columnconfigure(0, weight=1)
        ttk.Label(left, text="Cases", font=("TkDefaultFont", 11, "bold")).grid(
            row=0, column=0, sticky="w", pady=(0, 6))
        self.cases = ttk.Treeview(left, columns=("priority", "status", "entity"),
                                  show="headings", selectmode="browse")
        for key, title, width in (("priority", "Priority", 75),
                                  ("status", "Status", 135), ("entity", "Entity", 170)):
            self.cases.heading(key, text=title)
            self.cases.column(key, width=width, minwidth=70)
        self.cases.grid(row=1, column=0, sticky="nsew")
        self.cases.bind("<<TreeviewSelect>>", self._select_case)
        case_scroll = ttk.Scrollbar(left, orient="vertical", command=self.cases.yview)
        case_scroll.grid(row=1, column=1, sticky="ns")
        self.cases.configure(yscrollcommand=case_scroll.set)
        panes.add(left, weight=2)

        right = ttk.Frame(panes)
        right.rowconfigure(1, weight=1)
        right.columnconfigure(0, weight=1)
        ttk.Label(right, textvariable=self.guide_instruction, wraplength=740,
                  foreground="#154360", padding=(6, 4)).grid(
            row=0, column=0, sticky="ew")
        self.tabs = ttk.Notebook(right)
        self.tabs.grid(row=1, column=0, sticky="nsew")
        self.views: dict[str, tk.Text] = {}
        self.tab_frames: dict[str, ttk.Frame] = {}
        for phase in ("Observe", "Protect", "Detect", "Expert System", "Rapid Guard",
                      "Field Parity", "Real Incidents",
                      "ARTEX Identity",
                      "ARTEX Defender Kill Chain",
                      "Respond", "Recover", "ARTEX Mirror Lab"):
            tab = ttk.Frame(self.tabs, padding=8)
            self.tab_frames[phase] = tab
            tab.rowconfigure(0, weight=1)
            tab.columnconfigure(0, weight=1)
            text = tk.Text(tab, wrap="word", state="disabled", font=("TkFixedFont", 10))
            text.grid(row=0, column=0, sticky="nsew")
            scroll = ttk.Scrollbar(tab, orient="vertical", command=text.yview)
            scroll.grid(row=0, column=1, sticky="ns")
            text.configure(yscrollcommand=scroll.set)
            self.views[phase] = text
            if phase == "Observe":
                ttk.Button(tab, text="Load synthetic coverage manifest",
                           command=self.load_demo_coverage).grid(
                    row=1, column=0, sticky="w", pady=(8, 0))
            if phase == "Respond":
                self._response_controls(tab)
            if phase == "Recover":
                self._recovery_controls(tab)
            if phase == "ARTEX Mirror Lab":
                self._lab_controls(tab)
            if phase == "ARTEX Identity":
                ttk.Button(tab, text="Load synthetic identity dossier",
                           command=self.load_identity_dossier).grid(
                    row=1, column=0, sticky="w", pady=(8, 0))
            if phase == "Rapid Guard":
                ttk.Button(tab, text="Refresh early leads",
                           command=self.refresh_rapid_guard).grid(
                    row=1, column=0, sticky="w", pady=(8, 0))
            if phase == "Field Parity":
                self.field_tab_button = ttk.Button(
                    tab, text="Analyze local capture", command=self.analyze_field_capture
                )
                self.field_tab_button.grid(row=1, column=0, sticky="w", pady=(8, 0))
            if phase == "Real Incidents":
                self._real_casebook_controls(tab)
            self.tabs.add(tab, text=phase)
        self.tabs.bind("<<NotebookTabChanged>>", self._tab_changed)
        panes.add(right, weight=4)

        ttk.Label(outer, textvariable=self.status, anchor="w").grid(
            row=4, column=0, sticky="ew", pady=(10, 0))
        self._blank_views()

    def _response_controls(self, tab: ttk.Frame) -> None:
        controls = ttk.Frame(tab)
        controls.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        ttk.Label(controls, text="Action card").grid(row=0, column=0, sticky="w")
        self.card_selector = ttk.Combobox(controls, textvariable=self.card_var,
                                          state="readonly", width=26)
        self.card_selector.grid(row=0, column=1, padx=(6, 14))
        ttk.Label(controls, text="Operator").grid(row=0, column=2)
        ttk.Entry(controls, textvariable=self.approver_var, width=20).grid(row=0, column=3, padx=6)
        ttk.Button(controls, text="Approve simulation",
                   command=lambda: self.record_decision("approve")).grid(row=0, column=4, padx=4)
        ttk.Button(controls, text="Reject simulation",
                   command=lambda: self.record_decision("reject")).grid(row=0, column=5, padx=4)
        ttk.Label(controls, text="Decision note").grid(row=1, column=0, sticky="w", pady=(7, 0))
        self.decision_note = ttk.Entry(controls, width=85)
        self.decision_note.grid(row=1, column=1, columnspan=5, sticky="ew", pady=(7, 0))

    def _recovery_controls(self, tab: ttk.Frame) -> None:
        controls = ttk.Frame(tab)
        controls.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        ttk.Label(controls, text="Check").grid(row=0, column=0, sticky="w")
        self.check_selector = ttk.Combobox(controls, textvariable=self.check_var,
                                           values=list(CHECK_LABELS), state="readonly", width=25)
        self.check_selector.grid(row=0, column=1, padx=(6, 14))
        ttk.Label(controls, text="Verifier").grid(row=0, column=2)
        ttk.Entry(controls, textvariable=self.verifier_var, width=18).grid(row=0, column=3, padx=6)
        ttk.Button(controls, text="Attest pass", command=lambda: self.record_check(True)).grid(
            row=0, column=4, padx=4)
        ttk.Button(controls, text="Attest fail", command=lambda: self.record_check(False)).grid(
            row=0, column=5, padx=4)
        ttk.Label(controls, text="Evidence ref").grid(row=1, column=0, sticky="w", pady=(7, 0))
        ttk.Entry(controls, textvariable=self.evidence_var, width=70).grid(
            row=1, column=1, columnspan=5, sticky="ew", pady=(7, 0))

    def _lab_controls(self, tab: ttk.Frame) -> None:
        controls = ttk.Frame(tab)
        controls.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        ttk.Button(controls, text="Load synthetic ARTEX Mirror run",
                   command=self.load_lab_run).grid(row=0, column=0, sticky="w")
        ttk.Label(controls, text="Selected run").grid(row=0, column=1, padx=(14, 4))
        self.lab_selector = ttk.Combobox(
            controls, textvariable=self.lab_run_var, state="readonly", width=28
        )
        self.lab_selector.grid(row=0, column=2, sticky="w")
        self.lab_selector.bind("<<ComboboxSelected>>", self._select_lab_run)
        ttk.Button(controls, text="Refresh lab", command=self.refresh_lab_runs).grid(
            row=0, column=3, padx=(8, 0)
        )

    def _real_casebook_controls(self, tab: ttk.Frame) -> None:
        controls = ttk.Frame(tab)
        controls.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        ttk.Label(controls, text="Published case").grid(row=0, column=0, sticky="w")
        self.casebook_selector = ttk.Combobox(
            controls, textvariable=self.casebook_var, state="readonly", width=28
        )
        self.casebook_selector.grid(row=0, column=1, sticky="w", padx=(6, 0))
        self.casebook_selector.bind("<<ComboboxSelected>>", self._select_real_case)
        ttk.Button(controls, text="Refresh local casebook",
                   command=self.refresh_real_casebook).grid(
            row=0, column=2, sticky="w", padx=(8, 0))

    def _set_view(self, phase: str, value: str) -> None:
        widget = self.views[phase]
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", value)
        widget.configure(state="disabled")

    def _blank_views(self) -> None:
        for phase in self.views:
            if phase not in {"ARTEX Mirror Lab", "Rapid Guard", "Field Parity",
                             "Real Incidents"}:
                self._set_view(phase, "Load the synthetic case, then select a case on the left.")

    def refresh_real_casebook(self) -> None:
        """Read packaged public facts only; never change a synthetic case store."""
        try:
            summary = get_casebook()
            cases = summary.get("cases", [])
            ids = [row["case_id"] for row in cases
                   if isinstance(row, dict) and isinstance(row.get("case_id"), str)]
            chosen = self.casebook_var.get()
            if chosen not in ids:
                chosen = ids[0] if ids else ""
            detail = get_casebook(chosen) if chosen else None
        except (ValueError, OSError, KeyError) as exc:
            self.casebook_summary = None
            self.casebook_selector.configure(values=[])
            self.casebook_var.set("")
            self._set_view("Real Incidents", real_casebook_text(None))
            self.status.set(f"Real incident casebook unavailable: {_display_text(str(exc), 150)}")
            return
        self.casebook_summary = summary
        self.casebook_selector.configure(values=ids)
        self.casebook_var.set(chosen)
        self._set_view("Real Incidents", real_casebook_text(summary, detail))

    def _select_real_case(self, _event: object = None) -> None:
        if self.casebook_summary is None:
            self.refresh_real_casebook()
            return
        chosen = self.casebook_var.get()
        try:
            detail = get_casebook(chosen)
        except ValueError:
            self._set_view("Real Incidents", real_casebook_text(self.casebook_summary))
            return
        self._set_view("Real Incidents",
                       real_casebook_text(self.casebook_summary, detail))

    def show_real_casebook(self) -> None:
        self.tabs.select(self.tab_frames["Real Incidents"])
        self.status.set(
            "Review cited public incidents. ARTEX attribution confidence varies; "
            "real field parity remains unmeasured."
        )

    def analyze_field_capture(self) -> None:
        """Compare a pinned, private capture without adding it to demo cases."""
        if self._field_busy:
            return
        selected = filedialog.askopenfilename(
            parent=self, title="Select private field capture manifest",
            filetypes=(("JSON manifest", "*.json"),),
        )
        if not selected:
            return
        digest = simpledialog.askstring(
            "Manifest SHA-256",
            "Enter the manifest SHA-256 from an independent trusted record:",
            parent=self,
        )
        if digest is None:
            return
        digest = digest.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            messagebox.showerror(
                "Capture not analyzed", "The manifest digest must be 64 hexadecimal characters.",
                parent=self,
            )
            return
        domain = simpledialog.askstring(
            "Capture security domain",
            "Enter the exact security domain recorded in the manifest:",
            parent=self,
        )
        if domain is None:
            return
        domain = domain.strip()
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", domain):
            messagebox.showerror(
                "Capture not analyzed", "Enter a 1–64 character security domain.",
                parent=self,
            )
            return
        self._field_busy = True
        self.field_button.configure(state="disabled")
        self.field_tab_button.configure(state="disabled")
        self._set_view(
            "Field Parity",
            "FIELD PARITY  ·  OFFLINE REVIEW IN PROGRESS\n"
            "The capture is being checked in memory and replayed into temporary stores.\n"
            "No ARTEX program, live target, or response action is used.",
        )
        self.tabs.select(self.tab_frames["Field Parity"])
        self.status.set("Validating the pinned local capture and comparing defensive detections.")
        Thread(target=self._evaluate_field_capture,
               args=(Path(selected), digest, domain), daemon=True).start()
        self.after(75, self._poll_field_capture)

    def _evaluate_field_capture(self, manifest: Path, digest: str,
                                domain: str) -> None:
        try:
            from counterchain.field_parity import evaluate_manifest

            report = evaluate_manifest(
                manifest, expected_security_domain=domain,
                expected_manifest_sha256=digest,
            )
        except Exception as exc:
            self._field_results.put(("error", f"{type(exc).__name__}: {exc}"))
        else:
            self._field_results.put(("ok", report))

    def _poll_field_capture(self) -> None:
        try:
            kind, value = self._field_results.get_nowait()
        except Empty:
            self.after(75, self._poll_field_capture)
            return
        self._field_busy = False
        self.field_button.configure(state="normal")
        self.field_tab_button.configure(state="normal")
        if kind != "ok" or not isinstance(value, dict):
            self.field_report = None
            self.status.set("Field capture comparison failed; no parity result was accepted.")
            self._set_view("Field Parity", field_parity_text())
            messagebox.showerror(
                "Capture not analyzed", _display_text(str(value), 500), parent=self
            )
            return
        self.field_report = value
        self._set_view("Field Parity", field_parity_text(value))
        parity = value.get("parity")
        parity = parity if isinstance(parity, dict) else {}
        self.status.set(
            "Offline field capture compared; parity status: "
            f"{_display_text(parity.get('status'), 64)}. "
            "Review provenance, missed labels, and original source records."
        )

    def refresh_rapid_guard(self) -> dict[str, Any] | None:
        try:
            snapshot = self.rapid_guard.get_snapshot(offset=0, limit=20)
        except (RapidGuardError, OSError, ValueError) as exc:
            messagebox.showerror("Rapid Guard unavailable", str(exc), parent=self)
            return None
        self._set_view("Rapid Guard", rapid_guard_text(snapshot, self.rapid_replay))
        return snapshot

    def run_rapid_guard_demo(self) -> None:
        try:
            result = replay_rapid_guard(self.rapid_guard)
        except (RapidGuardError, TwinScenarioError, OSError, ValueError) as exc:
            messagebox.showerror("Rapid Guard replay failed", str(exc), parent=self)
            return
        snapshot = result["snapshot"]
        self.rapid_replay = result
        self._set_view("Rapid Guard", rapid_guard_text(snapshot, result))
        self.tabs.select(self.tab_frames["Rapid Guard"])
        self.status.set(
            f"Rapid Guard synthetic replay: {result['eligible_events']} eligible, "
            f"{result['excluded_events']} excluded; {result['accepted']} new, "
            f"{result['duplicates']} duplicate events; "
            f"{snapshot.get('lead_total', 0)} keyed early leads. "
            "No case verdict, ARTEX attribution, target contact, or response action."
        )

    def refresh_lab_runs(self) -> None:
        try:
            listing = self.lab_store.list_runs()
        except LabStoreError as exc:
            messagebox.showerror("Cannot read lab runs", str(exc), parent=self)
            return
        run_ids = [str(item.get("run_id")) for item in listing.get("runs", [])
                   if isinstance(item, dict) and item.get("run_id")]
        self.lab_selector.configure(values=run_ids)
        chosen = self.lab_run_id if self.lab_run_id in run_ids else (run_ids[0] if run_ids else None)
        self.lab_run_var.set(chosen or "")
        if chosen:
            self._load_lab_run(chosen)
        else:
            self.lab_run_id = None
            self._set_view("ARTEX Mirror Lab", lab_text(self.lab_profile, None))

    def _select_lab_run(self, _event: object = None) -> None:
        run_id = self.lab_run_var.get()
        if run_id:
            self._load_lab_run(run_id)

    def _load_lab_run(self, run_id: str) -> None:
        try:
            run = self.lab_store.get_run(run_id)
        except LabStoreError as exc:
            messagebox.showerror("Cannot read lab run", str(exc), parent=self)
            return
        self.lab_run_id = run_id
        self._set_view("ARTEX Mirror Lab", lab_text(self.lab_profile, run))

    def load_lab_run(self) -> None:
        try:
            if LAB_RUN.stat().st_size > 1_048_576:
                raise ValueError("Bundled lab run exceeds 1 MiB")
            fixture = json.loads(LAB_RUN.read_text(encoding="utf-8"))
            if not isinstance(fixture, dict) or not isinstance(fixture.get("manifest"), dict):
                raise ValueError("Bundled lab manifest must be an object")
            observations = fixture.get("observations")
            if not isinstance(observations, list):
                raise ValueError("Bundled lab observations must be a list")
            manifest = dict(fixture["manifest"])
            canonical = json.dumps(
                observations, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
            manifest["capture_sha256"] = hashlib.sha256(canonical).hexdigest()
            result = self.lab_store.ingest_run(manifest, observations)
        except (OSError, ValueError, LabStoreError) as exc:
            messagebox.showerror("Lab run not loaded", str(exc), parent=self)
            return
        self.lab_run_id = str(result.get("run_id", manifest["run_id"]))
        self.refresh_lab_runs()
        self.tabs.select(self.tab_frames["ARTEX Mirror Lab"])
        self.status.set(
            f"Synthetic ARTEX Mirror run {self.lab_run_id} loaded locally; "
            "source records and attribution remain unverified."
        )

    def run_defensive_twin(self) -> dict[str, Any] | None:
        """Execute fixed synthetic templates through both local defender stores."""
        try:
            scenario = load_scenario()
            run = execute_scenario(scenario)
            accepted = duplicates = 0
            for offset in range(0, len(run["events"]), 100):
                result = self.core.ingest_events(run["events"][offset:offset + 100])
                accepted += result["accepted"]
                duplicates += result["duplicates"]
            lab_result = self.lab_store.ingest_run(
                run["lab_manifest"], run["lab_observations"]
            )
        except (OSError, ValueError, CounterChainError, LabStoreError,
                TwinScenarioError) as exc:
            messagebox.showerror("Defensive twin did not run", str(exc), parent=self)
            return None
        self.lab_run_id = str(lab_result["run_id"])
        self.refresh_cases()
        self.refresh_lab_runs()
        self.tabs.select(self.tab_frames["ARTEX Mirror Lab"])
        self.status.set(
            f"ARTEX defensive twin executed fixed synthetic steps: {accepted} new events, "
            f"{duplicates} duplicates, {len(run['lab_observations'])} passive lab observations. "
            "No ARTEX executable, target, or live source was used."
        )
        return scenario

    def _select_guided_case(self, target: str) -> bool:
        """Find the fixed twin's cloud case in bounded pages, even in an old DB."""
        for offset in range(0, 1000, 100):
            listing = self.core.list_incidents(offset=offset, limit=100)
            for case in listing.get("incidents", []):
                entity = case.get("entity")
                if not isinstance(entity, dict) or entity.get("target") != target:
                    continue
                incident_id = str(case["incident_id"])
                if not self.cases.exists(incident_id):
                    self.cases.insert("", 0, iid=incident_id, values=(
                        case.get("review_priority", "?"),
                        case.get("status", "?"),
                        _entity_short(entity)[:80],
                    ))
                self.cases.selection_set(incident_id)
                self.cases.focus(incident_id)
                self.cases.see(incident_id)
                self._load_case(incident_id)
                return True
            if listing.get("next_offset") is None:
                break
        return False

    def start_guided_mission(self) -> None:
        """One-click safe walkthrough; it never invokes a real response route."""
        scenario = self.run_defensive_twin()
        if scenario is None:
            return
        try:
            found = self._select_guided_case(str(scenario["cloud_target"]))
        except (CounterChainError, KeyError, ValueError) as exc:
            messagebox.showerror("Guided case unavailable", str(exc), parent=self)
            return
        if not found:
            messagebox.showerror(
                "Guided case unavailable",
                "The synthetic cloud case was not found in the first 1,000 local cases. "
                "The twin loaded, but the guided walk did not start.",
                parent=self,
            )
            return
        self.guide_active = True
        self.guide_index = 0
        self._show_guided_phase()

    def _show_guided_phase(self, *, select_tab: bool = True) -> None:
        if not self.guide_active:
            return
        phase = GUIDED_PHASES[self.guide_index]
        self.guide_progress.set(
            f"GUIDED MISSION  ·  {self.guide_index + 1}/{len(GUIDED_PHASES)}  ·  {phase}"
        )
        self.guide_instruction.set(guided_stage_note(phase))
        self.guide_back.configure(
            state="normal" if self.guide_index > 0 else "disabled"
        )
        self.guide_next.configure(
            state="normal" if self.guide_index < len(GUIDED_PHASES) - 1 else "disabled"
        )
        if select_tab:
            self.tabs.select(self.tab_frames[phase])
        self.status.set(
            f"Guided mission {self.guide_index + 1}/{len(GUIDED_PHASES)}: {phase}. "
            "Review cited synthetic evidence; AI and ARTEX attribution remain unproven."
        )

    def _tab_changed(self, _event: object = None) -> None:
        if not self.guide_active:
            return
        phase = self.tabs.tab(self.tabs.select(), "text")
        if phase in GUIDED_PHASES:
            self.guide_index = GUIDED_PHASES.index(phase)
            self._show_guided_phase(select_tab=False)
        else:
            self.guide_instruction.set(
                "Reference view: inspect supplied context, then return to a defender phase. "
                "The guided mission performs no external action."
            )

    def move_guided_phase(self, direction: int) -> None:
        if not self.guide_active:
            self.status.set("Start the guided mission to walk the five defender phases.")
            return
        self.guide_index = max(
            0, min(len(GUIDED_PHASES) - 1, self.guide_index + direction)
        )
        self._show_guided_phase()

    def show_mission_brief(self) -> None:
        if self.current_incident is None:
            messagebox.showinfo(
                "No case selected", "Start the guided mission or select a synthetic case.",
                parent=self,
            )
            return
        try:
            coverage = self.core.get_coverage()
        except CounterChainError as exc:
            messagebox.showerror("Brief unavailable", str(exc), parent=self)
            return
        popup = tk.Toplevel(self)
        popup.title("CITADEL · cited mission brief")
        popup.geometry("900x650")
        frame = ttk.Frame(popup, padding=12)
        frame.pack(fill="both", expand=True)
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        text = tk.Text(frame, wrap="word", font=("TkFixedFont", 10))
        text.grid(row=0, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(frame, orient="vertical", command=text.yview)
        scroll.grid(row=0, column=1, sticky="ns")
        text.configure(yscrollcommand=scroll.set)
        text.insert("1.0", mission_brief_text(
            self.current_incident, coverage, self.current_expert
        ))
        text.configure(state="disabled")
        ttk.Button(frame, text="Close", command=popup.destroy).grid(
            row=1, column=0, sticky="e", pady=(8, 0)
        )

    def load_identity_dossier(self) -> None:
        """Demonstrate evidence gating with bundled, explicitly invented metadata."""
        if not self.selected_id or not self.current_incident:
            messagebox.showinfo(
                "No case selected", "Load and select a synthetic case first.", parent=self
            )
            return
        try:
            if IDENTITY_FIXTURE.stat().st_size > 1_048_576:
                raise ValueError("Bundled identity fixture exceeds 1 MiB")
            fixture = json.loads(IDENTITY_FIXTURE.read_text(encoding="utf-8"))
            if not isinstance(fixture, dict):
                raise ValueError("Bundled identity fixture must be an object")
            existing = self.identity_store.get_dossier(self.selected_id)
            # Reuse the first stored demo timestamp so a partial load can be
            # replayed even if later events move the incident's first_seen.
            reference = (existing["observations"][0]["observed_at"]
                         if existing["observation_count"] else
                         self.current_incident["first_seen"])
            observations, reviews = prepare_synthetic_identity_fixture(
                fixture, self.selected_id, reference
            )
            added = 0
            for item in observations:
                result = self.identity_store.ingest_observation(
                    item["record"], item["collector_id"]
                )
                added += bool(result["accepted"])
            for review in reviews:
                self.identity_store.review_observation(**review)
            dossier = self.identity_store.get_dossier(self.selected_id)
        except (OSError, KeyError, TypeError, ValueError, AttributionError) as exc:
            messagebox.showerror("Identity dossier not loaded", str(exc), parent=self)
            return
        self._set_view("ARTEX Identity", identity_text(self.current_incident, dossier))
        self.tabs.select(self.tab_frames["ARTEX Identity"])
        self.status.set(
            f"Synthetic identity dossier: {added} new observation(s). "
            "Original ARTEX remains unproven; BaaRai is a simulated reviewer claim."
        )

    def _load_scenario(self, path: Path, label: str) -> None:
        try:
            if path.stat().st_size > 1_048_576:
                raise ValueError("Bundled demo file exceeds 1 MiB")
            rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
                    if line.strip()]
            result = self.core.ingest_events(rows)
        except (OSError, ValueError, CounterChainError) as exc:
            messagebox.showerror("Demo load failed", str(exc), parent=self)
            self.status.set("Could not load synthetic case.")
            return
        self.status.set(
            f"{label}: {result.get('accepted', 0)} new events, "
            f"{result.get('duplicates', 0)} duplicates. No live sources were touched."
        )
        self.refresh_cases(keep_status=True)

    def load_demo(self) -> None:
        self._load_scenario(DEMO_EVENTS, "Attack-like synthetic replay")

    def load_benign(self) -> None:
        self._load_scenario(BENIGN_EVENTS, "Benign synthetic baseline")

    def load_fbi(self) -> None:
        self._load_scenario(FBI_EVENTS, "FBI-profile synthetic telemetry replay")

    def load_microsoft(self) -> None:
        self._load_scenario(
            MICROSOFT_EVENTS, "Microsoft-reported adaptive retry synthetic replay"
        )

    def load_microsoft_web(self) -> None:
        self._load_scenario(
            MICROSOFT_WEB_EVENTS,
            "Microsoft web path/error hunt synthetic replay; approved crawlers can match",
        )

    def load_demo_coverage(self) -> None:
        try:
            existing = self.core.get_coverage().get("expected_feeds") or []
            if existing and not messagebox.askyesno(
                "Replace demo feed manifest",
                "Replace the current expected-feed manifest with synthetic demo entries?",
                parent=self,
            ):
                return
            self.core.set_expected_feeds(DEMO_FEEDS, "demo-operator")
            now = datetime.now(timezone.utc)
            self.core.record_feed_heartbeat(
                "demo-splunk-web", now.isoformat().replace("+00:00", "Z"), "demo-operator"
            )
            self.core.record_feed_heartbeat(
                "demo-cloud-audit",
                (now - timedelta(minutes=20)).isoformat().replace("+00:00", "Z"),
                "demo-operator",
            )
        except (CounterChainError, OSError, ValueError) as exc:
            messagebox.showerror("Coverage setup failed", str(exc), parent=self)
            return
        self.status.set(
            "Synthetic coverage manifest loaded: Splunk heartbeat observed, "
            "cloud audit heartbeat stale. Completeness remains unknown."
        )
        if self.selected_id:
            self._load_case(self.selected_id)

    def refresh_cases(self, keep_status: bool = False) -> None:
        try:
            listing = self.core.list_incidents(limit=50)
        except CounterChainError as exc:
            messagebox.showerror("Cannot read cases", str(exc), parent=self)
            return
        wanted = self.selected_id
        self.cases.delete(*self.cases.get_children())
        for incident in listing.get("incidents", []):
            incident_id = str(incident.get("incident_id", ""))
            if not incident_id:
                continue
            self.cases.insert("", "end", iid=incident_id, values=(
                incident.get("review_priority", "?"), incident.get("status", "?"),
                _entity_short(incident.get("entity", "?"))[:80],
            ))
        ids = self.cases.get_children()
        self.metrics.set(
            f"LOCAL DEMO  ·  {listing.get('total', len(ids))} case(s)  ·  "
            "Review source event IDs before any real action"
        )
        if ids:
            chosen = wanted if wanted in ids else ids[0]
            self.cases.selection_set(chosen)
            self.cases.focus(chosen)
            self._load_case(chosen)
        else:
            self.selected_id = None
            self.current_incident = None
            self.current_expert = None
            self._blank_views()
        if not keep_status:
            self.status.set(f"{len(ids)} synthetic case(s) in local SQLite database.")

    def _select_case(self, _event: object = None) -> None:
        selected = self.cases.selection()
        if selected:
            self._load_case(str(selected[0]))

    def _load_case(self, incident_id: str) -> None:
        try:
            incident = self.core.get_incident(incident_id)
            coverage = self.core.get_coverage()
            expert = self.core.get_expert_assessment(incident_id)
            playbook_method = getattr(self.core, "get_defense_playbook", None)
            playbook = playbook_method() if callable(playbook_method) else None
            dossier = self.identity_store.get_dossier(incident_id)
        except (CounterChainError, AttributionError, ValueError) as exc:
            messagebox.showerror("Cannot read case", str(exc), parent=self)
            return
        self.selected_id = incident_id
        self.current_incident = incident
        self.current_expert = expert
        self._set_view("Observe", observe_text(incident, coverage))
        self._set_view("Protect", protect_text(incident))
        self._set_view("Detect", detect_text(incident))
        self._set_view("Expert System", expert_assessment_text(expert))
        self._set_view("ARTEX Identity", identity_text(incident, dossier))
        self._set_view("ARTEX Defender Kill Chain", artex_lens_text(incident, playbook))
        self._set_view("Respond", respond_text(incident))
        self._set_view("Recover", recover_text(incident))
        cards = [str(card.get("card_id")) for card in incident.get("action_cards", [])
                 if isinstance(card, dict) and card.get("phase") == "respond"]
        self.card_selector.configure(values=cards)
        self.card_var.set(cards[0] if cards else "")

    def record_decision(self, decision: str) -> None:
        if self.selected_id is None or not self.card_var.get():
            messagebox.showinfo("No action card", "Select a case with a response action card.", parent=self)
            return
        cards = self.current_incident.get("action_cards", []) if self.current_incident else []
        displayed_card = next(
            (card for card in cards if isinstance(card, dict)
             and card.get("card_id") == self.card_var.get()), None
        )
        if not displayed_card or "proposal_revision" not in displayed_card or "idempotency_key" not in displayed_card:
            messagebox.showerror("Card unavailable", "Reload the case and review its current response card.", parent=self)
            return
        try:
            result = self.core.record_response_decision(
                self.selected_id, self.card_var.get(), decision,
                self.approver_var.get().strip(), self.decision_note.get().strip(),
                expected_proposal_revision=displayed_card["proposal_revision"],
                expected_idempotency_key=displayed_card["idempotency_key"],
            )
        except (CounterChainError, ValueError) as exc:
            if isinstance(exc, CounterChainError) and exc.code == "stale_proposal":
                messagebox.showerror(
                    "Case changed",
                    "The response proposal changed. Reload the case and review the new card before deciding.",
                    parent=self,
                )
                self.refresh_cases()
            else:
                messagebox.showerror("Decision not recorded", str(exc), parent=self)
            return
        self.status.set(
            f"Simulated {decision} recorded locally. "
            f"Case status: {result.get('incident_status', 'see Respond tab')}."
        )
        self.refresh_cases(keep_status=True)
        self.tabs.select(self.tab_frames["Respond"])

    def record_check(self, passed: bool) -> None:
        if self.selected_id is None:
            messagebox.showinfo("No case", "Load and select a synthetic case first.", parent=self)
            return
        check_id = self.check_var.get()
        if check_id not in CHECK_LABELS:
            messagebox.showerror("Invalid check", "Select a listed recovery check.", parent=self)
            return
        evidence_ref = self.evidence_var.get().strip()
        if evidence_ref == "synthetic-demo-observation":
            evidence_ref = f"synthetic-demo:{check_id}"
        try:
            result = self.core.record_recovery_check(
                self.selected_id, check_id, passed, self.verifier_var.get().strip(),
                evidence_ref, datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            )
        except (CounterChainError, ValueError) as exc:
            messagebox.showerror("Recovery check not recorded", str(exc), parent=self)
            return
        self.status.set(
            f"Simulated {check_id} {'pass' if passed else 'fail'} recorded locally. "
            f"Case status: {result.get('incident_status', 'see Recover tab')}."
        )
        self.refresh_cases(keep_status=True)
        self.tabs.select(self.tab_frames["Recover"])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB,
                        help="Local demo SQLite file (default: beside this script)")
    args = parser.parse_args()
    CounterChainDemo(args.db).mainloop()


if __name__ == "__main__":
    main()
