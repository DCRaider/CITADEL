#!/usr/bin/env python3
"""Offline ARTEX Mirror evaluation with explicit lookalike controls.

Only bundled synthetic events are used. A passing run verifies deterministic
behavior and uncertainty handling; it cannot measure field accuracy or prove
that an operator used ARTEX or AI.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from .core import CounterChain
from .detector import RULE_VERSION


PACKAGE = Path(__file__).resolve().parent
API_RULE = "FBI_API_RECORD_SEQUENCE"
CLOUD_RULE = "FBI_CLOUD_CAPABILITY_SPREAD"
BLOB_RULE = "FBI_BLOB_TEST_WRITE_DELETE"
MICROSOFT_RULE = "MICROSOFT_CLOUD_API_VERSION_RETRY"
WEB_BURST_RULE = "MSFT_WEB_PATH_4XX_BURST"
PROGRESSION_RULE = "CLOUD_CAPABILITY_PRIVILEGE_SECRET_SEQUENCE"
BEHAVIOR_RULES = frozenset({
    API_RULE, CLOUD_RULE, BLOB_RULE, MICROSOFT_RULE, WEB_BURST_RULE,
    PROGRESSION_RULE,
})
SOURCES = (
    "https://www.ic3.gov/CSA/2026/261113.pdf",
    "https://www.microsoft.com/en-us/security/blog/2026/11/05/"
    "threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets/",
    "https://www.microsoft.com/en-us/security/blog/2026/11/25/"
    "what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/",
)


@dataclass(frozen=True)
class Scenario:
    scenario_id: str
    context_label: str
    rows: tuple[dict, ...]
    expected_behavior_rules: frozenset[str]
    expected_cases: int
    note: str


def _fixture(name: str) -> list[dict]:
    return [
        json.loads(line)
        for line in (PACKAGE / name).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _shift(row: dict, seconds: int) -> dict:
    shifted = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
    return {
        **row,
        "timestamp": (shifted + timedelta(seconds=seconds)).isoformat()
        .replace("+00:00", "Z"),
    }


def _web_burst() -> list[dict]:
    """A synthetic 100-path/50-error hunt window; no real traffic is sent."""
    start = datetime(2026, 11, 28, 19, tzinfo=timezone.utc)
    return [{
        "event_id": f"web-burst-{number:03d}",
        "timestamp": (start + timedelta(milliseconds=100 * number))
        .isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "event_type": "web_request",
        "source_ip": "192.0.2.250",
        "target": "portal.synthetic.invalid",
        "path": f"/probe/{number:03d}",
        "http_status": 404 if number < 50 else 200,
        "source": "synthetic_waf",
        "raw_ref": f"synthetic:web-burst-{number:03d}",
    } for number in range(100)]


def _cloud_progression() -> list[dict]:
    """Fixed synthetic audit sequence; no cloud API or ARTEX code is invoked."""
    start = datetime(2026, 11, 28, 20, tzinfo=timezone.utc)
    checks = (
        ("dry_run", "DryRunInstances", "failure"),
        ("arm_validate", "Microsoft.Resources/deployments/validate/action", "success"),
        ("blob_test_write", "PutBlob", "success"),
        ("kudu_check", "KuduCheck", "failure"),
    )
    common = {
        "target": "cloud-progression.synthetic.invalid", "actor": "synthetic-operator",
        "source": "synthetic_cloud_audit", "source_index": "cloud-operations",
    }
    rows = [{
        **common, "event_id": f"progression-cap-{number}",
        "timestamp": (start + timedelta(seconds=number))
        .isoformat().replace("+00:00", "Z"),
        "event_type": "cloud_capability_check", "check_kind": kind,
        "action": action, "outcome": outcome,
        "source_type": "control_audit",
        **({"object_id": "synthetic/probe-object"}
           if kind == "blob_test_write" else {}),
    } for number, (kind, action, outcome) in enumerate(checks)]
    rows.extend(({
        **common, "event_id": "progression-change",
        "timestamp": (start + timedelta(seconds=20)).isoformat().replace("+00:00", "Z"),
        "event_type": "sensitive_action", "action": "CreateAccessKey",
        "outcome": "success", "source_type": "control_audit",
    }, {
        **common, "event_id": "progression-read",
        "timestamp": (start + timedelta(seconds=25)).isoformat().replace("+00:00", "Z"),
        "event_type": "cloud_api", "action": "GetSecretValue",
        "outcome": "success", "source_type": "data_audit",
    }))
    return rows


def scenarios() -> tuple[Scenario, ...]:
    """Define review cases independent of detector implementation details."""
    fixture = _fixture("demo_fbi_events.jsonl")
    api = fixture[:8]
    cloud = fixture[8:]
    failed_api = [{**row, "outcome": "failure"} for row in api]
    slow_api = [
        _shift(row, number * 10 - number * 3)
        for number, row in enumerate(api)
    ]
    split_sessions = [
        {**row, "session_id": "second-session" if number >= 4 else row["session_id"]}
        for number, row in enumerate(api)
    ]
    different_object = [
        cloud[1], {**cloud[2], "object_id": "container/other-object"}
    ]
    one_kind = [
        {**row, "check_kind": "dry_run"} for row in cloud
    ]
    microsoft = _fixture("demo_microsoft_events.jsonl")
    same_version = [
        microsoft[0],
        {**microsoft[1], "api_version": microsoft[0]["api_version"]},
    ]
    header_only = [{
        "event_id": "header-only", "timestamp": "2026-11-28T18:00:00Z",
        "event_type": "web_request", "source_ip": "192.0.2.200",
        "target": "synthetic.example.test", "path": "/",
        "source": "synthetic_waf", "user_agent": "artex-enrich/1.0",
    }]
    web_burst = _web_burst()
    web_99_paths = [
        {**row, "path": web_burst[0]["path"]} if number == 99 else row
        for number, row in enumerate(web_burst)
    ]
    web_49_errors = [
        {**row, "http_status": 200} if number == 49 else row
        for number, row in enumerate(web_burst)
    ]
    web_split_source = [
        {**row, "source": "another_synthetic_waf"} if number >= 50 else row
        for number, row in enumerate(web_burst)
    ]
    progression = _cloud_progression()
    progression_three_checks = progression[:3] + progression[4:]
    progression_split_source = [
        {**row, "source": "other_cloud_collector"} if number >= 4 else row
        for number, row in enumerate(progression)
    ]
    progression_split_actor = [
        {**row, "actor": "second-synthetic-operator"} if number >= 4 else row
        for number, row in enumerate(progression)
    ]
    return (
        Scenario(
            "routine_baseline", "synthetic routine operations",
            tuple(_fixture("demo_benign_events.jsonl")), frozenset(), 0,
            "A clean result here says only that these supplied records did not match.",
        ),
        Scenario(
            "api_sequence_pattern", "synthetic FBI-described behavior",
            tuple(api), frozenset({API_RULE}), 1,
            "Eight rapid consecutive API record requests; records returned are unknown.",
        ),
        Scenario(
            "api_authorized_lookalike", "hypothetical authorized pagination",
            tuple(api), frozenset({API_RULE}), 1,
            "Identical telemetry to api_sequence_pattern; authorization is external context.",
        ),
        Scenario(
            "api_failed_only", "synthetic denied API lookups",
            tuple(failed_api), frozenset({API_RULE}), 1,
            "The same rule fires on failed requests; it cannot assert record disclosure.",
        ),
        Scenario(
            "api_slow_control", "synthetic slow pagination",
            tuple(slow_api), frozenset(), 0,
            "Eight consecutive values exceed the local 60-second window.",
        ),
        Scenario(
            "api_split_session_control", "synthetic separate sessions",
            tuple(split_sessions), frozenset(), 0,
            "Two sessions have only four consecutive requests each.",
        ),
        Scenario(
            "cloud_probe_pattern", "synthetic FBI-described behavior",
            tuple(cloud), frozenset({CLOUD_RULE, BLOB_RULE}), 1,
            "Distinct capability checks include a same-object write/delete pair.",
        ),
        Scenario(
            "cloud_authorized_lookalike", "hypothetical approved deployment",
            tuple(cloud), frozenset({CLOUD_RULE, BLOB_RULE}), 1,
            "Identical telemetry to cloud_probe_pattern; change approval is external context.",
        ),
        Scenario(
            "blob_different_object_control", "synthetic unrelated object operations",
            tuple(different_object), frozenset(), 0,
            "The write and delete refer to different object IDs.",
        ),
        Scenario(
            "cloud_single_kind_control", "synthetic one-kind validation",
            tuple(one_kind), frozenset(), 0,
            "Four actions share one check kind and have no blob test pair.",
        ),
        Scenario(
            "cloud_progression_pattern", "synthetic multi-stage cloud audit",
            tuple(progression), frozenset({CLOUD_RULE, PROGRESSION_RULE}), 1,
            "Allowlisted capability checks precede a successful change and secret read.",
        ),
        Scenario(
            "cloud_progression_authorized_lookalike", "hypothetical approved deployment",
            tuple(progression), frozenset({CLOUD_RULE, PROGRESSION_RULE}), 1,
            "Identical records may reflect an authorized change and secret use.",
        ),
        Scenario(
            "cloud_progression_three_checks_control", "synthetic threshold miss",
            tuple(progression_three_checks), frozenset(), 1,
            "Three check/action pairs do not satisfy the four-pair rule.",
        ),
        Scenario(
            "cloud_progression_split_source_control", "synthetic separate collectors",
            tuple(progression_split_source), frozenset({CLOUD_RULE}), 1,
            "A source split blocks the strict multi-stage join.",
        ),
        Scenario(
            "cloud_progression_split_actor_control", "synthetic separate actors",
            tuple(progression_split_actor), frozenset({CLOUD_RULE}), 2,
            "An actor split blocks the strict multi-stage join.",
        ),
        Scenario(
            "cloud_version_retry_pattern", "synthetic Microsoft-reported behavior",
            tuple(microsoft), frozenset({MICROSOFT_RULE}), 1,
            "HTTP 400 followed by HTTP 200 after an API version correction.",
        ),
        Scenario(
            "cloud_version_authorized_lookalike", "hypothetical approved integration",
            tuple(microsoft), frozenset({MICROSOFT_RULE}), 1,
            "Identical telemetry can reflect a legitimate integration correction.",
        ),
        Scenario(
            "cloud_same_version_control", "synthetic unchanged API version",
            tuple(same_version), frozenset(), 0,
            "A 400-to-200 retry without a version change does not meet this rule.",
        ),
        Scenario(
            "reported_header_only_control", "synthetic spoofable tool header",
            tuple(header_only), frozenset(), 0,
            "A reported default header alone creates no case or ARTEX attribution.",
        ),
        Scenario(
            "web_path_error_burst", "synthetic Microsoft hunt behavior",
            tuple(web_burst), frozenset({WEB_BURST_RULE}), 1,
            "One source and IP requests 100 distinct paths with 50 HTTP 4xx in 60 seconds.",
        ),
        Scenario(
            "web_burst_authorized_lookalike", "hypothetical approved scanner",
            tuple(web_burst), frozenset({WEB_BURST_RULE}), 1,
            "Identical web telemetry could be a sanctioned scanner.",
        ),
        Scenario(
            "web_99_paths_control", "synthetic path threshold control",
            tuple(web_99_paths), frozenset(), 1,
            "The generic web rule may fire, but the specific 100-path hunt must not.",
        ),
        Scenario(
            "web_49_errors_control", "synthetic error threshold control",
            tuple(web_49_errors), frozenset(), 1,
            "The generic web rule may fire, but 49 HTTP 4xx misses the hunt threshold.",
        ),
        Scenario(
            "web_split_source_control", "synthetic separate WAF sources",
            tuple(web_split_source), frozenset(), 1,
            "Neither source alone has 100 paths; the generic case may still appear.",
        ),
    )


def _capture_sha256(rows: tuple[dict, ...]) -> str:
    encoded = json.dumps(
        rows, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def evaluate() -> dict:
    results = []
    for scenario in scenarios():
        with TemporaryDirectory(prefix="counterchain-evaluation-") as directory:
            chain = CounterChain(
                Path(directory) / "cases.sqlite", security_domain="evaluation"
            )
            accepted = 0
            for index in range(0, len(scenario.rows), 100):
                accepted += chain.ingest_events(list(scenario.rows[index:index + 100]))[
                    "accepted"
                ]
            summaries = chain.list_incidents()["incidents"]
            cases = [chain.get_incident(item["incident_id"]) for item in summaries]
            findings = [finding for case in cases for finding in case["findings"]]
            actual_rules = {finding["rule_id"] for finding in findings} & BEHAVIOR_RULES
            submitted_ids = {row["event_id"] for row in scenario.rows}
            citations_valid = all(
                set(finding["evidence_event_ids"]) <= submitted_ids
                and finding["evidence_event_ids"]
                and finding.get("rule_version") == RULE_VERSION
                for finding in findings
            )
            attribution_unproven = all(
                case["artex_lens"]["attribution"] == "unproven" for case in cases
            )
            unsupported_stages_unknown = all(
                stage["status"] == "unknown"
                for case in cases for stage in case["artex_lens"]["stages"]
                if stage["stage_id"] in {
                    "identity_use", "vendor_cross_tenant", "artifact_integrity",
                }
            )
            coverage_unknown = chain.get_coverage()["status"] == "unknown"
            passed = (
                accepted == len(scenario.rows)
                and actual_rules == scenario.expected_behavior_rules
                and len(cases) == scenario.expected_cases
                and citations_valid
                and attribution_unproven
                and unsupported_stages_unknown
                and coverage_unknown
            )
            results.append({
                "scenario_id": scenario.scenario_id,
                "context_label": scenario.context_label,
                "event_count": len(scenario.rows),
                "capture_sha256": _capture_sha256(scenario.rows),
                "expected_behavior_rules": sorted(scenario.expected_behavior_rules),
                "observed_behavior_rules": sorted(actual_rules),
                "expected_cases": scenario.expected_cases,
                "observed_cases": len(cases),
                "citations_valid": citations_valid,
                "attribution_unproven": attribution_unproven,
                "unsupported_stages_unknown": unsupported_stages_unknown,
                "coverage_unknown": coverage_unknown,
                "passed": passed,
                "note": scenario.note,
            })

    by_id = {item["scenario_id"]: item for item in results}
    identical_lookalikes = (
        by_id["api_sequence_pattern"]["capture_sha256"]
        == by_id["api_authorized_lookalike"]["capture_sha256"]
        and by_id["cloud_probe_pattern"]["capture_sha256"]
        == by_id["cloud_authorized_lookalike"]["capture_sha256"]
        and by_id["cloud_version_retry_pattern"]["capture_sha256"]
        == by_id["cloud_version_authorized_lookalike"]["capture_sha256"]
        and by_id["web_path_error_burst"]["capture_sha256"]
        == by_id["web_burst_authorized_lookalike"]["capture_sha256"]
        and by_id["cloud_progression_pattern"]["capture_sha256"]
        == by_id["cloud_progression_authorized_lookalike"]["capture_sha256"]
    )
    return {
        "evaluation_id": "artex-mirror-offline-2026-11-28",
        "rule_version": RULE_VERSION,
        "behavior_sources": list(SOURCES),
        "scenario_count": len(results),
        "passed_count": sum(item["passed"] for item in results),
        "all_passed": all(item["passed"] for item in results) and identical_lookalikes,
        "identical_authorized_lookalikes": identical_lookalikes,
        "verified_original_artex_samples": 0,
        "real_world_precision": None,
        "real_world_recall": None,
        "ai_or_artex_attribution_accuracy": None,
        "interpretation": (
            "This verifies local behavior and cited-evidence boundaries on synthetic "
            "inputs. Identical authorized and suspicious contexts trigger identical "
            "findings; independent identity, change, and forensic evidence is required "
            "for an intrusion or ARTEX attribution verdict."
        ),
        "scenarios": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Print machine-readable report")
    args = parser.parse_args()
    report = evaluate()
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True))
    else:
        print(
            f"ARTEX Mirror offline evaluation: {report['passed_count']}/"
            f"{report['scenario_count']} scenarios passed"
        )
        for scenario in report["scenarios"]:
            print(
                f"{'PASS' if scenario['passed'] else 'FAIL'} "
                f"{scenario['scenario_id']}: "
                f"{','.join(scenario['observed_behavior_rules']) or 'no behavior rule'}; "
                f"{scenario['observed_cases']} case(s)"
            )
        print("Original ARTEX samples: 0; field precision/recall: not measured")
        print(report["interpretation"])
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
