"""Execute a bounded ARTEX-informed *defensive* scenario in memory.

The interpreter has five fixed telemetry templates. It opens no socket, starts
no process, loads no third-party code, and never accesses the named targets.
Its events and lab observations are synthetic training inputs, not an ARTEX
capture or evidence that ARTEX was used. A caller may feed the returned events
to CounterChain and the returned manifest/observations to LabStore.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys
import tempfile
from typing import Any

from .advisory_profile import get_artex_profile
from .core import CounterChain
from .lab_store import LabStore
from .schema import normalize_event


SCHEMA_VERSION = "1.0"
ENGINE_VERSION = "2026-11-28.1"
MAX_STEPS = 8
MAX_EVENTS = 128
MAX_SCENARIO_BYTES = 16_384
STEP_KINDS = frozenset({
    "web_path_error_hunt", "api_record_sequence", "cloud_capability_checks",
    "cloud_api_version_retry", "privilege_then_read",
})
SCENARIO_FIELDS = frozenset({
    "schema_version", "scenario_id", "run_id", "started_at", "web_target",
    "cloud_target", "source_ip", "actor", "steps",
})
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,47}\Z")
UTC = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z\Z")
DOCUMENTATION_NETS = tuple(ipaddress.ip_network(net) for net in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
))
DEFAULT_SCENARIO = Path(__file__).with_name("demo_defensive_twin_scenario.json")


class TwinScenarioError(ValueError):
    """A declarative synthetic scenario violates the fixed interpreter schema."""


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _hash(value: object) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise TwinScenarioError("Scenario has a duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise TwinScenarioError(f"Scenario contains a non-finite number: {value}")


def _timestamp(start: datetime, seconds: float) -> str:
    return (start + timedelta(seconds=seconds)).isoformat(
        timespec="microseconds"
    ).replace("+00:00", "Z")


def _scenario(value: object) -> tuple[dict[str, Any], datetime]:
    if type(value) is not dict or set(value) != SCENARIO_FIELDS:
        raise TwinScenarioError("Scenario fields do not match the defensive twin schema")
    try:
        encoded_size = len(_canonical(value))
    except (TypeError, ValueError, RecursionError) as exc:
        raise TwinScenarioError("Scenario is not bounded JSON data") from exc
    if encoded_size > MAX_SCENARIO_BYTES:
        raise TwinScenarioError("Scenario exceeds size limit")
    if value["schema_version"] != SCHEMA_VERSION:
        raise TwinScenarioError("Unsupported scenario schema version")
    for field in ("scenario_id", "run_id"):
        if type(value[field]) is not str or ID.fullmatch(value[field]) is None:
            raise TwinScenarioError(f"{field} must be a bounded identifier")
    stamp = value["started_at"]
    if type(stamp) is not str or UTC.fullmatch(stamp) is None:
        raise TwinScenarioError("started_at must be a UTC Z timestamp")
    try:
        start = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except ValueError as exc:
        raise TwinScenarioError("started_at is invalid") from exc
    if start.tzinfo != timezone.utc:
        raise TwinScenarioError("started_at must be UTC")
    if start.year >= 9999:
        raise TwinScenarioError("started_at exceeds supported synthetic window")
    for field in ("web_target", "cloud_target"):
        target = value[field]
        if (type(target) is not str or len(target) > 128 or
                not re.fullmatch(r"[a-z0-9][a-z0-9.-]*\.demo\.invalid", target)):
            raise TwinScenarioError(f"{field} must be a synthetic .demo.invalid name")
    if value["web_target"] == value["cloud_target"]:
        raise TwinScenarioError("web_target and cloud_target must differ")
    try:
        address = ipaddress.ip_address(value["source_ip"])
    except (ValueError, TypeError) as exc:
        raise TwinScenarioError("source_ip must be a documentation IP") from exc
    if not any(address in net for net in DOCUMENTATION_NETS):
        raise TwinScenarioError("source_ip must be a documentation IP")
    actor = value["actor"]
    if (type(actor) is not str or len(actor) > 128 or
            not actor.startswith("simulated/") or
            not re.fullmatch(r"simulated/[A-Za-z0-9_.-]+", actor)):
        raise TwinScenarioError("actor must be a bounded simulated identity")
    steps = value["steps"]
    if type(steps) is not list or not 1 <= len(steps) <= MAX_STEPS:
        raise TwinScenarioError("Scenario must have 1 to 8 fixed steps")
    seen: set[str] = set()
    previous = -1
    for step in steps:
        if type(step) is not dict or set(step) != {"kind", "at_seconds"}:
            raise TwinScenarioError("Step fields do not match the fixed schema")
        kind, at = step["kind"], step["at_seconds"]
        if type(kind) is not str or kind not in STEP_KINDS or kind in seen:
            raise TwinScenarioError("Step kind is unknown or repeated")
        if type(at) is not int or not 0 <= at <= 600 or at <= previous:
            raise TwinScenarioError("Step offsets must increase within 10 minutes")
        seen.add(kind)
        previous = at
    return value, start


def _event(base: dict[str, Any], *, run_id: str, event_id: str,
           timestamp: str) -> dict[str, Any]:
    row = {
        "event_id": f"twin-{run_id}-{event_id}",
        "timestamp": timestamp,
        "query_version": "defensive-twin-v1",
        "raw_ref": f"synthetic:twin:{run_id}:{event_id}",
        **base,
    }
    row["source_record_sha256"] = _hash(row)
    return normalize_event(row)


def _lab_outcome(event: dict[str, Any]) -> str:
    if event.get("outcome") in {"success", "failure"}:
        return event["outcome"]
    status = event.get("http_status")
    return "failure" if isinstance(status, int) and status >= 400 else "success"


def _web_hunt(config: dict, start: datetime, at: int) -> list[dict]:
    return [_event({
        "event_type": "web_request", "source_ip": config["source_ip"],
        "target": config["web_target"], "path": f"/synthetic/path/{number:03d}",
        "http_status": 404 if number < 50 else 200,
        "source": "synthetic_twin_waf", "source_index": "twin_web",
        "source_type": "http_access", "user_agent": "DefensiveTwinSynthetic/1.0",
    }, run_id=config["run_id"], event_id=f"web-{number:03d}",
        timestamp=_timestamp(start, at + number / 2))
        for number in range(100)]


def _api_sequence(config: dict, start: datetime, at: int) -> list[dict]:
    return [_event({
        "event_type": "api_request", "source_ip": config["source_ip"],
        "target": config["web_target"], "path": "/api/synthetic-records",
        "session_id": f"twin-session-{config['run_id']}",
        "record_sequence": 1200 + number, "outcome": "success",
        "http_status": 200, "source": "synthetic_twin_api",
        "source_index": "twin_api", "source_type": "api_access",
    }, run_id=config["run_id"], event_id=f"api-{number:03d}",
        timestamp=_timestamp(start, at + number * 3))
        for number in range(8)]


def _capability_checks(config: dict, start: datetime, at: int) -> list[dict]:
    checks = (
        ("dry_run", "SyntheticIamValidate", "failure", None),
        ("arm_validate", "SyntheticDeployValidate", "success", None),
        ("blob_test_write", "SyntheticBlobWrite", "success", "synthetic/probe-object"),
        ("blob_test_delete", "SyntheticBlobDelete", "success", "synthetic/probe-object"),
        ("kudu_check", "SyntheticKuduCheck", "failure", None),
    )
    output = []
    for number, (kind, action, outcome, object_id) in enumerate(checks):
        base = {
            "event_type": "cloud_capability_check", "target": config["cloud_target"],
            "actor": config["actor"], "action": action, "check_kind": kind,
            "outcome": outcome, "source": "synthetic_twin_cloud",
            "source_index": "twin_cloud", "source_type": "control_audit",
        }
        if object_id is not None:
            base["object_id"] = object_id
        output.append(_event(base, run_id=config["run_id"],
                             event_id=f"cap-{number:03d}",
                             timestamp=_timestamp(start, at + number / 5)))
    return output


def _version_retry(config: dict, start: datetime, at: int) -> list[dict]:
    rows = []
    for number, (delta, version, status, outcome) in enumerate((
        (0, "2024-01-01", 400, "failure"),
        (28, "2025-01-01", 200, "success"),
    )):
        rows.append(_event({
            "event_type": "cloud_api", "target": config["cloud_target"],
            "actor": config["actor"], "action": "SyntheticVaultList",
            "outcome": outcome, "http_status": status,
            "api_version": version, "source": "synthetic_twin_cloud",
            "source_index": "twin_cloud", "source_type": "control_audit",
        }, run_id=config["run_id"], event_id=f"retry-{number:03d}",
            timestamp=_timestamp(start, at + delta)))
    return rows


def _privilege_read(config: dict, start: datetime, at: int) -> list[dict]:
    return [
        _event({
            "event_type": "sensitive_action", "target": config["cloud_target"],
            "actor": config["actor"], "action": "CreateAccessKey",
            "outcome": "success", "source": "synthetic_twin_cloud",
            "source_index": "twin_cloud", "source_type": "control_audit",
        }, run_id=config["run_id"], event_id="priv-000",
            timestamp=_timestamp(start, at)),
        _event({
            "event_type": "cloud_api", "target": config["cloud_target"],
            "actor": config["actor"], "action": "GetSecretValue",
            "outcome": "success", "source": "synthetic_twin_cloud",
            "source_index": "twin_cloud", "source_type": "data_audit",
        }, run_id=config["run_id"], event_id="read-000",
            timestamp=_timestamp(start, at + 9)),
    ]


TEMPLATES = {
    "web_path_error_hunt": _web_hunt,
    "api_record_sequence": _api_sequence,
    "cloud_capability_checks": _capability_checks,
    "cloud_api_version_retry": _version_retry,
    "privilege_then_read": _privilege_read,
}


def execute_scenario(value: object) -> dict[str, Any]:
    """Interpret only fixed synthetic steps and return telemetry for review."""
    config, start = _scenario(value)
    events: list[dict] = []
    observations: list[dict] = []
    for step in config["steps"]:
        kind, at = step["kind"], step["at_seconds"]
        generated = TEMPLATES[kind](config, start, at)
        events.extend(generated)
        category = {
            "web_path_error_hunt": "surface_probe",
            "api_record_sequence": "surface_probe",
            "cloud_capability_checks": "permission_check",
            "cloud_api_version_retry": "permission_check",
            "privilege_then_read": "credential_change",
        }[kind]
        chosen = generated[0]
        observations.append({
            "event_id": f"lab-{config['run_id']}-{kind}",
            "timestamp": chosen["timestamp"],
            "category": category, "actor": config["actor"],
            "target": chosen["target"], "outcome": _lab_outcome(chosen),
            "source_ref": chosen["raw_ref"],
            "source_record_sha256": chosen["source_record_sha256"],
        })
        if kind == "cloud_capability_checks":
            write = next(row for row in generated
                         if row.get("check_kind") == "blob_test_write")
            observations.append({
                "event_id": f"lab-{config['run_id']}-synthetic-write",
                "timestamp": write["timestamp"], "category": "artifact_write",
                "actor": config["actor"], "target": write["target"],
                "outcome": "success", "source_ref": write["raw_ref"],
                "source_record_sha256": write["source_record_sha256"],
            })
        if kind == "privilege_then_read":
            read = generated[1]
            observations.append({
                "event_id": f"lab-{config['run_id']}-synthetic-read",
                "timestamp": read["timestamp"], "category": "sensitive_read",
                "actor": config["actor"], "target": read["target"],
                "outcome": "success", "source_ref": read["raw_ref"],
                "source_record_sha256": read["source_record_sha256"],
            })
    if len(events) > MAX_EVENTS:
        raise TwinScenarioError("Scenario exceeds synthetic event limit")
    events.sort(key=lambda row: (row["timestamp"], row["event_id"]))
    observations.sort(key=lambda row: (row["timestamp"], row["event_id"]))
    ended_at = max((row["timestamp"] for row in events), default=_timestamp(start, 0))
    manifest = {
        "run_id": config["run_id"], "scenario_id": config["scenario_id"],
        "source_kind": "synthetic", "source_revision": ENGINE_VERSION,
        "collector_id": "counterchain-defensive-twin",
        "authorization_ref": "local-synthetic-training-only",
        "started_at": _timestamp(start, 0), "ended_at": ended_at,
        "scope_targets": [config["web_target"], config["cloud_target"]],
        "capture_sha256": _hash(observations),
        "expected_event_count": len(observations),
    }
    return {
        "engine": "artex_defensive_twin", "engine_version": ENGINE_VERSION,
        "source_kind": "synthetic", "artex_executable_used": False,
        "external_action_performed": False, "events": events,
        "lab_manifest": manifest, "lab_observations": observations,
    }


def evaluate_run(run: dict[str, Any]) -> dict[str, Any]:
    """Pass generated records through real CounterChain/LabStore in temp DBs."""
    events = run["events"]
    with tempfile.TemporaryDirectory(prefix="counterchain-twin-") as directory:
        root = Path(directory)
        chain = CounterChain(root / "cases.sqlite", security_domain="synthetic-twin")
        accepted = 0
        for offset in range(0, len(events), 100):
            accepted += chain.ingest_events(events[offset:offset + 100])["accepted"]
        lab = LabStore(root / "lab.sqlite", security_domain="lab-synthetic-twin")
        lab_result = lab.ingest_run(run["lab_manifest"], run["lab_observations"])
        listing = chain.list_incidents(limit=100)
        cases = [chain.get_incident(item["incident_id"])
                 for item in listing["incidents"]]
    profile = get_artex_profile()
    return {
        "run_id": run["lab_manifest"]["run_id"],
        "scenario_id": run["lab_manifest"]["scenario_id"],
        "profile_id": profile["profile_id"],
        "profile_version": profile["profile_version"],
        "source_kind": "synthetic", "artex_executable_used": False,
        "external_action_performed": False,
        "event_count": len(events), "accepted_events": accepted,
        "lab_observation_count": lab_result["observation_count"],
        "case_count": listing["total"],
        "cases": [{
            "incident_id": case["incident_id"],
            "review_priority": case["review_priority"],
            "status": case["status"],
            "rules": [finding["rule_id"] for finding in case["findings"]],
            "ai_use": case["ai_adversary_assessment"]["attribution"]["ai_use"],
            "artex_use": case["ai_adversary_assessment"]["attribution"]["artex_use"],
            "response_card_phases": sorted({
                card["phase"] for card in case["action_cards"]
            }),
            "required_recovery_checks": case["required_recovery_checks"],
        } for case in cases],
        "defender_phases": {
            "observe": "synthetic_events_and_passive_lab_observations",
            "protect": "review_controls_using_trusted_posture_before_any_claim",
            "detect": "deterministic_findings_require_source_review",
            "respond": "proposal_and_human_handoff_only_no_execution",
            "recover": "positive_checks_require_independent_verification",
        },
        "attribution": "ARTEX, AI use, and malicious intent unproven",
        "limits": [
            "Fixed synthetic templates, not original ARTEX code or a captured ARTEX trace.",
            "No target, network, shell, model, or response operation was performed.",
            "Behavioral findings cannot identify the offensive tool or operator.",
        ],
    }


def load_scenario(path: Path = DEFAULT_SCENARIO) -> dict[str, Any]:
    """Read a bounded operator-selected JSON scenario as data, never code."""
    with path.open("rb") as stream:
        raw = stream.read(MAX_SCENARIO_BYTES + 1)
    if len(raw) > MAX_SCENARIO_BYTES:
        raise TwinScenarioError("Scenario file exceeds size limit")
    try:
        scenario = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys,
                              parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise TwinScenarioError("Scenario is not valid JSON") from exc
    _scenario(scenario)
    return scenario


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", type=Path, default=DEFAULT_SCENARIO,
                        help="Local declarative synthetic scenario")
    args = parser.parse_args(argv)
    try:
        result = evaluate_run(execute_scenario(load_scenario(args.scenario)))
    except (OSError, TwinScenarioError, ValueError, KeyError) as exc:
        print(f"defensive twin: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
