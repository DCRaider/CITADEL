"""Offline, provenance-aware evaluation of supplied defensive telemetry.

This module never runs ARTEX or contacts a target. It validates an operator
capture through field_trace, replays only normalized observations into private
temporary stores, and reports behavioral coverage and local processing cost.
An operator label or a matching hash does not authenticate ARTEX use.
"""

from __future__ import annotations

import argparse
from array import array
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import secrets
import statistics
import tempfile
import time

from .core import CounterChain
from .field_trace import (
    CASE_RULE_IDS, RAPID_RULE_IDS, FieldTrace, _check_path,
    _private_directory, load_field_trace,
)
from .rapid_guard import RapidGuardStore, _key_for


SCHEMA_VERSION = "field-parity/1.0"
MAX_CAPTURE_EVENTS = 500_000
MAX_FULL_CASE_EVENTS = 10_000
MAX_FULL_REPLAY_ROW_BUDGET = 1_000_000
MAX_REPAIR_KEYS = 10
MAX_REPORT_BYTES = 256 * 1024
MAX_GAP_EXAMPLES = 64


class FieldParityError(ValueError):
    """The capture cannot be evaluated within the offline safety contract."""


def _json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def _datetime(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _p95(values: list[float]) -> float | None:
    return sorted(values)[math.ceil(0.95 * len(values)) - 1] if values else None


def _capture_timing(trace: FieldTrace) -> dict:
    # Compact numeric clock arrays keep the half-million-event comparison
    # bounded without materializing every decoded event a second time.
    origin = datetime(1970, 1, 1, tzinfo=timezone.utc)
    timestamps = array("q")
    lags = array("d")
    receipt_times = iter(trace.received_at)
    for batch in trace.replay_batches():
        for row in batch:
            instant = _datetime(row["timestamp"])
            delta = instant - origin
            timestamps.append(((delta.days * 86_400 + delta.seconds) * 1_000_000)
                              + delta.microseconds)
            received = next(receipt_times)
            if received is not None:
                lags.append((_datetime(received) - instant).total_seconds())
    ordered = sorted(timestamps)
    left = 0
    peak = 0
    for right, current in enumerate(ordered):
        while current - ordered[left] > 60_000_000:
            left += 1
        peak = max(peak, right - left + 1)
    timing = {
        "status": "collector_receipts_unverified" if trace.clock_basis == "collector_receipt_utc"
                  else "collector_receipts_not_supplied",
        "event_time_span_seconds": (ordered[-1] - ordered[0]) / 1_000_000,
        "observed_peak_events_in_60s": peak,
        "source_to_collector_observed_lag_seconds": None,
        "field_source_to_lead_seconds": None,
        "note": (
            "Capture event time and collector receipts are operator supplied. "
            "Offline replay measures processing, not deployed source-to-lead latency."
        ),
    }
    if trace.clock_basis == "collector_receipt_utc":
        timing["source_to_collector_observed_lag_seconds"] = {
            "min": min(lags), "p50": statistics.median(lags),
            "p95": _p95(lags), "max": max(lags),
            "negative_clock_delta_count": sum(value < 0 for value in lags),
            "provenance": "operator_supplied_unverified",
        }
    return timing


class _Owner:
    """Compact label ownership indexed by the validated event positions."""

    def __init__(self, trace: FieldTrace, labels: tuple[dict, ...]) -> None:
        self.trace = trace
        self.names = tuple(label["label_id"] for label in labels)
        self.by_position = bytearray(trace.event_count)
        for number, label in enumerate(labels, 1):
            for event_id in label["event_ids"]:
                self.by_position[trace.event_position(event_id) - 1] = number

    def get(self, event_id: str) -> str | None:
        try:
            number = self.by_position[self.trace.event_position(event_id) - 1]
        except KeyError:
            return None
        return self.names[number - 1] if number else None


def _label_for_evidence(evidence_ids: list[str],
                        owner: _Owner) -> str | None:
    """Only evidence wholly inside one complete labeled episode can score."""
    if not evidence_ids:
        return None
    labels = {owner.get(event_id) for event_id in evidence_ids}
    return next(iter(labels)) if len(labels) == 1 and None not in labels else None


def _rapid_replay(trace: FieldTrace, owner: _Owner, root: Path,
                  batch_size: int) -> tuple[dict, dict[str, set[str]], dict[str, int], bytearray]:
    store = RapidGuardStore(root / "rapid.sqlite",
                            security_domain=trace.security_domain)
    observed: dict[str, set[str]] = defaultdict(set)
    latencies: list[float] = []
    eligible = excluded = accepted = late = 0
    first_input_event: int | None = None
    first_batch_seconds: float | None = None
    first_lead_ids: set[str] = set()
    emission_position: dict[str, int] = {}
    eligible_positions = bytearray(trace.event_count)
    for offset, batch in enumerate(trace.replay_batches(batch_size)):
        start = offset * batch_size
        # Use the runtime's actual key selector. Unsupported events are
        # explicitly excluded, never silently counted as accepted rapid data.
        selected = []
        for index, row in enumerate(batch):
            if _key_for(row) is not None:
                selected.append(row)
                eligible_positions[start + index] = 1
        eligible += len(selected)
        excluded += len(batch) - len(selected)
        if not selected:
            continue
        tick = time.perf_counter()
        result = store.ingest_events(selected)
        duration = time.perf_counter() - tick
        latencies.append(duration)
        accepted += result["accepted"]
        late += result["late_events"]
        for lead_id in result["new_lead_ids"]:
            emission_position[lead_id] = start + len(batch)
        if result["new_lead_ids"] and first_input_event is None:
            # A batch is atomic. This is an upper bound on the input position
            # at which a model could have read the lead, not a precise event.
            first_input_event = start + len(batch)
            first_batch_seconds = duration
            first_lead_ids = set(result["new_lead_ids"])

    pending_before = store.get_snapshot(limit=1)["pending_repair_keys"]
    repair_seconds: float | None = None
    repair_status = "not_needed"
    if 0 < pending_before <= MAX_REPAIR_KEYS:
        tick = time.perf_counter()
        repaired = store.rebuild_pending(limit_keys=MAX_REPAIR_KEYS)
        repair_seconds = time.perf_counter() - tick
        repair_status = (
            "completed" if repaired["pending_repair_keys"] == 0
            else "incomplete"
        )
    elif pending_before > MAX_REPAIR_KEYS:
        repair_status = "not_evaluated_over_key_limit"

    snapshot = store.get_snapshot(offset=0, limit=50)
    expected_total = snapshot["lead_total"]
    scanned = 0
    rule_counts: Counter[str] = Counter()
    ambiguous = 0
    first_lead_ids_current = 0
    first_position_by_label: dict[str, int] = {}
    while True:
        for lead in snapshot["leads"]:
            scanned += 1
            first_lead_ids_current += lead["lead_id"] in first_lead_ids
            rule_counts[lead["rule_id"]] += 1
            label_id = _label_for_evidence(lead["evidence_event_ids"], owner)
            if label_id is None:
                ambiguous += 1
            else:
                observed[label_id].add(lead["rule_id"])
                position = emission_position.get(lead["lead_id"], trace.event_count + 1)
                prior = first_position_by_label.get(label_id)
                if prior is None or position < prior:
                    first_position_by_label[label_id] = position
        next_offset = snapshot["next_offset"]
        if next_offset is None:
            break
        if next_offset <= snapshot["offset"]:
            raise FieldParityError("Rapid pagination did not advance")
        snapshot = store.get_snapshot(offset=next_offset, limit=50)
    if scanned != expected_total:
        raise FieldParityError("Rapid lead pagination was incomplete")
    status = (
        "incomplete_late_repair" if snapshot["pending_repair_keys"]
        else "evaluated" if eligible else "no_eligible_observations"
    )
    return ({
        "status": status,
        "eligible_events": eligible, "excluded_events": excluded,
        "accepted_events": accepted, "late_events": late,
        "pending_repair_keys": snapshot["pending_repair_keys"],
        "repair_status": repair_status, "repair_seconds": repair_seconds,
        "lead_count": scanned, "unscored_cross_label_leads": ambiguous,
        "first_lead_after_input_event": first_input_event,
        "first_batch_lead_seconds": first_batch_seconds,
        "first_lead_status": (
            "not_emitted" if not first_lead_ids else
            "current_after_repair" if first_lead_ids_current == len(first_lead_ids)
            else "partly_retracted_or_withheld" if first_lead_ids_current
            else "retracted_or_withheld"
        ),
        "total_ingest_seconds": sum(latencies),
        "p95_batch_seconds": _p95(latencies),
        "rule_counts": dict(sorted(rule_counts.items())),
    }, observed, first_position_by_label, eligible_positions)


def _full_budget_exceeded(event_count: int, batch_size: int) -> bool:
    batches = math.ceil(event_count / batch_size)
    worst_rows = event_count * (batches + 1) // 2
    return (event_count > MAX_FULL_CASE_EVENTS
            or worst_rows > MAX_FULL_REPLAY_ROW_BUDGET)


def _case_replay(trace: FieldTrace, owner: _Owner, root: Path,
                 batch_size: int) -> tuple[dict, dict[str, set[str]]]:
    observed: dict[str, set[str]] = defaultdict(set)
    if _full_budget_exceeded(trace.event_count, batch_size):
        return ({
            "status": "not_evaluated_over_limit", "accepted_events": 0,
            "case_count": None, "finding_count": None,
            "first_case_after_input_event": None,
            "total_ingest_seconds": None, "p95_batch_seconds": None,
            "rule_counts": {}, "unscored_cross_label_findings": None,
            "view_truncated": None,
            "limit_events": MAX_FULL_CASE_EVENTS,
            "worst_case_row_budget": MAX_FULL_REPLAY_ROW_BUDGET,
        }, observed)
    store = CounterChain(root / "cases.sqlite",
                         security_domain=trace.security_domain)
    accepted = 0
    latencies: list[float] = []
    first_case_index: int | None = None
    for offset, batch in enumerate(trace.replay_batches(batch_size)):
        tick = time.perf_counter()
        result = store.ingest_events(batch)
        latencies.append(time.perf_counter() - tick)
        accepted += result["accepted"]
        if result["incident_ids"] and first_case_index is None:
            first_case_index = offset * batch_size + len(batch)
    page = store.list_incidents(offset=0, limit=100)
    active_count = finding_count = ambiguous = 0
    view_truncated = False
    rule_counts: Counter[str] = Counter()
    while True:
        for item in page["incidents"]:
            if not item["active"]:
                continue
            active_count += 1
            case = store.get_incident(item["incident_id"])
            view_truncated |= bool(case["findings_truncated"])
            for finding in case["findings"]:
                finding_count += 1
                rule_counts[finding["rule_id"]] += 1
                label_id = _label_for_evidence(finding["evidence_event_ids"], owner)
                if label_id is None:
                    ambiguous += 1
                else:
                    observed[label_id].add(finding["rule_id"])
        next_offset = page["next_offset"]
        if next_offset is None:
            break
        if next_offset <= page["offset"]:
            raise FieldParityError("Case pagination did not advance")
        page = store.list_incidents(offset=next_offset, limit=100)
    return ({
        "status": "view_truncated" if view_truncated else "evaluated",
        "accepted_events": accepted, "case_count": active_count,
        "finding_count": finding_count,
        "first_case_after_input_event": first_case_index,
        "total_ingest_seconds": sum(latencies),
        "p95_batch_seconds": _p95(latencies),
        "rule_counts": dict(sorted(rule_counts.items())),
        "unscored_cross_label_findings": ambiguous,
        "view_truncated": view_truncated,
        "limit_events": MAX_FULL_CASE_EVENTS,
        "worst_case_row_budget": MAX_FULL_REPLAY_ROW_BUDGET,
    }, observed)


def _score(trace: FieldTrace, labels_input: tuple[dict, ...],
           rapid: dict, cases: dict,
           rapid_observed: dict[str, set[str]],
           case_observed: dict[str, set[str]],
           eligible_positions: bytearray,
           first_rapid_positions: dict[str, int]) -> tuple[list[dict], list[dict], list[dict], dict]:
    labels: list[dict] = []
    misses: list[dict] = []
    unscored: list[dict] = []
    misses_total = unscored_total = 0
    claims_expected = claims_detected = 0
    control_rule_hits = 0
    claimed_early_leads = 0
    for label in labels_input:
        label_id = label["label_id"]
        kind = label["kind"]
        expected = set(label["expected_rule_ids"])
        observed_by_engine = {
            "rapid": rapid_observed.get(label_id, set()),
            "case_engine": case_observed.get(label_id, set()),
        }
        # Admission already requires the IDs of each episode in input order.
        episode_end_position = trace.event_position(label["event_ids"][-1])
        has_eligible = any(eligible_positions[trace.event_position(event_id) - 1]
                           for event_id in label["event_ids"])
        rapid_position = first_rapid_positions.get(label_id)
        rapid_before_end = (rapid_position < episode_end_position
                            if rapid_position is not None else None)
        if kind == "artex_activity" and rapid_before_end:
            claimed_early_leads += 1
        row = {
            "label_id": label_id, "kind": kind,
            "labeled_event_count": len(label["event_ids"]),
            "expected_rule_ids": sorted(expected),
            "episode_last_input_event": episode_end_position,
            "rapid_first_lead_after_input_event_upper_bound": rapid_position,
            "rapid_lead_before_episode_end": rapid_before_end,
            "observed_rule_ids": {
                engine: sorted(values)
                for engine, values in observed_by_engine.items()
            },
            "detected_expected_rule_ids": {},
            "missed_expected_rule_ids": {},
            "unscored_expected_rule_ids": {},
        }
        if kind == "authorized_control":
            control_rule_hits += sum(len(values) for values in observed_by_engine.values())
        for engine, supported, state in (
            ("rapid", RAPID_RULE_IDS, rapid["status"]),
            ("case_engine", CASE_RULE_IDS, cases["status"]),
        ):
            detected: list[str] = []
            missing: list[str] = []
            unknown: list[str] = []
            for rule_id in sorted(expected):
                if rule_id not in supported:
                    reason = "rapid_rule_unsupported" if engine == "rapid" else "case_rule_unsupported"
                    unknown.append(rule_id)
                elif rule_id in observed_by_engine[engine]:
                    detected.append(rule_id)
                elif state == "not_evaluated_over_limit":
                    reason = "case_engine_not_evaluated_over_limit"
                    unknown.append(rule_id)
                elif state == "incomplete_late_repair":
                    reason = "late_repair_incomplete"
                    unknown.append(rule_id)
                elif state == "view_truncated":
                    reason = "case_view_truncated"
                    unknown.append(rule_id)
                elif engine == "rapid" and not has_eligible:
                    reason = "no_eligible_observations"
                    unknown.append(rule_id)
                else:
                    reason = "expected_rule_not_observed"
                    missing.append(rule_id)
                if rule_id in detected:
                    if kind == "artex_activity":
                        claims_expected += 1
                        claims_detected += 1
                    continue
                gap = {"label_id": label_id, "engine": engine,
                       "rule_id": rule_id, "reason": reason}
                if rule_id in missing:
                    misses_total += 1
                    if len(misses) < MAX_GAP_EXAMPLES:
                        misses.append(gap)
                    if kind == "artex_activity":
                        claims_expected += 1
                else:
                    unscored_total += 1
                    if len(unscored) < MAX_GAP_EXAMPLES:
                        unscored.append(gap)
            row["detected_expected_rule_ids"][engine] = detected
            row["missed_expected_rule_ids"][engine] = missing
            row["unscored_expected_rule_ids"][engine] = unknown
        labels.append(row)
    parity = {
        "status": "not_established",
        "reason": (
            "Capture labels and collector timestamps are operator supplied and "
            "not independent proof of ARTEX identity; replay is offline."
        ),
        "claimed_activity_engine_rule_pair_detection_ratio": (
            round(claims_detected / claims_expected, 6) if claims_expected else None
        ),
        "claimed_activity_engine_rule_pairs_scored": claims_expected,
        "claimed_activity_engine_rule_pairs_detected": claims_detected,
        "authorized_control_rule_hits": control_rule_hits,
        "claimed_activity_labels_with_early_rapid_lead": claimed_early_leads,
        "misses_total": misses_total,
        "misses_truncated": misses_total > len(misses),
        "unscored_total": unscored_total,
        "unscored_truncated": unscored_total > len(unscored),
        "note": (
            "Behavior matches in authorized controls are not ARTEX attribution. "
            "Each scored pair is one claimed activity label, one engine, and one "
            "expected rule. The ratio is not field recall or precision."
        ),
    }
    return labels, misses, unscored, parity


def _evaluate_trace(trace: FieldTrace, *, batch_size: int = 100) -> dict:
    """Evaluate the capture admitted by evaluate_manifest."""
    if not isinstance(trace, FieldTrace):
        raise FieldParityError("A validated FieldTrace is required")
    if type(batch_size) is not int or not 1 <= batch_size <= 100:
        raise FieldParityError("batch_size must be 1 to 100")
    if not 1 <= trace.event_count <= MAX_CAPTURE_EVENTS:
        raise FieldParityError("capture event count is out of bounds")
    labels_input = trace.labels
    owner = _Owner(trace, labels_input)
    with tempfile.TemporaryDirectory(prefix="counterchain-field-parity-") as directory:
        root = Path(directory)
        rapid, rapid_observed, first_rapid_positions, eligible_positions = _rapid_replay(
            trace, owner, root, batch_size
        )
        cases, case_observed = _case_replay(
            trace, owner, root, batch_size
        )
    labels, misses, unscored, parity = _score(
        trace, labels_input, rapid, cases, rapid_observed, case_observed,
        eligible_positions, first_rapid_positions,
    )
    report = {
        "schema_version": SCHEMA_VERSION,
        "security_domain": trace.security_domain,
        "capture": {
            "capture_id": trace.capture_id,
            "manifest_sha256": trace.manifest_sha256,
            "telemetry_sha256": trace.telemetry_sha256,
            "event_count": trace.event_count,
            "label_count": len(labels_input),
            "provenance_status": trace.provenance_status,
            "artex_identity_status": "unverified",
            "collection": trace.collection,
            "late_event_count": trace.late_event_count,
        },
        "replay": {
            "mode": "offline_private_store_replay",
            "batch_size": batch_size,
            "event_order": ("supplied_collector_arrival_order"
                            if trace.clock_basis == "collector_receipt_utc"
                            else "supplied_event_time_order"),
            "field_latency_status": "not_measured",
        },
        "metrics": {
            "rapid": rapid, "case_engine": cases,
            "capture_timing": _capture_timing(trace),
        },
        "labels": labels,
        "misses": misses,
        "unscored": unscored,
        "parity": parity,
        "limitations": [
            "The operator-pinned manifest hash verifies bytes, not original ARTEX identity.",
            "Capture labels and receipt times are operator supplied and unverified.",
            "Historical offline replay cannot measure deployed source-to-lead latency.",
            "Rapid leads and case findings use supplied source references, not authenticated originals.",
            "The complete case engine is skipped above its bounded offline replay budget.",
            "Cross-label or unlabeled citations are unscored; authorized behavior can match rules.",
            "No offensive framework, target action, model, or external service ran.",
            "Real adversary parity requires independently verified ARTEX captures and a field SLO exercise.",
        ],
    }
    report["report_sha256"] = hashlib.sha256(_json(report).encode("utf-8")).hexdigest()
    if len(_json(report).encode("utf-8")) > MAX_REPORT_BYTES:
        raise FieldParityError("Field parity report exceeded its byte budget")
    return report


def evaluate_manifest(manifest_path: str | Path, *,
                      expected_security_domain: str,
                      expected_manifest_sha256: str,
                      batch_size: int = 100) -> dict:
    """Load an operator-pinned capture, then run a bounded offline comparison."""
    trace = load_field_trace(
        Path(manifest_path),
        expected_manifest_sha256=expected_manifest_sha256,
        security_domain=expected_security_domain,
    )
    try:
        return _evaluate_trace(trace, batch_size=batch_size)
    finally:
        trace.close()


def write_report(report: dict, destination: str | Path) -> str:
    """Create one private report atomically; return SHA-256 of its exact file."""
    path = Path(destination)
    _check_path(path)
    if report.get("schema_version") != SCHEMA_VERSION:
        raise FieldParityError("Unsupported report version")
    content = dict(report)
    claimed_digest = content.pop("report_sha256", None)
    if (type(claimed_digest) is not str or
            hashlib.sha256(_json(content).encode("utf-8")).hexdigest()
            != claimed_digest):
        raise FieldParityError("Report digest is inconsistent")
    data = (_json(report) + "\n").encode("utf-8")
    if len(data) > MAX_REPORT_BYTES:
        raise FieldParityError("Field parity report exceeded its byte budget")
    directory_fd = _private_directory(path.parent)
    temp_name = f".field-parity-{secrets.token_hex(12)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    try:
        descriptor = os.open(temp_name, flags, 0o600, dir_fd=directory_fd)
        try:
            with os.fdopen(descriptor, "wb") as output:
                output.write(data)
                output.flush()
                os.fsync(output.fileno())
            # A same-directory hard link publishes only the complete file and
            # fails if the requested report name already exists.
            os.link(temp_name, path.name, src_dir_fd=directory_fd,
                    dst_dir_fd=directory_fd, follow_symlinks=False)
            os.fsync(directory_fd)
        finally:
            os.unlink(temp_name, dir_fd=directory_fd)
    except OSError as exc:
        raise FieldParityError("Cannot create private report") from exc
    finally:
        os.close(directory_fd)
    return hashlib.sha256(data).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--security-domain", required=True)
    parser.add_argument("--output", type=Path,
                        help="Create a new report under an existing private directory")
    parser.add_argument("--batch-size", type=int, default=100)
    args = parser.parse_args(argv)
    try:
        report = evaluate_manifest(
            args.manifest,
            expected_security_domain=args.security_domain,
            expected_manifest_sha256=args.manifest_sha256,
            batch_size=args.batch_size,
        )
        if args.output:
            file_sha256 = write_report(report, args.output)
            print(_json({"status": "report_written", "report_sha256":
                         report["report_sha256"], "file_sha256": file_sha256,
                         "parity_status": report["parity"]["status"]}))
        else:
            print(json.dumps(report, sort_keys=True, indent=2, ensure_ascii=False))
    except (FieldParityError, ValueError) as exc:
        parser.exit(2, f"field_parity: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
