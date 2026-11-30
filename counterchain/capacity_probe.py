"""Bounded offline CounterChain capacity probe using synthetic web records.

Run ``python3 -m counterchain.capacity_probe`` from the package parent. This
measures this host's local demo path only. It sends no network requests and
does not load ARTEX, a model, or production telemetry.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
import math
from pathlib import Path
import statistics
import tempfile
import time

from .core import CounterChain


DEFAULT_CASES = 20
DEFAULT_BATCH_SIZE = 100
MAX_CASES = 200
MAX_BATCHES = 100
EVENTS_PER_CASE = 10
MAX_PARTITION_EVENTS = 10_000
BASE_TIME = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)


def _reconciliation_cost(results: list[dict], accepted: int) -> dict:
    """Summarize actual ingest diagnostics and a labeled old-path baseline."""
    retained = 0
    old_full_replay_rows = 0
    diagnostics = []
    for result in results:
        if result["accepted"]:
            retained += result["accepted"]
            old_full_replay_rows += retained
        value = result.get("reconciliation")
        if not isinstance(value, dict) or any(
            type(value.get(key)) is not int or value[key] < 0
            for key in ("event_rows_loaded", "partitions_recomputed",
                        "largest_partition_events")
        ):
            diagnostics = []
            break
        diagnostics.append(value)
    complete = len(diagnostics) == len(results)
    actual = sum(item["event_rows_loaded"] for item in diagnostics) if complete else None
    return {
        "measurement_status": "measured" if complete else "unavailable",
        "actual_event_rows_loaded": actual,
        "actual_rows_per_accepted_event": (
            round(actual / accepted, 3) if actual is not None and accepted else None
        ),
        "partitions_recomputed": (
            sum(item["partitions_recomputed"] for item in diagnostics)
            if complete else None
        ),
        "largest_partition_events": (
            max((item["largest_partition_events"] for item in diagnostics),
                default=0) if complete else None
        ),
        "hot_partition_warning": (
            any(item.get("hot_partition_warning") is True for item in diagnostics)
            if complete else None
        ),
        "mode": (
            next(iter({item.get("mode") for item in diagnostics}))
            if complete and len({item.get("mode") for item in diagnostics}) == 1
            else "mixed_or_unavailable"
        ),
        "legacy_full_replay_counterfactual_rows": old_full_replay_rows,
        "scope": (
            "Actual rows are summed from CounterChain ingest diagnostics; the legacy "
            "counterfactual is the full-table row count for the same accepted batches."
        ),
    }


def _parameters(cases: int, batch_size: int) -> tuple[int, int]:
    if type(cases) is not int or not 1 <= cases <= MAX_CASES:
        raise ValueError(f"cases must be an integer from 1 to {MAX_CASES}")
    if type(batch_size) is not int or not 1 <= batch_size <= 100:
        raise ValueError("batch_size must be an integer from 1 to 100")
    event_count = cases * EVENTS_PER_CASE
    batch_count = math.ceil(event_count / batch_size)
    if batch_count > MAX_BATCHES:
        raise ValueError(f"configuration requires more than {MAX_BATCHES} batches")
    return event_count, batch_count


def _events(cases: int) -> list[dict]:
    """Ten path-diverse records per isolated target create one local case."""
    records: list[dict] = []
    for case_number in range(cases):
        for path_number in range(EVENTS_PER_CASE):
            observed = BASE_TIME + timedelta(seconds=case_number * 120 + path_number)
            records.append({
                "event_id": f"capacity-{case_number:04d}-{path_number:02d}",
                "timestamp": observed.isoformat().replace("+00:00", "Z"),
                "event_type": "web_request",
                "source_ip": "192.0.2.10",
                "target": f"capacity-{case_number:04d}.example.test",
                "path": f"/synthetic/{path_number}",
                "source": "synthetic-capacity-probe",
                "http_status": 200,
            })
    return records


def run_probe(cases: int = DEFAULT_CASES,
              batch_size: int = DEFAULT_BATCH_SIZE) -> dict:
    """Measure accepted batch calls and distinct cases in an ephemeral DB."""
    event_count, expected_batches = _parameters(cases, batch_size)
    started = time.perf_counter()
    records = _events(cases)
    batch_latencies: list[float] = []
    accepted = 0
    ingest_results: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="counterchain-capacity-") as directory:
        chain = CounterChain(Path(directory) / "cases.sqlite",
                             security_domain="capacity-probe")
        for offset in range(0, event_count, batch_size):
            tick = time.perf_counter()
            result = chain.ingest_events(records[offset:offset + batch_size])
            ingest_results.append(result)
            batch_latencies.append(time.perf_counter() - tick)
            accepted += result["accepted"]
        page = chain.list_incidents(limit=100)
        observed_cases = page["total"]
        listed_ids = [item["incident_id"] for item in page["incidents"]]
        while page["next_offset"] is not None:
            page = chain.list_incidents(offset=page["next_offset"], limit=100)
            listed_ids.extend(item["incident_id"] for item in page["incidents"])
    elapsed = time.perf_counter() - started
    ordered = sorted(batch_latencies)
    return {
        "probe": "counterchain-offline-capacity",
        "schema_version": "1.0",
        "parameters": {
            "requested_cases": cases,
            "synthetic_events": event_count,
            "batch_size": batch_size,
            "batch_count": len(batch_latencies),
        },
        "result": {
            "accepted_events": accepted,
            "observed_cases": observed_cases,
            "expected_cases": cases,
            "paged_unique_cases": len(set(listed_ids)),
            "case_check_passed": (
                accepted == event_count and observed_cases == cases
                and len(listed_ids) == len(set(listed_ids)) == cases
                and len(batch_latencies) == expected_batches
            ),
            "trigger_rule": "WEB_PATH_DIVERSITY",
        },
        "latency_seconds": {
            "total_elapsed": elapsed,
            "total_ingest": sum(batch_latencies),
            "p50_batch": statistics.median(ordered),
            "p95_batch_nearest_rank": ordered[math.ceil(0.95 * len(ordered)) - 1],
            "max_batch": ordered[-1],
        },
        "reconciliation_cost": _reconciliation_cost(ingest_results, accepted),
        "limitations": [
            "Fixed synthetic normalized web records; no real attack, AI, or ARTEX sample.",
            "One process and one temporary SQLite file; no network, feeds, model, or concurrency.",
            "Batch latency includes storage and partition reconciliation and depends on this host.",
            "A hot target still replays its full target history; this is not a streaming design.",
            "No production throughput, availability, precision, or attribution claim.",
        ],
    }


def run_partition_probe(workload: str, events: int = 2_000,
                        batch_size: int = 100) -> dict:
    """Measure target-partition row loads for distributed or hot cloud audit.

    The records intentionally do not meet a behavior rule. This isolates
    correlation and storage cost from case creation. The two workload shapes
    have identical event/batch counts, actor, action, and source.
    """
    if not isinstance(workload, str) or workload not in {
        "independent_targets", "hot_target"
    }:
        raise ValueError("workload must be independent_targets or hot_target")
    if type(events) is not int or not 1 <= events <= MAX_PARTITION_EVENTS:
        raise ValueError(f"events must be an integer from 1 to {MAX_PARTITION_EVENTS}")
    if type(batch_size) is not int or not 1 <= batch_size <= 100:
        raise ValueError("batch_size must be an integer from 1 to 100")
    expected_batches = math.ceil(events / batch_size)
    if expected_batches > MAX_BATCHES:
        raise ValueError(f"configuration requires more than {MAX_BATCHES} batches")
    records = []
    for index in range(events):
        observed = BASE_TIME + timedelta(seconds=index)
        target = ("hot.demo.invalid" if workload == "hot_target"
                  else f"asset-{index // 10:04d}.demo.invalid")
        records.append({
            "event_id": f"partition-{workload}-{index:05d}",
            "timestamp": observed.isoformat().replace("+00:00", "Z"),
            "event_type": "cloud_api", "target": target,
            "actor": "synthetic/scale-probe", "action": "ListBuckets",
            "outcome": "success", "source": "synthetic-scale-probe",
        })
    ingest_results: list[dict] = []
    latencies = []
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="counterchain-partition-") as directory:
        chain = CounterChain(Path(directory) / "cases.sqlite",
                             security_domain="partition-probe")
        for offset in range(0, events, batch_size):
            tick = time.perf_counter()
            result = chain.ingest_events(records[offset:offset + batch_size])
            latencies.append(time.perf_counter() - tick)
            ingest_results.append(result)
        case_count = chain.list_incidents(limit=100)["total"]
        stored_count = chain.get_coverage()["events_total"]
    accepted = sum(item["accepted"] for item in ingest_results)
    ordered = sorted(latencies)
    return {
        "probe": "counterchain-offline-partition-capacity",
        "schema_version": "1.0",
        "parameters": {"workload": workload, "synthetic_events": events,
                       "batch_size": batch_size, "batch_count": len(latencies)},
        "result": {"accepted_events": accepted, "stored_events": stored_count,
                   "observed_cases": case_count,
                   "case_check_passed": (accepted == events == stored_count
                                         and case_count == 0
                                         and len(latencies) == expected_batches)},
        "latency_seconds": {
            "total_elapsed": time.perf_counter() - started,
            "total_ingest": sum(latencies),
            "p50_batch": statistics.median(ordered),
            "p95_batch_nearest_rank": ordered[math.ceil(0.95 * len(ordered)) - 1],
            "max_batch": ordered[-1],
        },
        "reconciliation_cost": _reconciliation_cost(ingest_results, accepted),
        "limitations": [
            "Fixed synthetic cloud audit shape; no real attack, AI, or ARTEX sample.",
            "One process and temporary SQLite store; no network, concurrency, feeds, or model.",
            "This does not test late arrivals, crash recovery, sustained load, or real detection accuracy.",
            "A hot target remains a full-history partition replay; do not extrapolate host timings.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=int, default=DEFAULT_CASES)
    parser.add_argument("--batch-size", type=int, default=DEFAULT_BATCH_SIZE)
    parser.add_argument("--partition-workload",
                        choices=("independent_targets", "hot_target"))
    parser.add_argument("--events", type=int, default=2_000)
    args = parser.parse_args(argv)
    try:
        result = (
            run_partition_probe(args.partition_workload, args.events,
                                args.batch_size)
            if args.partition_workload else run_probe(args.cases, args.batch_size)
        )
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if result["result"]["case_check_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
