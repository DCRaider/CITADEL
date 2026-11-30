#!/usr/bin/env python3
"""Bounded offline ingest/read benchmark for the two real CounterChain engines.

Reproduce from the repository root with Python 3.12 or newer:

    python3 devtools/enterprise_benchmark.py --sizes 100,1000,5000 --skews distributed,hot --batch-size 100

Each engine, size, skew and repetition runs in a fresh child process and a
private temporary SQLite store. All events are synthetic normalized web
records. No target, network service, ARTEX process or model is contacted.
Results describe this host and this workload only, not deployed source-to-lead
latency, production throughput, detector precision or ARTEX parity.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
import math
import os
from pathlib import Path
import platform
import sqlite3
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from counterchain.core import CounterChain
from counterchain.rapid_guard import RapidGuardStore


BASE = datetime(2026, 11, 28, 12, tzinfo=timezone.utc)
ENGINES = ("counterchain", "rapid_guard")
SKEWS = ("distributed", "mixed", "hot")
WITNESS_EVENTS = 100
MAX_EVENTS_PER_CELL = 10_000
MAX_BATCHES_PER_CELL = 100
MAX_SUITE_EVENTS = 80_000
MAX_CELLS = 36
MAX_SUITE_SECONDS = 600
WITNESS_TARGET = "witness.enterprise-benchmark.invalid"
WITNESS_RULE = "MSFT_WEB_PATH_4XX_BURST"


def _validate_cell(engine: str, events: int, skew: str, batch_size: int) -> None:
    if engine not in ENGINES or skew not in SKEWS:
        raise ValueError("engine or skew is unsupported")
    if type(events) is not int or not WITNESS_EVENTS <= events <= MAX_EVENTS_PER_CELL:
        raise ValueError(f"events must be {WITNESS_EVENTS}..{MAX_EVENTS_PER_CELL}")
    if type(batch_size) is not int or not 1 <= batch_size <= 100:
        raise ValueError("batch_size must be 1..100")
    if math.ceil(events / batch_size) > MAX_BATCHES_PER_CELL:
        raise ValueError(f"configuration exceeds {MAX_BATCHES_PER_CELL} ingest batches per cell")


def _event(index: int, skew: str) -> dict:
    """The first 100 rows give both engines the same exact 60-second witness."""
    if index < WITNESS_EVENTS:
        target = WITNESS_TARGET
        path = f"/benchmark-path/{index:03d}"
        status = 404 if index < 50 else 200
    else:
        filler = index - WITNESS_EVENTS
        hot = skew == "hot" or (skew == "mixed" and filler % 2 == 0)
        target = (WITNESS_TARGET if hot else
                  f"asset-{filler // 10:05d}.enterprise-benchmark.invalid")
        path = "/health"
        status = 200
    observed = BASE + timedelta(milliseconds=index * 100)
    return {
        "event_id": f"enterprise-benchmark-{index:06d}",
        "timestamp": observed.isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "event_type": "web_request",
        "source_ip": "192.0.2.42",
        "target": target,
        "path": path,
        "http_status": status,
        "source": "synthetic-enterprise-benchmark",
        "source_index": "benchmark-web",
        "source_type": "synthetic-access",
        "raw_ref": f"synthetic:{index}",
    }


def _percentiles_ns(samples: list[int]) -> dict:
    if not samples:
        raise ValueError("at least one timed call is required")
    ordered = sorted(samples)
    def rank(fraction: float) -> float:
        return round(ordered[math.ceil(fraction * len(ordered)) - 1] / 1_000_000, 6)
    return {"samples": len(ordered), "unit": "ms", "method": "nearest_rank",
            "p50": rank(.50), "p95": rank(.95), "p99": rank(.99),
            "max": round(ordered[-1] / 1_000_000, 6)}


def _peak_rss_kib() -> int | None:
    try:
        import resource
        value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        return value // 1024 if sys.platform == "darwin" else value
    except (ImportError, OSError, ValueError):
        return None


def _db_bytes(path: Path) -> int:
    return sum(part.stat().st_size for part in
               (path, Path(str(path) + "-wal"), Path(str(path) + "-shm"))
               if part.exists())


def run_cell(engine: str, events: int, skew: str, batch_size: int = 100) -> dict:
    """Measure actual sync ingest and bounded read calls in one isolated store."""
    _validate_cell(engine, events, skew, batch_size)
    ingest_ns: list[int] = []
    read_ns: list[int] = []
    accepted = duplicates = late = hot_count = 0
    targets: set[str] = set()
    loaded_rows = 0
    largest_partition = 0
    first_visible_batch: int | None = None
    first_visible_ms: float | None = None
    baseline_rss = _peak_rss_kib()
    with tempfile.TemporaryDirectory(prefix="citadel-enterprise-benchmark-") as directory:
        db_path = Path(directory) / (engine + ".sqlite")
        store = (CounterChain(db_path, security_domain="enterprise-benchmark")
                 if engine == "counterchain" else
                 RapidGuardStore(db_path, security_domain="enterprise-benchmark"))
        started = time.perf_counter_ns()
        for batch_number, offset in enumerate(range(0, events, batch_size), 1):
            batch = [_event(index, skew)
                     for index in range(offset, min(offset + batch_size, events))]
            targets.update(item["target"] for item in batch)
            hot_count += sum(item["target"] == WITNESS_TARGET for item in batch)
            tick = time.perf_counter_ns()
            result = store.ingest_events(batch)
            ingest_ns.append(time.perf_counter_ns() - tick)
            accepted += result["accepted"]
            duplicates += result["duplicates"]
            late += result.get("late_events", 0)
            if engine == "counterchain":
                diagnostic = result.get("reconciliation") or {}
                loaded_rows += diagnostic.get("event_rows_loaded", 0)
                largest_partition = max(largest_partition,
                                        diagnostic.get("largest_partition_events", 0))
            tick = time.perf_counter_ns()
            view = (store.list_incidents(limit=1) if engine == "counterchain"
                    else store.get_snapshot(limit=1))
            read_ns.append(time.perf_counter_ns() - tick)
            visible = view["total"] if engine == "counterchain" else view["lead_total"]
            if visible and first_visible_batch is None:
                first_visible_batch = batch_number
                first_visible_ms = round((time.perf_counter_ns() - started) / 1_000_000, 6)
        wall_ns = time.perf_counter_ns() - started
        if engine == "counterchain":
            stored = store.get_coverage()["events_total"]
            listing = store.list_incidents(limit=100)
            case_ids = [row["incident_id"] for row in listing["incidents"]]
            while listing["next_offset"] is not None:
                listing = store.list_incidents(offset=listing["next_offset"], limit=100)
                case_ids.extend(row["incident_id"] for row in listing["incidents"])
            witness = [case for case in
                       (store.get_incident(case_id) for case_id in case_ids)
                       if case["entity"].get("target") == WITNESS_TARGET]
            findings = [finding for case in witness for finding in case["findings"]
                        if finding["rule_id"] == WITNESS_RULE]
            signal_count = len(findings)
            cited = set(findings[0]["evidence_event_ids"]) if findings else set()
            pending_repair = None
        else:
            view = store.get_snapshot(limit=50)
            stored = view["storage_capacity"]["stored_events"]
            signal_count = view["lead_total"]
            leads = view["leads"]
            cited = set(leads[0]["evidence_event_ids"]) if leads else set()
            pending_repair = view["pending_repair_keys"]
            findings = leads
        database_bytes = _db_bytes(db_path)
        peak_rss = _peak_rss_kib()

    witness_ids = {f"enterprise-benchmark-{index:06d}"
                   for index in range(WITNESS_EVENTS)}
    passed = (accepted == stored == events and duplicates == late == 0
              and first_visible_batch is not None and signal_count >= 1
              and bool(cited) and cited <= witness_ids
              and any(item["rule_id"] == WITNESS_RULE for item in findings)
              and (pending_repair in (None, 0)))
    ingest_total_ns = sum(ingest_ns)
    timed_ingest_and_read_ns = ingest_total_ns + sum(read_ns)
    return {
        "engine": engine, "synthetic_events": events, "skew": skew,
        "batch_size": batch_size, "batch_count": len(ingest_ns),
        "workload": {"hot_target_events": hot_count,
                     "hot_target_fraction": round(hot_count / events, 4),
                     "distinct_targets": len(targets),
                     "witness": "100 distinct paths and 50 HTTP 4xx within 10 seconds"},
        "correctness": {"passed": passed, "accepted": accepted,
                        "duplicates": duplicates, "stored_events": stored,
                        "late_events": late, "witness_rule": WITNESS_RULE,
                        "signal_count": signal_count,
                        "cited_witness_event_count": len(cited),
                        "pending_repair_keys": pending_repair},
        "latency": {"ingest_batch": _percentiles_ns(ingest_ns),
                    "bounded_read_after_batch": _percentiles_ns(read_ns),
                    "first_visible_batch": first_visible_batch,
                    "first_visible_elapsed_ms": first_visible_ms,
                    "first_visible_scope": ("first CounterChain case or Rapid Guard lead; "
                                            "not necessarily the witness rule")},
        "throughput": {
            "ingest_only_events_per_second": round(events * 1_000_000_000 / ingest_total_ns, 3),
            "ingest_plus_read_events_per_second": round(
                events * 1_000_000_000 / timed_ingest_and_read_ns, 3),
            "whole_loop_events_per_second": round(events * 1_000_000_000 / wall_ns, 3),
            "scope": ("single-process local SQLite calls; only whole_loop includes "
                      "synthetic event generation and Python loop overhead"),
        },
        "memory": {
            "baseline_process_peak_rss_kib": baseline_rss,
            "process_peak_rss_kib": peak_rss,
            "process_peak_growth_kib": (max(0, peak_rss - baseline_rss)
                                        if baseline_rss is not None and peak_rss is not None else None),
            "sqlite_files_bytes": database_bytes,
            "scope": ("process high-water RSS includes Python and SQLite allocations; "
                      "run_suite isolates each cell in a child process"),
        },
        "reconciliation": ({"event_rows_loaded": loaded_rows,
                            "largest_partition_events": largest_partition}
                           if engine == "counterchain" else None),
        "backpressure": {
            "fanout_journal_used": False, "queue_depth": None,
            "rejected_batches": None,
            "status": "not_measured_direct_store_path",
        },
    }


def run_fanout_backpressure_probe() -> dict:
    """Exercise the actual single-host journal's atomic admission cap."""
    from counterchain.enterprise.fanout import FanoutError, FanoutJournal

    with tempfile.TemporaryDirectory(prefix="citadel-fanout-benchmark-") as directory:
        root = Path(directory)
        journal = FanoutJournal.initialize(
            root / "journal" / "fanout.sqlite",
            security_domain="enterprise-benchmark",
            case_dir=root / "cases", rapid_dir=root / "rapid",
            partitions=1, max_pending_deliveries=200, max_events=200,
        )
        first_rows = [_event(index, "hot") for index in range(WITNESS_EVENTS)]
        tick = time.perf_counter_ns()
        first = journal.enqueue(first_rows, producer_id="synthetic-benchmark",
                                batch_id="first-100")
        admission_ms = round((time.perf_counter_ns() - tick) / 1_000_000, 6)
        full = journal.status()

        retry_row = _event(WITNESS_EVENTS, "hot")
        tick = time.perf_counter_ns()
        rejection_code = None
        try:
            journal.enqueue([retry_row], producer_id="synthetic-benchmark",
                            batch_id="retry-after-drain")
        except FanoutError as exc:
            rejection_code = exc.code
        rejection_ms = round((time.perf_counter_ns() - tick) / 1_000_000, 6)
        after_rejection = journal.status()

        tick = time.perf_counter_ns()
        case_delivery = journal.deliver_once(0, "case", worker_id="benchmark-case")
        rapid_delivery = journal.deliver_once(0, "rapid", worker_id="benchmark-rapid")
        drain_ms = round((time.perf_counter_ns() - tick) / 1_000_000, 6)
        drained = journal.status()

        tick = time.perf_counter_ns()
        recovered = journal.enqueue([retry_row], producer_id="synthetic-benchmark",
                                    batch_id="retry-after-drain")
        recovery_ms = round((time.perf_counter_ns() - tick) / 1_000_000, 6)
        after_recovery = journal.status()

    passed = (
        first["accepted"] == 100 and first["rapid_enqueued"] == 100
        and full["events_stored"] == 100
        and full["unfinished_deliveries"] == 200 and full["backpressure"] is True
        and rejection_code == "capacity"
        and after_rejection["events_stored"] == 100
        and after_rejection["unfinished_deliveries"] == 200
        and case_delivery["status"] == rapid_delivery["status"] == "delivered"
        and case_delivery["accepted"] == rapid_delivery["accepted"] == 100
        and drained["unfinished_deliveries"] == 0 and drained["backpressure"] is False
        and recovered["accepted"] == 1 and after_recovery["events_stored"] == 101
        and after_recovery["unfinished_deliveries"] == 2
    )
    return {
        "component": "single_host_sqlite_fanout_journal",
        "correctness_passed": passed,
        "max_pending_deliveries": 200,
        "first_batch_events": 100,
        "unfinished_at_cap": full["unfinished_deliveries"],
        "capacity_rejection_code": rejection_code,
        "events_after_rejected_batch": after_rejection["events_stored"],
        "unfinished_after_drain": drained["unfinished_deliveries"],
        "recovered_batch_accepted": recovered["accepted"],
        "latency_ms": {"first_admission": admission_ms,
                       "capacity_rejection": rejection_ms,
                       "both_sink_deliveries": drain_ms,
                       "re_admission": recovery_ms},
        "scope": ("one local producer, one partition, one case sink and one rapid sink; "
                  "this checks atomic admission and recovery, not sustained queue throughput "
                  "or multi-host availability"),
    }


def _sizes(value: str) -> list[int]:
    try:
        sizes = [int(item) for item in value.split(",")]
    except ValueError as exc:
        raise ValueError("sizes must be comma-separated integers") from exc
    if (not sizes or len(sizes) > 4 or len(set(sizes)) != len(sizes)
            or any(not WITNESS_EVENTS <= size <= MAX_EVENTS_PER_CELL for size in sizes)):
        raise ValueError(f"sizes must contain 1..4 unique integers from "
                         f"{WITNESS_EVENTS}..{MAX_EVENTS_PER_CELL}")
    return sizes


def _skews(value: str) -> list[str]:
    skews = value.split(",")
    if not skews or len(set(skews)) != len(skews) or any(item not in SKEWS for item in skews):
        raise ValueError("skews must be unique names: distributed,mixed,hot")
    return skews


def run_suite(sizes: list[int], skews: list[str], batch_size: int = 100,
              repeats: int = 1, worker_timeout: int = 180) -> dict:
    """Run each cell out of process to make memory peaks comparable."""
    if type(repeats) is not int or not 1 <= repeats <= 2:
        raise ValueError("repeats must be 1 or 2")
    if type(worker_timeout) is not int or not 10 <= worker_timeout <= 600:
        raise ValueError("worker_timeout must be 10..600 seconds")
    if not sizes or not skews or len(set(sizes)) != len(sizes) or len(set(skews)) != len(skews):
        raise ValueError("sizes and skews must be nonempty and unique")
    for size in sizes:
        _validate_cell("counterchain", size, "distributed", batch_size)
    if any(skew not in SKEWS for skew in skews):
        raise ValueError("unsupported skew")
    cells = len(sizes) * len(skews) * len(ENGINES) * repeats
    total_events = sum(sizes) * len(skews) * len(ENGINES) * repeats
    if cells > MAX_CELLS or total_events > MAX_SUITE_EVENTS:
        raise ValueError("suite exceeds bounded cell or total-event budget")
    rows = []
    deadline = time.monotonic() + MAX_SUITE_SECONDS
    for repeat in range(1, repeats + 1):
        for size in sizes:
            for skew in skews:
                for engine in ENGINES:
                    command = [sys.executable, str(Path(__file__).resolve()),
                               "--worker", "--engine", engine, "--events", str(size),
                               "--skew", skew, "--batch-size", str(batch_size)]
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise RuntimeError("suite exceeded its 600-second wall-time budget")
                    completed = subprocess.run(command, cwd=Path(__file__).resolve().parents[1],
                                               capture_output=True, text=True,
                                               timeout=min(worker_timeout, remaining),
                                               check=False)
                    if completed.returncode != 0:
                        raise RuntimeError(f"{engine}/{size}/{skew} worker failed: "
                                           f"{completed.stderr[-1000:]}")
                    row = json.loads(completed.stdout)
                    row["repeat"] = repeat
                    rows.append(row)
    fanout_probe = run_fanout_backpressure_probe()
    return {
        "schema_version": "1.0", "benchmark": "citadel-enterprise-offline-reference",
        "host": {"platform": platform.platform(), "python": platform.python_version(),
                 "sqlite": sqlite3.sqlite_version, "cpu_count": os.cpu_count()},
        "parameters": {"sizes": sizes, "skews": skews, "batch_size": batch_size,
                       "repeats": repeats, "total_synthetic_events": total_events,
                       "cell_count": cells,
                       "suite_wall_time_limit_seconds": MAX_SUITE_SECONDS},
        "all_correctness_checks_passed": (
            all(row["correctness"]["passed"] for row in rows)
            and fanout_probe["correctness_passed"]),
        "cells": rows,
        "fanout_backpressure_probe": fanout_probe,
        "limitations": [
            "Synthetic normalized web events; neither an ARTEX capture nor an attack attribution test.",
            "Fresh child process and private local SQLite store per cell; no network, TLS, model, producer or concurrent clients.",
            "CounterChain cases and Rapid Guard leads are different outputs; throughput is not a detector-quality comparison.",
            "Direct-store timing cells bypass the single-host fanout journal; its separate cap probe is not a sustained queue-load or failover test.",
            "Batch-call latency excludes source collection and transport; first-visible time is local, not source-to-lead latency.",
            "Nearest-rank tail percentiles with few batches are descriptive, not a service-level objective.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", default="100,1000")
    parser.add_argument("--skews", default="distributed,hot")
    parser.add_argument("--batch-size", type=int, default=100)
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--worker-timeout", type=int, default=180)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--engine", choices=ENGINES, help=argparse.SUPPRESS)
    parser.add_argument("--events", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--skew", choices=SKEWS, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        if args.worker:
            if args.engine is None or args.events is None or args.skew is None:
                raise ValueError("worker requires engine, events and skew")
            result = run_cell(args.engine, args.events, args.skew, args.batch_size)
            print(json.dumps(result, sort_keys=True, allow_nan=False))
            return 0 if result["correctness"]["passed"] else 1
        result = run_suite(_sizes(args.sizes), _skews(args.skews),
                           args.batch_size, args.repeats, args.worker_timeout)
    except (ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        parser.error(str(exc))
    print(json.dumps(result, sort_keys=True, indent=2, allow_nan=False))
    return 0 if result["all_correctness_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
