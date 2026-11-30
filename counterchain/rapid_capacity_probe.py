"""Bounded offline Rapid Guard early-lead and hot-key timing probe.

Run ``python3 -m counterchain.rapid_capacity_probe --events 1000`` from the
directory containing the ``counterchain`` package. This fixture is synthetic
and performs no network request, model call, or ARTEX operation.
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

from .rapid_guard import RapidGuardStore


BATCH_SIZE = 100
DEFAULT_EVENTS = 1_000
MAX_EVENTS = 100_000
BASE_TIME = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)


def _parameters(event_count: int) -> None:
    if (type(event_count) is not int or not BATCH_SIZE <= event_count <= MAX_EVENTS
            or event_count % BATCH_SIZE):
        raise ValueError(
            f"events must be a multiple of {BATCH_SIZE} from "
            f"{BATCH_SIZE} to {MAX_EVENTS}"
        )


def _event(index: int) -> dict:
    first_batch = index < BATCH_SIZE
    observed = BASE_TIME + timedelta(
        seconds=index / 2 if first_batch else 50
    )
    return {
        "event_id": f"rapid-capacity-{index:06d}",
        "timestamp": observed.isoformat().replace("+00:00", "Z"),
        "event_type": "web_request",
        "source_ip": "192.0.2.10",
        "target": "rapid-capacity.example.test",
        "path": f"/path/{index}" if first_batch else "/repeat",
        "http_status": 404 if first_batch and index < 50 else 200,
        "source": "synthetic-rapid-capacity-probe",
        "source_index": "synthetic-index",
        "source_type": "synthetic-proxy",
    }


def run_probe(event_count: int = DEFAULT_EVENTS) -> dict:
    """Time one local, single-process, same-key synthetic run."""
    _parameters(event_count)
    started = time.perf_counter()
    accepted = 0
    duplicates = 0
    first_lead_batch: int | None = None
    first_lead_latency: float | None = None
    snapshot_after_first_latency: float | None = None
    early_snapshot: dict | None = None
    batch_latencies: list[float] = []
    with tempfile.TemporaryDirectory(prefix="counterchain-rapid-capacity-") as directory:
        store = RapidGuardStore(
            Path(directory) / "rapid.sqlite", security_domain="rapid-capacity-probe"
        )
        for batch_number, offset in enumerate(range(0, event_count, BATCH_SIZE), 1):
            batch = [_event(index) for index in range(offset, offset + BATCH_SIZE)]
            tick = time.perf_counter()
            result = store.ingest_events(batch)
            batch_latency = time.perf_counter() - tick
            batch_latencies.append(batch_latency)
            accepted += result["accepted"]
            duplicates += result["duplicates"]
            if result["new_lead_ids"] and first_lead_batch is None:
                first_lead_batch = batch_number
                first_lead_latency = time.perf_counter() - started
                snapshot_tick = time.perf_counter()
                early_snapshot = store.get_snapshot()
                snapshot_after_first_latency = time.perf_counter() - snapshot_tick
            elif result["new_lead_ids"]:
                # A later extra lead would make the intended early-lead probe fail.
                first_lead_batch = -1
        final_tick = time.perf_counter()
        final_snapshot = store.get_snapshot()
        final_snapshot_latency = time.perf_counter() - final_tick

    ordered = sorted(batch_latencies)
    lead = final_snapshot["leads"][0] if final_snapshot["leads"] else None
    passed = (
        accepted == event_count and duplicates == 0
        and len(batch_latencies) == event_count // BATCH_SIZE
        and first_lead_batch == 1
        and early_snapshot is not None and early_snapshot["lead_total"] == 1
        and final_snapshot["lead_total"] == 1
        and final_snapshot["pending_repair_keys"] == 0
        and final_snapshot["status"] == "current"
        and lead is not None
        and lead["rule_id"] == "MSFT_WEB_PATH_4XX_BURST"
        and len(lead["evidence_event_ids"]) <= 150
        and lead["attribution"] == {
            "ai_use": "unproven", "artex_use": "unproven"
        }
    )
    return {
        "probe": "counterchain-rapid-guard-offline-capacity",
        "schema_version": "1.0",
        "parameters": {
            "synthetic_events": event_count,
            "batch_size": BATCH_SIZE,
            "batch_count": len(batch_latencies),
            "same_rule_key": True,
            "first_batch_distinct_paths": 100,
            "first_batch_http_4xx": 50,
        },
        "result": {
            "accepted_events": accepted,
            "duplicate_events": duplicates,
            "first_lead_batch": first_lead_batch,
            "final_lead_count": final_snapshot["lead_total"],
            "pending_repair_keys": final_snapshot["pending_repair_keys"],
            "bounded_cited_event_count": (
                len(lead["evidence_event_ids"]) if lead is not None else None
            ),
            "trigger_rule": lead["rule_id"] if lead is not None else None,
            "check_passed": passed,
        },
        "latency_seconds": {
            "total_elapsed": time.perf_counter() - started,
            "total_ingest": sum(batch_latencies),
            "first_lead_elapsed": first_lead_latency,
            "first_batch": batch_latencies[0],
            "snapshot_after_first_lead": snapshot_after_first_latency,
            "p50_batch": statistics.median(ordered),
            "p95_batch_nearest_rank": ordered[math.ceil(0.95 * len(ordered)) - 1],
            "max_batch": ordered[-1],
            "final_snapshot": final_snapshot_latency,
        },
        "limitations": [
            "Fixed synthetic normalized web records; no real attacker, AI, or ARTEX sample.",
            "One local process and private temporary SQLite database; no TLS, network, model, or production feed.",
            "The lead is a passive behavioral hint, not a correlated case or proof of tool identity or intent.",
            "The first batch crosses the threshold; this does not exercise delayed feeds, late repair, or a threshold reached only after a large window.",
            "Host-dependent timing cannot establish mission throughput, p95 service latency, or high availability.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=int, default=DEFAULT_EVENTS)
    args = parser.parse_args(argv)
    try:
        result = run_probe(args.events)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0 if result["result"]["check_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
