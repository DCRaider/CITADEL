"""Offline auth-load probe shaped by a published ARTEX incident aggregate.

The source reports a peak of 2,900 failed sign-ins per minute across a
campaign targeting 327 accounts. This probe generates invented, normalized
records at that rate; it does not replay Microsoft data or prove ARTEX parity.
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

from .rapid_guard import AUTH_RULE, RapidGuardStore


REPORTED_PEAK_PER_MINUTE = 2_900
REPORTED_ACCOUNTS = 327
MAX_EVENTS = 151_000
BATCH_SIZE = 100
BASE = datetime(2026, 11, 28, 12, tzinfo=timezone.utc)
SOURCE = (
    "https://www.microsoft.com/en-us/security/blog/2026/10/21/"
    "storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/"
)


def _event(index: int) -> dict:
    observed = BASE + timedelta(seconds=index * 60 / REPORTED_PEAK_PER_MINUTE)
    return {
        "event_id": f"tempo-auth-{index:06d}",
        "timestamp": observed.isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "event_type": "auth", "source_ip": "192.0.2.10",
        "target": "identity.synthetic.invalid",
        "actor": f"account-{index % REPORTED_ACCOUNTS:03d}",
        "outcome": "failure", "source": "synthetic-reported-tempo-probe",
        "source_index": "synthetic-signins", "source_type": "identity",
        "raw_ref": f"synthetic:reported-tempo:{index}",
    }


def run_probe(event_count: int = REPORTED_PEAK_PER_MINUTE) -> dict:
    if (type(event_count) is not int or not BATCH_SIZE <= event_count <= MAX_EVENTS
            or event_count % BATCH_SIZE):
        raise ValueError("events must be a multiple of 100 from 100 to 151000")
    started = time.perf_counter()
    accepted = 0
    first_lead_batch = None
    first_lead_elapsed = None
    latencies: list[float] = []
    with tempfile.TemporaryDirectory(prefix="counterchain-reported-tempo-") as directory:
        guard = RapidGuardStore(
            Path(directory) / "rapid.sqlite", security_domain="reported-tempo-probe"
        )
        for offset in range(0, event_count, BATCH_SIZE):
            batch = [_event(index) for index in range(offset, offset + BATCH_SIZE)]
            tick = time.perf_counter()
            result = guard.ingest_events(batch)
            latencies.append(time.perf_counter() - tick)
            accepted += result["accepted"]
            if result["new_lead_ids"] and first_lead_batch is None:
                first_lead_batch = offset // BATCH_SIZE + 1
                first_lead_elapsed = time.perf_counter() - started
        snapshot = guard.get_snapshot(limit=1)
    lead = snapshot["leads"][0] if snapshot["leads"] else None
    ordered = sorted(latencies)
    passed = (
        accepted == event_count and first_lead_batch == 1
        and snapshot["lead_total"] == 1 and snapshot["pending_repair_keys"] == 0
        and lead is not None and lead["rule_id"] == AUTH_RULE
        and len(lead["evidence_event_ids"]) == 5
        and lead["attribution"] == {"ai_use": "unproven", "artex_use": "unproven"}
    )
    return {
        "probe": "counterchain-reported-artex-auth-tempo-shape",
        "schema_version": "1.0",
        "source_constraint": {
            "url": SOURCE,
            "reported_peak_failed_signins_per_minute": REPORTED_PEAK_PER_MINUTE,
            "reported_targeted_accounts": REPORTED_ACCOUNTS,
            "rule_threshold_origin": "local_counterchain_hypothesis",
            "input_status": "synthetic_derived_from_public_aggregate",
        },
        "parameters": {
            "synthetic_failed_auth_events": event_count,
            "batch_size": BATCH_SIZE,
            "event_time_rate_per_minute": REPORTED_PEAK_PER_MINUTE,
            "peak_rate_extended_minutes": round(event_count / REPORTED_PEAK_PER_MINUTE, 3),
            "distinct_synthetic_accounts": min(event_count, REPORTED_ACCOUNTS),
        },
        "result": {
            "accepted_events": accepted,
            "first_lead_batch": first_lead_batch,
            "lead_count": snapshot["lead_total"],
            "pending_repair_keys": snapshot["pending_repair_keys"],
            "witness_event_count": (
                len(lead["evidence_event_ids"]) if lead is not None else None
            ),
            "trigger_rule": lead["rule_id"] if lead is not None else None,
            "check_passed": passed,
        },
        "latency_seconds": {
            "first_lead_elapsed": first_lead_elapsed,
            "first_batch": latencies[0],
            "p50_batch": statistics.median(ordered),
            "p95_batch_nearest_rank": ordered[math.ceil(0.95 * len(ordered)) - 1],
            "total_ingest": sum(latencies),
            "total_elapsed": time.perf_counter() - started,
        },
        "limitations": [
            "All records are invented; the public report supplies aggregates, not replayable logs.",
            "For runs longer than one minute, the reported peak is deliberately extended as a stress shape; the real campaign did not sustain that peak for this duration.",
            "The five-account rule is a local defensive hypothesis, not an ARTEX signature or Microsoft threshold.",
            "One local SQLite process; no live feed, HTTPS, model, target, concurrency, or field clock.",
            "The result does not establish real adversary detection, field latency, precision, recall, or parity.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=int, default=REPORTED_PEAK_PER_MINUTE)
    args = parser.parse_args(argv)
    try:
        result = run_probe(args.events)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["result"]["check_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
