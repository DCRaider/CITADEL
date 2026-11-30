"""Offline operator CLI for a private, partitioned at-least-once fanout pilot.

Examples (paths must be in private service-owned directories):

  python3 -m counterchain.enterprise init --journal /private/q/fanout.sqlite \
      --security-domain mission-a --case-dir /private/cases \
      --rapid-dir /private/rapid --partitions 4
  python3 -m counterchain.enterprise enqueue-jsonl --journal /private/q/fanout.sqlite \
      --security-domain mission-a --jsonl /private/export/events.jsonl \
      --producer-id splunk-web --batch-prefix export-20261130
  python3 -m counterchain.enterprise work --journal /private/q/fanout.sqlite \
      --security-domain mission-a --partition 0 --sink case \
      --worker-id case-worker-0 --loop

Run independent case and Rapid workers for each partition. The SQLite journal
is single-host reference storage; do not place it on shared NFS as an HA bus.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import time

from counterchain.private_storage import PrivateStorageError, ensure_private_sqlite_file

from .fanout import FanoutError, FanoutJournal


MAX_LINE_BYTES = 16_384
MAX_IMPORT_BYTES = 512 * 1024 * 1024


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise ValueError("Non-finite JSON number")


def _print(value: dict) -> None:
    print(json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False))


def _import_jsonl(journal: FanoutJournal, path: Path, producer_id: str,
                  batch_prefix: str) -> dict:
    ensure_private_sqlite_file(path, create=False)
    if path.stat().st_size > MAX_IMPORT_BYTES:
        raise FanoutError("capacity", "Input export exceeds offline import limit")
    batches = lines = accepted = duplicates = rapid_enqueued = rapid_skipped = 0
    pending: list[dict] = []

    def flush() -> None:
        nonlocal batches, accepted, duplicates, rapid_enqueued, rapid_skipped
        if not pending:
            return
        batches += 1
        result = journal.enqueue(
            pending, producer_id=producer_id,
            batch_id=f"{batch_prefix}:{batches:08d}",
        )
        accepted += result["accepted"]
        duplicates += result["duplicates"]
        rapid_enqueued += result["rapid_enqueued"]
        rapid_skipped += result["rapid_skipped"]
        pending.clear()

    with path.open("rb") as stream:
        while True:
            raw = stream.readline(MAX_LINE_BYTES + 1)
            if not raw:
                break
            lines += 1
            if len(raw) > MAX_LINE_BYTES:
                raise FanoutError("invalid_event", f"line {lines} exceeds line limit")
            if not raw.strip():
                continue
            try:
                row = json.loads(raw.decode("utf-8"),
                                 object_pairs_hook=_unique_pairs,
                                 parse_constant=_reject_constant)
            except (UnicodeDecodeError, ValueError, RecursionError) as exc:
                raise FanoutError("invalid_event", f"line {lines} is not strict JSON") from exc
            if not isinstance(row, dict):
                raise FanoutError("invalid_event", f"line {lines} must be an object")
            pending.append(row)
            if len(pending) == 100:
                flush()
        flush()
    return {"security_domain": journal.security_domain, "lines": lines,
            "batches": batches, "accepted": accepted, "duplicates": duplicates,
            "rapid_enqueued": rapid_enqueued, "rapid_skipped": rapid_skipped,
            "partial_prior_batches_can_remain": True}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    def common(command: argparse.ArgumentParser) -> None:
        command.add_argument("--journal", type=Path, required=True)
        command.add_argument("--security-domain", required=True)

    init = commands.add_parser("init", help="Create a new domain journal and shard stores")
    common(init)
    init.add_argument("--case-dir", type=Path, required=True)
    init.add_argument("--rapid-dir", type=Path, required=True)
    init.add_argument("--partitions", type=int, default=16)
    init.add_argument("--max-pending-deliveries", type=int, default=50_000)
    init.add_argument("--max-events", type=int, default=500_000)

    enqueue = commands.add_parser("enqueue-jsonl", help="Admit a private normalized export")
    common(enqueue)
    enqueue.add_argument("--jsonl", type=Path, required=True)
    enqueue.add_argument("--producer-id", required=True)
    enqueue.add_argument("--batch-prefix", required=True)

    work = commands.add_parser("work", help="Deliver one lane or poll continuously")
    common(work)
    work.add_argument("--partition", type=int, required=True)
    work.add_argument("--sink", choices=("case", "rapid"), required=True)
    work.add_argument("--worker-id", required=True)
    work.add_argument("--limit", type=int, default=100)
    work.add_argument("--loop", action="store_true")

    status = commands.add_parser("status", help="Show bounded backlog and per-lane state")
    common(status)

    retry = commands.add_parser("retry-blocked", help="Requeue a blocked lane after review")
    common(retry)
    retry.add_argument("--partition", type=int, required=True)
    retry.add_argument("--sink", choices=("case", "rapid"), required=True)
    retry.add_argument("--operator-id", required=True)

    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            journal = FanoutJournal.initialize(
                args.journal, security_domain=args.security_domain,
                case_dir=args.case_dir, rapid_dir=args.rapid_dir,
                partitions=args.partitions,
                max_pending_deliveries=args.max_pending_deliveries,
                max_events=args.max_events,
            )
            _print(journal.status())
            return 0
        journal = FanoutJournal(args.journal, security_domain=args.security_domain)
        if args.command == "enqueue-jsonl":
            _print(_import_jsonl(journal, args.jsonl, args.producer_id,
                                 args.batch_prefix))
            return 0
        if args.command == "status":
            _print(journal.status())
            return 0
        if args.command == "retry-blocked":
            _print(journal.retry_blocked(args.partition, args.sink,
                                         operator_id=args.operator_id))
            return 0
        if args.command == "work":
            store = journal.open_sink(args.partition, args.sink)
            while True:
                result = journal.deliver_once(
                    args.partition, args.sink, worker_id=args.worker_id,
                    store=store, limit=args.limit,
                )
                _print(result)
                if result["status"] == "blocked":
                    return 3
                if not args.loop:
                    return 0
                if result["status"] != "delivered":
                    time.sleep(1)
    except (FanoutError, PrivateStorageError, OSError, ValueError) as exc:
        print(f"counterchain_fanout: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
