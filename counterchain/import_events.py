#!/usr/bin/env python3
"""Import an operator-selected normalized JSONL export into CounterChain.

This local, headless path is useful for airgapped pipeline exports. It does not
connect to Splunk, run queries, or accept a path from an LLM tool call.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .core import CounterChain, CounterChainError


MAX_LINE_BYTES = 16_384
BATCH_SIZE = 100


def _unique_keys(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number: {value}")


def import_jsonl(chain: CounterChain, source_path: Path) -> dict:
    accepted = duplicates = batches = lines = 0
    batch: list[dict] = []
    with source_path.open("rb") as stream:
        while True:
            raw = stream.readline(MAX_LINE_BYTES + 1)
            if not raw:
                break
            lines += 1
            if len(raw) > MAX_LINE_BYTES:
                raise ValueError(f"line {lines} exceeds {MAX_LINE_BYTES} bytes")
            if not raw.strip():
                continue
            try:
                row = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys,
                                 parse_constant=_reject_constant)
            except (UnicodeDecodeError, ValueError, RecursionError) as exc:
                raise ValueError(f"line {lines}: invalid strict JSON: {exc}") from exc
            if not isinstance(row, dict):
                raise ValueError(f"line {lines}: expected a JSON object")
            batch.append(row)
            if len(batch) == BATCH_SIZE:
                result = chain.ingest_events(batch)
                accepted += result["accepted"]
                duplicates += result["duplicates"]
                batches += 1
                batch.clear()
        if batch:
            result = chain.ingest_events(batch)
            accepted += result["accepted"]
            duplicates += result["duplicates"]
            batches += 1
    return {"lines_read": lines, "batches": batches, "accepted": accepted,
            "duplicates": duplicates, "coverage": chain.get_coverage()}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True, help="Operator-selected domain database")
    parser.add_argument("--jsonl", type=Path, required=True, help="Normalized JSONL export")
    parser.add_argument("--security-domain", default="local-demo",
                        help="Operator-configured security-domain binding")
    args = parser.parse_args()
    try:
        result = import_jsonl(CounterChain(args.db, security_domain=args.security_domain),
                              args.jsonl)
    except (OSError, ValueError, CounterChainError) as exc:
        print(f"counterchain_import: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
