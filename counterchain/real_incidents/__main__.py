"""Inspect the pinned public real-incident casebook without network access."""

from __future__ import annotations

import argparse
import json

from . import CasebookError, get_casebook


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-id", help="Fixed public case ID")
    args = parser.parse_args()
    try:
        result = get_casebook(args.case_id)
    except CasebookError as exc:
        parser.exit(2, f"casebook: {exc}\n")
    print(json.dumps(result, sort_keys=True, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
