#!/usr/bin/env python3
"""Create private local demo role tokens without printing credential values."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import secrets


ROLES = ("policy_ingest", "sensor_ingest", "demo_ingest", "llm")


def generate(directory: Path, *, missing_only: bool = False) -> list[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    directory.chmod(0o700)
    created = []
    for role in ROLES:
        path = directory / f"{role}.token"
        if path.exists() or path.is_symlink():
            if missing_only and path.is_file() and not path.is_symlink():
                continue
            raise ValueError(f"Token file already exists: {path.name}")
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                stream.write(secrets.token_urlsafe(48) + "\n")
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        created.append(path)
    return created


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--missing-only", action="store_true")
    args = parser.parse_args()
    created = generate(args.directory, missing_only=args.missing_only)
    print(f"Prepared {len(created)} private BoundaryWatch demo token file(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
