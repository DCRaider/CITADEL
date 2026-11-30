#!/usr/bin/env python3
"""Generate independent local demo tokens without displaying their values.

For a deployed service, provision these credentials through the environment's
approved secret manager. Keep one token set and one DB per security domain.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import secrets
import stat
import sys


ROLES = ("ingest", "rapid_ingest", "rapid_repair",
         "lab_ingest", "dossier_ingest", "dossier_reviewer",
         "llm", "approver", "verifier", "boundarywatch_policy_ingest",
         "boundarywatch_sensor_ingest", "boundarywatch_demo_ingest")


def generate(directory: Path, roles: tuple[str, ...] = ROLES) -> list[Path]:
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if stat.S_IMODE(directory.stat().st_mode) & 0o077:
        raise ValueError("Token directory must not be accessible to group or other users")
    paths = [directory / f"{role}.token" for role in roles]
    if any(path.exists() for path in paths):
        raise FileExistsError("One or more role tokens already exist; refusing to replace them")
    created: list[Path] = []
    try:
        for path in paths:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created.append(path)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(secrets.token_urlsafe(48) + "\n")
        return paths
    except Exception:
        for path in created:
            path.unlink(missing_ok=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path,
                        default=Path(__file__).resolve().parent / "demo_secrets",
                        help="Private directory for demo tokens")
    parser.add_argument("--role", choices=ROLES,
                        help="Generate only one missing role token for an existing demo")
    args = parser.parse_args()
    try:
        paths = generate(args.directory, (args.role,) if args.role else ROLES)
    except (OSError, ValueError) as exc:
        print(f"counterchain_tokens: {exc}", file=sys.stderr)
        return 2
    print("Created distinct demo tokens (values not shown):")
    for path in paths:
        print(path)
    print("Use separately provisioned credentials for deployment.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
