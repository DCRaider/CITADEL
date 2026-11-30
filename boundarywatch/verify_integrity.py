#!/usr/bin/env python3
"""Offline allowlist and SHA-256 check for the installed BoundaryWatch package.

Pass a separately retained manifest digest to anchor the local checksum file.
Mutable demo data is excluded; unexpected code, bytecode, and symlinks fail.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "SHA256SUMS"
LAUNCHER = "../CyberSentinel-BoundaryWatch.desktop"
LINE = re.compile(r"^([0-9a-f]{64})  (.+)$")


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def verify(expected_manifest_hash: str | None) -> list[str]:
    problems: list[str] = []
    if MANIFEST.is_symlink() or not MANIFEST.is_file():
        return ["SHA256SUMS is missing or is a symlink"]
    if expected_manifest_hash is not None:
        if not re.fullmatch(r"[0-9a-fA-F]{64}", expected_manifest_hash):
            return ["--manifest-sha256 must be a 64-character SHA-256 hex digest"]
        if not hmac.compare_digest(digest(MANIFEST), expected_manifest_hash.lower()):
            return ["SHA256SUMS differs from the independently supplied digest"]

    expected: dict[str, str] = {}
    for number, line in enumerate(MANIFEST.read_text(encoding="utf-8").splitlines(), 1):
        match = LINE.fullmatch(line)
        if match is None:
            problems.append(f"Invalid manifest line {number}")
            continue
        value, name = match.groups()
        if (name in expected or name == "SHA256SUMS" or name.startswith("/") or
                (".." in Path(name).parts and name != LAUNCHER)):
            problems.append(f"Unsafe or duplicate manifest path at line {number}")
            continue
        expected[name] = value

    actual: dict[str, Path] = {}
    for path in ROOT.rglob("*"):
        relative = path.relative_to(ROOT)
        name = relative.as_posix()
        if path.is_symlink():
            problems.append(f"Unexpected symlink: {name}")
            continue
        if relative.parts[:2] == ("boundarywatch", "data") or path == MANIFEST:
            continue
        if path.is_file():
            actual[name] = path
    launcher = ROOT.parent / "CyberSentinel-BoundaryWatch.desktop"
    if launcher.is_symlink():
        problems.append("Desktop launcher is a symlink")
    elif launcher.is_file():
        actual[LAUNCHER] = launcher

    for name in sorted(expected.keys() - actual.keys()):
        problems.append(f"Missing file: {name}")
    for name in sorted(actual.keys() - expected.keys()):
        problems.append(f"Unexpected file: {name}")
    for name in sorted(expected.keys() & actual.keys()):
        if not hmac.compare_digest(digest(actual[name]), expected[name]):
            problems.append(f"SHA-256 mismatch: {name}")
    if not problems:
        print(f"PASS: {len(expected)} files match; no extra package files or symlinks")
        if expected_manifest_hash is None:
            print("NOTE: manifest was not checked against an independent digest")
        print("Mutable boundarywatch/data/ was excluded")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest-sha256", help="Digest retained outside this package")
    args = parser.parse_args()
    try:
        problems = verify(args.manifest_sha256)
    except (OSError, UnicodeError, ValueError) as exc:
        problems = [f"Integrity check failed: {exc}"]
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
