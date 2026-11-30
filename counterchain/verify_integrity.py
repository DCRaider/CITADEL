#!/usr/bin/env python3
"""Offline allowlist and SHA-256 check for the installed CounterChain package.

Pass a separately retained manifest digest to anchor the local checksum file.
Mutable data trees are pruned; unexpected immutable code, bytecode, and
symlinks fail. Store-specific admission checks mutable database and vault
paths separately.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import os
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "SHA256SUMS"
LAUNCHERS = (
    "../CyberSentinel-CounterChain.desktop",
    "../CyberSentinel-BoundaryWatch.desktop",
)
LINE = re.compile(r"^([0-9a-f]{64})  (.+)$")


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def verify(expected_manifest_hash: str | None, *,
           package_root: Path | None = None) -> list[str]:
    """Verify a package without importing or executing code from that package.

    The optional root lets a trusted installer inspect a staged copy using
    this already-loaded verifier, before any staged Python can run.
    """
    problems: list[str] = []
    root = ROOT if package_root is None else Path(package_root)
    if root.is_symlink() or not root.is_dir():
        return ["Package root is missing or is a symlink"]
    manifest = root / "SHA256SUMS"
    if manifest.is_symlink() or not manifest.is_file():
        return ["SHA256SUMS is missing or is a symlink"]
    if expected_manifest_hash is not None:
        if not re.fullmatch(r"[0-9a-fA-F]{64}", expected_manifest_hash):
            return ["--manifest-sha256 must be a 64-character SHA-256 hex digest"]
        if not hmac.compare_digest(digest(manifest), expected_manifest_hash.lower()):
            return ["SHA256SUMS differs from the independently supplied digest"]

    expected: dict[str, str] = {}
    for number, line in enumerate(manifest.read_text(encoding="utf-8").splitlines(), 1):
        match = LINE.fullmatch(line)
        if match is None:
            problems.append(f"Invalid manifest line {number}")
            continue
        value, name = match.groups()
        if (name in expected or name == "SHA256SUMS" or name.startswith("/") or
                (".." in Path(name).parts and name not in LAUNCHERS)):
            problems.append(f"Unsafe or duplicate manifest path at line {number}")
            continue
        expected[name] = value

    actual: dict[str, Path] = {}
    mutable_roots = {("counterchain", "data"), ("boundarywatch", "data")}
    # Prune mutable trees before descent. An enterprise data tree may contain
    # millions of records; package verification must scale with immutable
    # release size, not mutable retention. Reject a symlink at each data root.
    for directory, subdirs, files in os.walk(root, topdown=True, followlinks=False):
        parent = Path(directory)
        for dirname in list(subdirs):
            path = parent / dirname
            relative = path.relative_to(root)
            name = relative.as_posix()
            if path.is_symlink():
                problems.append(f"Unexpected symlink: {name}")
                subdirs.remove(dirname)
            elif relative.parts[:2] in mutable_roots:
                subdirs.remove(dirname)
        for filename in files:
            path = parent / filename
            relative = path.relative_to(root)
            name = relative.as_posix()
            if path.is_symlink():
                problems.append(f"Unexpected symlink: {name}")
            elif relative.parts[:2] in mutable_roots:
                problems.append(f"Mutable data root is not a directory: {name}")
            elif path != manifest and path.is_file():
                actual[name] = path
            elif path != manifest:
                problems.append(f"Unexpected special file: {name}")
    for name in LAUNCHERS:
        launcher = root.parent / Path(name).name
        if launcher.is_symlink():
            problems.append(f"Desktop launcher is a symlink: {name}")
        elif launcher.is_file():
            actual[name] = launcher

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
        print("Mutable counterchain/data/ and boundarywatch/data/ were excluded")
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
