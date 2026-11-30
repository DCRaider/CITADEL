"""Count and size one verified combined package without reading source contents.

The separately retained SHA256SUMS digest is required. Mutable databases,
credentials, and optional ARTEX source vaults are excluded by default. An
explicit bounded scan can report them separately from the immutable release.
The inert third-party source tars are called out so their size is not
mistaken for executable CounterChain runtime code.
"""

from __future__ import annotations

import argparse
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import sys

from counterchain.verify_integrity import verify as verify_package


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
MUTABLE = ("counterchain/data", "boundarywatch/data")


def category(name: str) -> str:
    if name.startswith("../") and name.endswith(".desktop"):
        return "desktop_launchers"
    if "/tests/" in name:
        return "tests"
    if name.startswith("reference_artifacts/") and name.endswith(".tar"):
        return "inert_artex_source_tars"
    if name.startswith("reference_artifacts/"):
        return "source_review_material"
    if name.endswith(".md"):
        return "documentation"
    if name.endswith((".json", ".jsonl")):
        return "fixtures_and_contracts"
    if name.endswith((".py", ".sh")):
        return "runtime_and_operator_code"
    return "other_immutable_files"


def _megabytes(value: int) -> dict[str, float | int]:
    return {
        "bytes": value,
        "MB_decimal": round(value / 1_000_000, 3),
        "MiB_binary": round(value / 1_048_576, 3),
    }


def _mutable_inventory(root: Path, *, max_entries: int) -> dict:
    files = 0
    size = 0
    entries = 0
    for relative in MUTABLE:
        location = root / relative
        if not location.exists():
            continue
        if location.is_symlink() or not location.is_dir():
            raise ValueError(f"Mutable data path is not a regular directory: {relative}")
        for item in location.rglob("*"):
            entries += 1
            if entries > max_entries:
                raise ValueError("Mutable data inventory exceeded entry cap")
            if item.is_symlink():
                raise ValueError("Mutable data contains a symlink")
            if item.is_file():
                files += 1
                size += item.stat().st_size
            elif not item.is_dir():
                raise ValueError("Mutable data contains a special file")
    return {"included": True, "entries": entries, "files": files,
            **_megabytes(size)}


def inventory(package_root: Path, manifest_sha256: str, *,
              include_mutable: bool = False,
              max_mutable_entries: int = 50_000) -> dict:
    """Return deterministic byte counts for an independently anchored bundle."""
    if type(max_mutable_entries) is not int or not 1 <= max_mutable_entries <= 1_000_000:
        raise ValueError("max_mutable_entries must be 1..1000000")
    root = Path(package_root)
    # Keep the verifier's progress line out of JSON output.
    with redirect_stdout(io.StringIO()):
        problems = verify_package(manifest_sha256, package_root=root)
    if problems:
        raise ValueError("Package integrity failed: " + "; ".join(problems))
    manifest = root / "SHA256SUMS"
    buckets: dict[str, dict[str, int]] = {}
    source_tars = []
    listed_bytes = 0
    listed_files = 0
    for line in manifest.read_text(encoding="utf-8").splitlines():
        _, name = line.split("  ", 1)
        path = root.parent / Path(name).name if name.startswith("../") else root / name
        size = path.stat().st_size
        kind = category(name)
        bucket = buckets.setdefault(kind, {"files": 0, "bytes": 0})
        bucket["files"] += 1
        bucket["bytes"] += size
        listed_files += 1
        listed_bytes += size
        if kind == "inert_artex_source_tars":
            source_tars.append({"name": Path(name).name, **_megabytes(size)})
    manifest_bytes = manifest.stat().st_size
    if sum(item["files"] for item in buckets.values()) != listed_files:
        raise ValueError("Release inventory file accounting differs from manifest")
    if sum(item["bytes"] for item in buckets.values()) != listed_bytes:
        raise ValueError("Release inventory byte accounting differs from manifest")
    return {
        "status": "verified_release_inventory",
        "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
        "allowlisted_files": listed_files,
        "allowlisted_size": _megabytes(listed_bytes),
        "manifest_file": _megabytes(manifest_bytes),
        "immutable_total_files_including_manifest": listed_files + 1,
        "immutable_total_size_including_manifest": _megabytes(listed_bytes + manifest_bytes),
        "categories": {
            key: {"files": value["files"], **_megabytes(value["bytes"])}
            for key, value in sorted(buckets.items())
        },
        "inert_source_tars": source_tars,
        "mutable_data_excluded_from_manifest": (
            _mutable_inventory(root, max_entries=max_mutable_entries)
            if include_mutable else {"included": False, "reason": "not_scanned"}
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package-root", type=Path, default=PACKAGE_ROOT)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--include-mutable", action="store_true",
                        help="Explicitly scan excluded demo data, secrets and vaults")
    parser.add_argument("--max-mutable-entries", type=int, default=50_000)
    args = parser.parse_args()
    try:
        result = inventory(
            args.package_root, args.manifest_sha256,
            include_mutable=args.include_mutable,
            max_mutable_entries=args.max_mutable_entries,
        )
    except (OSError, UnicodeError, ValueError) as exc:
        print(f"release_inventory: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
