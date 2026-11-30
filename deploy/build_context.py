"""Copy only first-party runtime inputs into a temporary offline build context."""

from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import stat
import sys


ROOT = Path(__file__).resolve().parents[1]
ALLOWED = {".py", ".json", ".jsonl", ".csv", ".html"}
SKIP_DIRS = {"tests", "data", "__pycache__", ".pytest_cache", ".mypy_cache"}
MAX_FILE = 2 * 1024 * 1024


def stage(destination: Path) -> tuple[int, str]:
    if destination.exists() and any(destination.iterdir()):
        raise ValueError("Build context must start empty")
    destination.mkdir(parents=True, exist_ok=True)
    records = []
    for package in ("counterchain", "boundarywatch"):
        source = ROOT / package
        for path in sorted(source.rglob("*")):
            relative = path.relative_to(source)
            if SKIP_DIRS.intersection(relative.parts):
                continue
            if path.is_symlink():
                raise ValueError(f"Symlink in runtime source: {path}")
            if path.is_dir():
                continue
            if not path.is_file() or path.suffix not in ALLOWED:
                continue
            if path.stat().st_size > MAX_FILE:
                raise ValueError(f"Oversized runtime file: {path}")
            target = destination / package / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
            target.chmod(0o644)
            records.append((target.relative_to(destination).as_posix(),
                            hashlib.sha256(target.read_bytes()).hexdigest()))
    for relative in ("deploy/Dockerfile", "deploy/entrypoint.py"):
        source = ROOT / relative
        if source.is_symlink() or not stat.S_ISREG(source.stat().st_mode):
            raise ValueError(f"Invalid build input: {relative}")
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        target.chmod(0o644)
        records.append((relative, hashlib.sha256(target.read_bytes()).hexdigest()))
    if not records:
        raise ValueError("No runtime files copied")
    manifest = "".join(f"{digest}  {path}\n" for path, digest in sorted(records))
    return len(records), hashlib.sha256(manifest.encode()).hexdigest()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: build_context.py EMPTY_DIRECTORY")
    count, digest = stage(Path(sys.argv[1]))
    print(f"Runtime context: {count} files; manifest SHA-256 {digest}")
