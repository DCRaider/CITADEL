"""Build a separate, inert ARTEX source research bundle.

The resulting directory is a sibling of the verified CITADEL runtime. Its
contents are never imported by the defensive service or model tools.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import stat
import tempfile
import uuid


ROOT = Path(__file__).resolve().parent
RELEASE = ROOT / "release"
BUNDLE_NAME = "CITADEL-ARTEX-static-sources"


def _hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def build() -> tuple[int, str]:
    source = ROOT / "reference_artifacts"
    if source.is_symlink() or not source.is_dir():
        raise ValueError("Reference source directory is unavailable")
    RELEASE.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = RELEASE.stat()
    if (RELEASE.is_symlink() or not stat.S_ISDIR(info.st_mode)
            or stat.S_IMODE(info.st_mode) & 0o077
            or info.st_uid != os.geteuid()):
        raise ValueError("Release directory must be installer-owned and private")
    stage = Path(tempfile.mkdtemp(prefix=".research-stage-", dir=RELEASE))
    bundle = stage / BUNDLE_NAME
    bundle.mkdir(mode=0o700)
    try:
        source_files = sorted(source.iterdir(), key=lambda item: item.name)
        if not source_files:
            raise ValueError("Reference source directory is empty")
        for item in source_files:
            if item.is_symlink() or not item.is_file() or not stat.S_ISREG(
                    item.stat().st_mode):
                raise ValueError("Reference source contains an unsupported entry")
            shutil.copy2(item, bundle / item.name)
        files = sorted(bundle.iterdir(), key=lambda item: item.name)
        manifest = bundle / "SHA256SUMS"
        manifest.write_text(
            "".join(f"{_hash(item)}  {item.name}\n" for item in files),
            encoding="utf-8",
        )
        digest = _hash(manifest)
        destination = RELEASE / BUNDLE_NAME
        if destination.is_symlink() or (destination.exists()
                                        and not destination.is_dir()):
            raise ValueError("Existing research bundle is unsafe")
        backup = RELEASE / f".previous-{BUNDLE_NAME}-{uuid.uuid4().hex}"
        moved_old = False
        if destination.exists():
            destination.rename(backup)
            moved_old = True
        try:
            bundle.rename(destination)
        except Exception:
            if moved_old:
                backup.rename(destination)
            raise
        if moved_old:
            shutil.rmtree(backup)
        print(f"{BUNDLE_NAME}: {len(files)} files; SHA256SUMS digest {digest}")
        return len(files), digest
    finally:
        if stage.exists():
            shutil.rmtree(stage)


if __name__ == "__main__":
    build()
