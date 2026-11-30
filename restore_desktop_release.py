"""Restore one retained Desktop package after verifying its independent digest.

Run from trusted local source with all demo GUI/HTTPS/SQLite writers stopped.
The package backup and its private `.launchers` sidecar come from an earlier
successful install. A rollback restores the older data snapshot as well; the
current package and data remain in a new private hidden backup.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import uuid

from counterchain.verify_integrity import verify as verify_package
from install_desktop_release import LAUNCHERS, require_private_tree


PACKAGE = "CyberSentinel-CounterChain"
BACKUP_PREFIXES = (f".previous-{PACKAGE}-", f".pre-rollback-{PACKAGE}-")


def _private_desktop(desktop: Path) -> None:
    if desktop.is_symlink() or not desktop.is_dir():
        raise ValueError("Desktop must be a regular private directory")
    info = desktop.stat()
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise ValueError("Desktop must be installer-owned and private (mode 700)")


def _trusted_tree(path: Path, *, private: bool) -> None:
    if path.is_symlink() or not path.is_dir():
        raise ValueError("Rollback input must be a regular directory")
    entries = (path, *path.rglob("*"))
    for item in entries:
        info = item.lstat()
        if info.st_uid != os.geteuid() or stat.S_ISLNK(info.st_mode):
            raise ValueError("Rollback input has an unowned file or symlink")
        if stat.S_ISDIR(info.st_mode):
            if stat.S_IMODE(info.st_mode) & (0o077 if private else 0o022):
                raise ValueError("Rollback directory permissions are too broad")
        elif stat.S_ISREG(info.st_mode):
            # A 0700 sidecar parent keeps old 0644 Desktop launchers private;
            # reject writable launchers without changing their original mode.
            if stat.S_IMODE(info.st_mode) & 0o022:
                raise ValueError("Rollback file permissions are too broad")
        else:
            raise ValueError("Rollback input contains a special file")


def _verify(stage_root: Path, digest: str) -> None:
    # This verifier belongs to trusted restore source, not to the staged
    # untrusted package. No staged Python or launcher is executed here.
    problems = verify_package(digest, package_root=stage_root / PACKAGE)
    if problems:
        raise ValueError("Rollback package integrity failed: " + "; ".join(problems))


def restore(desktop: Path, backup: Path, digest: str) -> Path:
    desktop = Path(desktop)
    backup = Path(backup)
    _private_desktop(desktop)
    if (not backup.is_absolute() or backup.parent != desktop
            or not any(backup.name.startswith(prefix) for prefix in BACKUP_PREFIXES)
            or backup.name.endswith(".launchers")):
        raise ValueError("Backup must be a hidden package directly under this Desktop")
    sidecar = desktop / f"{backup.name}.launchers"
    _trusted_tree(backup, private=False)
    _trusted_tree(sidecar, private=True)
    if {item.name for item in sidecar.iterdir()} != set(LAUNCHERS):
        raise ValueError("Rollback launcher sidecar is incomplete or has extra files")
    for relative in ("counterchain/data", "boundarywatch/data"):
        mutable = backup / relative
        if mutable.exists():
            require_private_tree(mutable)
    current = desktop / PACKAGE
    if current.is_symlink() or not current.is_dir():
        raise ValueError("Current package must be a regular directory")
    for name in LAUNCHERS:
        path = desktop / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("Current Desktop launcher is unavailable or a symlink")
    stage = Path(tempfile.mkdtemp(prefix=".counterchain-restore-", dir=desktop))
    os.chmod(stage, 0o700)
    previous_current: Path | None = None
    saved_launchers = stage / "current_launchers"
    saved_launchers.mkdir(mode=0o700)
    installed_launchers: set[str] = set()
    moved_current = False
    try:
        staged = stage / PACKAGE
        shutil.copytree(backup, staged)
        for name in LAUNCHERS:
            shutil.copy2(sidecar / name, stage / name)
        _verify(stage, digest)
        try:
            previous_current = desktop / f".pre-rollback-{PACKAGE}-{uuid.uuid4().hex}"
            current.rename(previous_current)
            moved_current = True
            staged.rename(current)
            for name in LAUNCHERS:
                os.replace(desktop / name, saved_launchers / name)
                os.replace(stage / name, desktop / name)
                installed_launchers.add(name)
            _verify(desktop, digest)
            saved_launchers.rename(desktop / f"{previous_current.name}.launchers")
        except Exception:
            for name in reversed(LAUNCHERS):
                destination = desktop / name
                if name in installed_launchers:
                    destination.unlink(missing_ok=True)
                saved = saved_launchers / name
                if saved.exists():
                    os.replace(saved, destination)
            if moved_current:
                if current.exists():
                    current.rename(stage / "failed-restore")
                previous_current.rename(current)
            raise
        print(f"Restored verified package; replaced package retained: {previous_current}")
        return previous_current
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--desktop", type=Path, default=Path.home() / "Desktop")
    parser.add_argument("--backup", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True,
                        help="Previous release digest retained independently")
    args = parser.parse_args()
    try:
        restore(args.desktop, args.backup, args.manifest_sha256)
    except (OSError, ValueError) as exc:
        print(f"restore_desktop_release: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
