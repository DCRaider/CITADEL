"""Stage and verify the combined offline Desktop demo before replacing it.

The previous combined package is retained as a private hidden Desktop backup.
Mutable demo databases and credentials are copied into the new package, while
the two pinned local-demo ARTEX vaults are copied from reviewed local storage.
No network, ARTEX build, or ARTEX execution occurs here.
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

from counterchain.artex_source_vault import verify_local_vault
from counterchain.verify_integrity import verify as verify_package


ROOT = Path(__file__).resolve().parent
RELEASE = ROOT / "release"
SOURCE_VAULTS = {
    "historical_e6ec": ROOT / "source_copy/vault/local_demo_artex_e6ec569",
    "baarai_v0_7_0": ROOT / "source_copy/vault/local_demo_artex_baarai_v0_7_0",
}
SOURCE_VAULT_DIGESTS = {
    "historical_e6ec": "3c043238f2921c8fcb006eda63b14fa2fed472dbbd7035b862d048a1e0cdaa3d",
    "baarai_v0_7_0": "670b2c8c133465c73f1cdfae82b9c7e0f73eead6b1b304fd9de43caa56677bd0",
}
LAUNCHERS = ("CyberSentinel-CounterChain.desktop",
             "CyberSentinel-BoundaryWatch.desktop")


def require_private_tree(path: Path) -> None:
    if path.is_symlink() or not path.is_dir():
        raise ValueError(f"Expected a regular private directory: {path}")
    for item in (path, *path.rglob("*")):
        info = item.lstat()
        mode = info.st_mode
        if info.st_uid != os.geteuid():
            raise ValueError(f"Data tree entry is not owned by the installer account: {item}")
        if stat.S_ISLNK(mode):
            raise ValueError(f"Symlink in private data tree: {item}")
        if stat.S_ISDIR(mode):
            if stat.S_IMODE(mode) & 0o077:
                raise ValueError(f"Data directory is not private: {item}")
        elif stat.S_ISREG(mode):
            if stat.S_IMODE(mode) & 0o077:
                raise ValueError(f"Data file is not private: {item}")
        else:
            raise ValueError(f"Special file in private data tree: {item}")


def verify_staged(stage_root: Path, digest: str) -> None:
    # This verifier was imported from the trusted installer source. Never run
    # Python code out of a release package before verifying its pinned bytes.
    problems = verify_package(
        digest, package_root=stage_root / "CyberSentinel-CounterChain"
    )
    if problems:
        raise ValueError(f"Staged package integrity failed: {'; '.join(problems)}")


def install(desktop: Path, digest: str) -> Path | None:
    if desktop.is_symlink() or not desktop.is_dir():
        raise ValueError("Desktop path is not a regular directory")
    desktop_info = desktop.stat()
    if (desktop_info.st_uid != os.geteuid()
            or stat.S_IMODE(desktop_info.st_mode) & 0o077):
        raise ValueError("Desktop must be installer-owned and private (mode 700)")
    if (RELEASE.is_symlink() or not RELEASE.is_dir()
            or RELEASE.stat().st_uid != os.geteuid()
            or stat.S_IMODE(RELEASE.stat().st_mode) & 0o077):
        raise ValueError("Release directory must be installer-owned and private")
    source = RELEASE / "CyberSentinel-CounterChain"
    if source.is_symlink() or not source.is_dir():
        raise ValueError("Combined release is unavailable")
    for item in source.rglob("*"):
        if item.is_symlink():
            raise ValueError("Combined release contains a symlink")
    for path in SOURCE_VAULTS.values():
        require_private_tree(path)
    stage_root = Path(tempfile.mkdtemp(prefix=".counterchain-install-", dir=desktop))
    os.chmod(stage_root, 0o700)
    previous: Path | None = None
    try:
        staged = stage_root / source.name
        shutil.copytree(source, staged)
        for name in LAUNCHERS:
            launcher = RELEASE / name
            if launcher.is_symlink() or not launcher.is_file():
                raise ValueError(f"Missing regular launcher: {name}")
            shutil.copy2(launcher, stage_root / name)
        current = desktop / source.name
        if current.is_symlink():
            raise ValueError("Existing combined Desktop package is a symlink")
        if current.exists() and not current.is_dir():
            raise ValueError("Existing combined Desktop package is not a directory")
        if current.exists():
            for name in LAUNCHERS:
                old_launcher = desktop / name
                if old_launcher.is_symlink() or not old_launcher.is_file():
                    raise ValueError(
                        f"Existing package requires both prior Desktop launchers: {name}"
                    )
                info = old_launcher.stat()
                if (info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) & 0o022):
                    raise ValueError(f"Existing Desktop launcher is not trusted: {name}")
        old_case_data = current / "counterchain/data"
        if old_case_data.is_dir():
            require_private_tree(old_case_data)
            shutil.copytree(old_case_data, staged / "counterchain/data")
        old_bw_data = current / "boundarywatch/data"
        if not old_bw_data.is_dir():
            legacy = desktop / "CyberSentinel-BoundaryWatch"
            if legacy.is_symlink():
                raise ValueError("Legacy BoundaryWatch package is a symlink")
            old_bw_data = legacy / "boundarywatch/data"
        if old_bw_data.is_dir():
            require_private_tree(old_bw_data)
            shutil.copytree(old_bw_data, staged / "boundarywatch/data")
        source_parent = staged / "counterchain/data/artex_sources"
        source_parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(staged / "counterchain/data", 0o700)
        os.chmod(source_parent, 0o700)
        for source_id, vault in SOURCE_VAULTS.items():
            target = source_parent / source_id
            if target.exists():
                shutil.rmtree(target)
            shutil.copytree(vault, target)
            require_private_tree(target)
            verified = verify_local_vault(
                target, expected_manifest_sha256=SOURCE_VAULT_DIGESTS[source_id]
            )
            if verified["security_domain"] != "local-demo":
                raise ValueError(f"Source vault {source_id} has the wrong security domain")
        verify_staged(stage_root, digest)
        old_launchers: dict[str, Path] = {}
        old_launcher_dir = stage_root / "previous_launchers"
        old_launcher_dir.mkdir(mode=0o700)
        installed_launchers: set[str] = set()
        installed_package = False
        try:
            if current.exists():
                previous = desktop / f".previous-CyberSentinel-CounterChain-{uuid.uuid4().hex}"
                current.rename(previous)
            staged.rename(current)
            installed_package = True
            for name in LAUNCHERS:
                destination = desktop / name
                if destination.is_symlink() or (destination.exists() and not destination.is_file()):
                    raise ValueError(f"Existing Desktop launcher is not a regular file: {name}")
                if destination.exists():
                    info = destination.stat()
                    if (info.st_uid != os.geteuid()
                            or stat.S_IMODE(info.st_mode) & 0o022):
                        raise ValueError(f"Existing Desktop launcher is not trusted: {name}")
                    backup = old_launcher_dir / name
                    os.replace(destination, backup)
                    old_launchers[name] = backup
                os.replace(stage_root / name, destination)
                installed_launchers.add(name)
            verify_staged(desktop, digest)
            if previous is not None and len(old_launchers) == len(LAUNCHERS):
                # Keep old launcher bytes alongside the old package. Its
                # SHA256SUMS includes those launchers, so a later restore can
                # verify the complete prior release before moving any file.
                sidecar = desktop / f"{previous.name}.launchers"
                old_launcher_dir.rename(sidecar)
        except Exception:
            for name in reversed(LAUNCHERS):
                destination = desktop / name
                if name in installed_launchers:
                    destination.unlink(missing_ok=True)
                if name in old_launchers:
                    os.replace(old_launchers[name], destination)
            if installed_package:
                current.rename(stage_root / "failed-package")
            if previous is not None and previous.exists():
                previous.rename(current)
            raise
        print(f"Installed combined package; previous package: {previous or 'none'}")
        return previous
    finally:
        if stage_root.exists():
            shutil.rmtree(stage_root)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--desktop", type=Path,
                        default=Path.home() / "Desktop")
    parser.add_argument("--manifest-sha256", required=True)
    args = parser.parse_args()
    try:
        install(args.desktop, args.manifest_sha256)
    except (OSError, ValueError) as exc:
        print(f"install_desktop_release: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
