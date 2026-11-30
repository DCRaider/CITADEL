"""Build exact-file offline demo bundles from independently written source."""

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


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def build(name: str, package: str) -> None:
    source = ROOT / package
    RELEASE.mkdir(mode=0o700, parents=True, exist_ok=True)
    if (RELEASE.is_symlink() or not RELEASE.is_dir()
            or RELEASE.stat().st_uid != os.geteuid()
            or stat.S_IMODE(RELEASE.stat().st_mode) & 0o077):
        raise ValueError("Release directory must be installer-owned, private and non-symlinked")
    stage = Path(tempfile.mkdtemp(prefix=".package-stage-", dir=RELEASE))
    bundle = stage / name
    target = bundle / package
    bundle.mkdir(mode=0o700)
    start_document = ROOT / ("START_HERE.md" if package == "counterchain"
                             else "BOUNDARYWATCH_START_HERE.md")
    if not start_document.is_file():
        raise FileNotFoundError(start_document)
    shutil.copy2(start_document, bundle / "START_HERE.md")
    def copy_sources(source_dir: Path, target_dir: Path) -> None:
        target_dir.mkdir(parents=True, exist_ok=True)
        for file in sorted(source_dir.rglob("*")):
            relative = file.relative_to(source_dir)
            if "__pycache__" in relative.parts or "data" in relative.parts:
                continue
            if file.is_symlink():
                raise ValueError(f"Source contains a symlink: {file}")
            if file.is_dir():
                continue
            if not file.is_file():
                raise ValueError(f"Source contains a special file: {file}")
            destination = target_dir / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(file, destination)

    try:
        copy_sources(source, target)
        launchers = [ROOT / f"{name}.desktop"]
        if package == "counterchain":
            # Keep the standalone presentation, and package the separate
            # data-driven local console entry points for each desktop OS.
            portable_demo = ROOT / "OPEN_DEMO.html"
            if portable_demo.is_symlink() or not portable_demo.is_file():
                raise FileNotFoundError(portable_demo)
            shutil.copy2(portable_demo, bundle / portable_demo.name)
            for starter_name in ("START_CITADEL.command", "START_CITADEL.sh"):
                starter = ROOT / starter_name
                if starter.is_symlink() or not starter.is_file():
                    raise FileNotFoundError(starter)
                shutil.copy2(starter, bundle / starter_name)
            # One deployable bundle exposes both defensive read namespaces on 8443.
            copy_sources(ROOT / "boundarywatch", bundle / "boundarywatch")
            # Include the offline service manifests and acceptance runbooks in
            # the combined program so START_HERE links remain usable after a
            # release is installed without the source repository.
            deploy_sources = ROOT / "deploy"
            if deploy_sources.exists() or deploy_sources.is_symlink():
                if deploy_sources.is_symlink() or not deploy_sources.is_dir():
                    raise ValueError("Deployment source must be a regular directory")
                copy_sources(deploy_sources, bundle / "deploy")
            # All third-party ARTEX source material, including its verifier,
            # is distributed in a separate optional sibling archive. Nothing
            # may be added to this verified runtime directory after packaging.
            launchers.append(ROOT / "CyberSentinel-BoundaryWatch.desktop")
        for launcher in launchers:
            if launcher.is_symlink() or not launcher.is_file():
                raise FileNotFoundError(launcher)
            shutil.copy2(launcher, stage / launcher.name)
        paths = [file for file in sorted(bundle.rglob("*")) if file.is_file()]
        lines = [f"{sha256(file)}  {file.relative_to(bundle).as_posix()}"
                 for file in paths]
        lines.extend(f"{sha256(stage / launcher.name)}  ../{launcher.name}"
                     for launcher in launchers)
        manifest = bundle / "SHA256SUMS"
        manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
        digest = sha256(manifest)
        destination = RELEASE / name
        backup = RELEASE / f".previous-{name}-{uuid.uuid4().hex}"
        if destination.is_symlink():
            raise ValueError("Existing release bundle is a symlink")
        moved_old = False
        if destination.exists():
            if not destination.is_dir():
                raise ValueError("Existing release bundle is not a directory")
            destination.rename(backup)
            moved_old = True
        try:
            bundle.rename(destination)
        except Exception:
            if moved_old:
                backup.rename(destination)
            raise
        for launcher in launchers:
            os.replace(stage / launcher.name, RELEASE / launcher.name)
        if moved_old:
            shutil.rmtree(backup)
        print(f"{name}: {len(lines)} files; SHA256SUMS digest {digest}")
    finally:
        if stage.exists():
            shutil.rmtree(stage)


if __name__ == "__main__":
    build("CyberSentinel-CounterChain", "counterchain")
    build("CyberSentinel-BoundaryWatch", "boundarywatch")
