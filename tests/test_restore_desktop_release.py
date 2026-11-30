"""A rollback verifies old bytes and restores launchers with the old package."""

from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

import install_desktop_release as installer
import restore_desktop_release as rollback
from counterchain.artex_source_vault import copy_local_source


class RestoreTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.release = self.root / "release"
        self.release.mkdir(mode=0o700)
        self.desktop = self.root / "Desktop"
        self.desktop.mkdir(mode=0o700)
        self.package = self.release / rollback.PACKAGE
        (self.package / "counterchain").mkdir(parents=True)
        (self.package / "boundarywatch").mkdir()
        (self.package / "counterchain/verify_integrity.py").write_text("new\n")
        (self.package / "boundarywatch/core.py").write_text("new\n")
        for name in installer.LAUNCHERS:
            (self.release / name).write_text("new " + name)
        self.new_digest = self.write_manifest(self.package, self.release)
        vaults = {}
        digests = {}
        for source_id in installer.SOURCE_VAULTS:
            source = self.root / f"source-{source_id}"
            source.mkdir()
            (source / "readme.txt").write_text("synthetic inert source")
            vault = self.root / f"vault-{source_id}"
            receipt = copy_local_source(
                source, vault, security_domain="local-demo",
                claimed_family="original_artex" if source_id == "historical_e6ec"
                else "baarai_fork",
                revision_claim="synthetic", source_ref="offline-test",
            )
            vaults[source_id] = vault
            digests[source_id] = receipt["manifest_sha256"]
        for name, value in (("RELEASE", self.release), ("SOURCE_VAULTS", vaults),
                            ("SOURCE_VAULT_DIGESTS", digests)):
            change = patch.object(installer, name, value)
            change.start()
            self.addCleanup(change.stop)
        old = self.desktop / rollback.PACKAGE
        shutil.copytree(self.package, old)
        (old / "counterchain/verify_integrity.py").write_text("old\n")
        for name in installer.LAUNCHERS:
            (self.desktop / name).write_text("old " + name)
        self.old_digest = self.write_manifest(old, self.desktop)

    @staticmethod
    def write_manifest(package: Path, parent: Path) -> str:
        lines = [
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  "
            f"{path.relative_to(package).as_posix()}"
            for path in sorted(package.rglob("*"))
            if path.is_file() and path.name != "SHA256SUMS"
            and "data" not in path.relative_to(package).parts
        ]
        lines.extend(
            f"{hashlib.sha256((parent / name).read_bytes()).hexdigest()}  ../{name}"
            for name in installer.LAUNCHERS
        )
        manifest = package / "SHA256SUMS"
        manifest.write_text("\n".join(lines) + "\n")
        return hashlib.sha256(manifest.read_bytes()).hexdigest()

    def upgraded_backup(self) -> Path:
        previous = installer.install(self.desktop, self.new_digest)
        self.assertIsNotNone(previous)
        return previous

    def test_restores_verified_old_package_and_both_launchers(self) -> None:
        backup = self.upgraded_backup()
        replaced = rollback.restore(self.desktop, backup, self.old_digest)
        self.assertEqual(
            (self.desktop / rollback.PACKAGE / "counterchain/verify_integrity.py").read_text(),
            "old\n",
        )
        for name in installer.LAUNCHERS:
            self.assertEqual((self.desktop / name).read_text(), "old " + name)
            self.assertEqual(
                (self.desktop / f"{replaced.name}.launchers" / name).read_text(),
                "new " + name,
            )
        self.assertTrue(backup.is_dir())
        self.assertEqual((replaced / "counterchain/verify_integrity.py").read_text(),
                         "new\n")
        # The displaced current package has its own sidecar and can be
        # restored using its separately retained manifest digest.
        rollback.restore(self.desktop, replaced, self.new_digest)
        self.assertEqual(
            (self.desktop / rollback.PACKAGE / "counterchain/verify_integrity.py").read_text(),
            "new\n",
        )
        for name in installer.LAUNCHERS:
            self.assertEqual((self.desktop / name).read_text(), "new " + name)

    def test_tampered_backup_is_rejected_before_swap(self) -> None:
        backup = self.upgraded_backup()
        (backup / "counterchain/verify_integrity.py").write_text("tampered\n")
        with self.assertRaisesRegex(ValueError, "integrity"):
            rollback.restore(self.desktop, backup, self.old_digest)
        self.assertEqual(
            (self.desktop / rollback.PACKAGE / "counterchain/verify_integrity.py").read_text(),
            "new\n",
        )
        self.assertFalse(list(self.desktop.glob(".pre-rollback-*")))

    def test_tampered_launcher_sidecar_is_rejected_before_swap(self) -> None:
        backup = self.upgraded_backup()
        sidecar = self.desktop / f"{backup.name}.launchers"
        (sidecar / installer.LAUNCHERS[0]).write_text("tampered launcher")
        with self.assertRaisesRegex(ValueError, "integrity"):
            rollback.restore(self.desktop, backup, self.old_digest)
        self.assertEqual(
            (self.desktop / rollback.PACKAGE / "counterchain/verify_integrity.py").read_text(),
            "new\n",
        )
        self.assertFalse(list(self.desktop.glob(".pre-rollback-*")))

    def test_second_launcher_failure_restores_current_package(self) -> None:
        backup = self.upgraded_backup()
        original_replace = rollback.os.replace

        def fail_second_new_launcher(source: str | Path, target: str | Path) -> None:
            path = Path(source)
            if (path.name == installer.LAUNCHERS[1]
                    and path.parent.name.startswith(".counterchain-restore-")):
                raise OSError("synthetic launcher failure")
            original_replace(source, target)

        with patch.object(rollback.os, "replace", side_effect=fail_second_new_launcher):
            with self.assertRaisesRegex(OSError, "launcher failure"):
                rollback.restore(self.desktop, backup, self.old_digest)
        self.assertEqual(
            (self.desktop / rollback.PACKAGE / "counterchain/verify_integrity.py").read_text(),
            "new\n",
        )
        for name in installer.LAUNCHERS:
            self.assertEqual((self.desktop / name).read_text(), "new " + name)
        self.assertFalse(list(self.desktop.glob(".pre-rollback-*")))
        self.assertFalse(list(self.desktop.glob(".counterchain-restore-*")))


if __name__ == "__main__":
    unittest.main()
