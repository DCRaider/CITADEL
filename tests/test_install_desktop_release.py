"""The Desktop installer verifies bytes before use and rolls back failed swaps."""

from __future__ import annotations

import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import install_desktop_release as installer
from counterchain.artex_source_vault import copy_local_source


class DesktopInstallTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.release = self.root / "release"
        self.release.mkdir(mode=0o700)
        self.package = self.release / "CyberSentinel-CounterChain"
        (self.package / "counterchain").mkdir(parents=True)
        (self.package / "boundarywatch").mkdir()
        self.marker = self.root / "staged_verifier_ran"
        (self.package / "counterchain" / "verify_integrity.py").write_text(
            "from pathlib import Path\nPath(" + repr(str(self.marker)) + ").write_text('ran')\n",
            encoding="utf-8",
        )
        (self.package / "boundarywatch" / "core.py").write_text("pass\n", encoding="utf-8")
        for name in installer.LAUNCHERS:
            (self.release / name).write_text("new launcher: " + name, encoding="utf-8")
        lines = []
        for file in sorted(self.package.rglob("*")):
            if file.is_file():
                lines.append(f"{hashlib.sha256(file.read_bytes()).hexdigest()}  "
                             f"{file.relative_to(self.package).as_posix()}")
        for name in installer.LAUNCHERS:
            file = self.release / name
            lines.append(f"{hashlib.sha256(file.read_bytes()).hexdigest()}  ../{name}")
        manifest = self.package / "SHA256SUMS"
        manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
        self.desktop = self.root / "Desktop"
        self.desktop.mkdir(mode=0o700)

        vaults: dict[str, Path] = {}
        digests: dict[str, str] = {}
        for source_id, family in (("historical_e6ec", "original_artex"),
                                  ("baarai_v0_7_0", "baarai_fork")):
            source = self.root / (source_id + "-source")
            source.mkdir()
            (source / "safe.txt").write_text("inert test data", encoding="utf-8")
            vault = self.root / "vaults" / source_id
            receipt = copy_local_source(
                source, vault, security_domain="local-demo",
                claimed_family=family, revision_claim="synthetic-test",
                source_ref="offline-test",
            )
            vaults[source_id] = vault
            digests[source_id] = receipt["manifest_sha256"]
        for name, value in (("RELEASE", self.release),
                            ("SOURCE_VAULTS", vaults),
                            ("SOURCE_VAULT_DIGESTS", digests)):
            changed = patch.object(installer, name, value)
            changed.start()
            self.addCleanup(changed.stop)

    def test_install_never_executes_staged_verifier(self) -> None:
        previous = installer.install(self.desktop, self.digest)
        self.assertIsNone(previous)
        self.assertFalse(self.marker.exists())
        installed = self.desktop / "CyberSentinel-CounterChain"
        self.assertEqual(len(list((installed / "counterchain/data/artex_sources").iterdir())), 2)

    def test_existing_private_data_is_preserved_with_backup(self) -> None:
        old = self.desktop / "CyberSentinel-CounterChain"
        case_data = old / "counterchain/data"
        watch_data = old / "boundarywatch/data"
        case_data.mkdir(parents=True, mode=0o700)
        watch_data.mkdir(parents=True, mode=0o700)
        for directory, name, content in ((case_data, "cases.sqlite", "case bytes"),
                                         (watch_data, "posture.sqlite", "watch bytes")):
            file = directory / name
            file.write_text(content, encoding="utf-8")
            file.chmod(0o600)
        for name in installer.LAUNCHERS:
            (self.desktop / name).write_text("old launcher: " + name, encoding="utf-8")
        backup = installer.install(self.desktop, self.digest)
        self.assertIsNotNone(backup)
        self.assertTrue(backup.is_dir())
        installed = self.desktop / "CyberSentinel-CounterChain"
        self.assertEqual((installed / "counterchain/data/cases.sqlite").read_text(),
                         "case bytes")
        self.assertEqual((installed / "boundarywatch/data/posture.sqlite").read_text(),
                         "watch bytes")
        self.assertEqual((backup / "counterchain/data/cases.sqlite").read_text(),
                         "case bytes")
        sidecar = self.desktop / f"{backup.name}.launchers"
        self.assertEqual(sidecar.stat().st_mode & 0o777, 0o700)
        for name in installer.LAUNCHERS:
            self.assertEqual((sidecar / name).read_text(encoding="utf-8"),
                             "old launcher: " + name)

    def test_post_swap_failure_restores_package_and_launchers(self) -> None:
        old = self.desktop / "CyberSentinel-CounterChain"
        old_data = old / "counterchain/data"
        old_data.mkdir(parents=True, mode=0o700)
        (old_data / "old.sqlite").write_text("old cases", encoding="utf-8")
        (old_data / "old.sqlite").chmod(0o600)
        for name in installer.LAUNCHERS:
            (self.desktop / name).write_text("old launcher: " + name, encoding="utf-8")
        original_verify = installer.verify_staged
        calls = 0

        def fail_after_swap(root: Path, digest: str) -> None:
            nonlocal calls
            calls += 1
            if calls == 2:
                raise ValueError("synthetic post-swap failure")
            original_verify(root, digest)

        with patch.object(installer, "verify_staged", side_effect=fail_after_swap):
            with self.assertRaisesRegex(ValueError, "post-swap failure"):
                installer.install(self.desktop, self.digest)
        self.assertEqual((old_data / "old.sqlite").read_text(encoding="utf-8"), "old cases")
        for name in installer.LAUNCHERS:
            self.assertEqual((self.desktop / name).read_text(encoding="utf-8"),
                             "old launcher: " + name)
        self.assertFalse(list(self.desktop.glob(".counterchain-install-*")))
        self.assertFalse(list(self.desktop.glob(".previous-CyberSentinel-CounterChain-*")))

    def test_digest_and_private_desktop_are_required(self) -> None:
        with self.assertRaisesRegex(ValueError, "independently supplied digest"):
            installer.install(self.desktop, "0" * 64)
        self.assertFalse(self.marker.exists())
        self.assertFalse((self.desktop / "CyberSentinel-CounterChain").exists())
        self.desktop.chmod(0o777)
        with self.assertRaisesRegex(ValueError, "private"):
            installer.install(self.desktop, self.digest)

    def test_second_launcher_failure_restores_first_launcher_and_package(self) -> None:
        old = self.desktop / "CyberSentinel-CounterChain"
        old.mkdir()
        (old / "old.txt").write_text("old package", encoding="utf-8")
        for name in installer.LAUNCHERS:
            (self.desktop / name).write_text("old launcher: " + name, encoding="utf-8")
        original_replace = installer.os.replace

        def fail_second_new_launcher(source: str | Path, target: str | Path) -> None:
            path = Path(source)
            if (path.name == installer.LAUNCHERS[1]
                    and path.parent.name.startswith(".counterchain-install-")):
                raise OSError("synthetic second launcher failure")
            original_replace(source, target)

        with patch.object(installer.os, "replace", side_effect=fail_second_new_launcher):
            with self.assertRaisesRegex(OSError, "second launcher failure"):
                installer.install(self.desktop, self.digest)
        self.assertEqual((old / "old.txt").read_text(encoding="utf-8"), "old package")
        for name in installer.LAUNCHERS:
            self.assertEqual((self.desktop / name).read_text(encoding="utf-8"),
                             "old launcher: " + name)
        self.assertFalse(list(self.desktop.glob(".counterchain-install-*")))

    def test_source_vault_digest_mismatch_blocks_install(self) -> None:
        bad = dict(installer.SOURCE_VAULT_DIGESTS)
        bad["historical_e6ec"] = "0" * 64
        with patch.object(installer, "SOURCE_VAULT_DIGESTS", bad):
            with self.assertRaises(ValueError):
                installer.install(self.desktop, self.digest)
        self.assertFalse((self.desktop / "CyberSentinel-CounterChain").exists())

    def test_existing_package_requires_both_prior_launchers_for_rollback(self) -> None:
        old = self.desktop / "CyberSentinel-CounterChain"
        old.mkdir()
        (old / "old.txt").write_text("old package", encoding="utf-8")
        (self.desktop / installer.LAUNCHERS[0]).write_text(
            "old launcher", encoding="utf-8"
        )
        with self.assertRaisesRegex(ValueError, "both prior Desktop launchers"):
            installer.install(self.desktop, self.digest)
        self.assertEqual((old / "old.txt").read_text(encoding="utf-8"), "old package")
        self.assertFalse(list(self.desktop.glob(".previous-CyberSentinel-CounterChain-*")))


if __name__ == "__main__":
    unittest.main()
