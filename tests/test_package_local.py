"""A release rebuild must not follow a planted destination symlink."""

from __future__ import annotations

from pathlib import Path
import os
import tempfile
import unittest
from unittest.mock import patch

import package_local


class PackageBuildTests(unittest.TestCase):
    def test_combined_release_includes_portable_offline_demo(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "counterchain").mkdir()
            (root / "counterchain" / "module.py").write_text("safe\n", encoding="utf-8")
            (root / "boundarywatch").mkdir()
            (root / "boundarywatch" / "module.py").write_text("safe\n", encoding="utf-8")
            (root / "deploy").mkdir()
            (root / "deploy" / "README.md").write_text("offline deploy\n", encoding="utf-8")
            (root / "START_HERE.md").write_text("start\n", encoding="utf-8")
            (root / "OPEN_DEMO.html").write_text(
                "<!doctype html><title>offline</title>\n", encoding="utf-8"
            )
            references = root / "reference_artifacts"
            references.mkdir()
            (references / "source.tar").write_bytes(b"inert third-party source")
            (references / "REVIEW.md").write_text("review metadata\n", encoding="utf-8")
            for name in ("START_CITADEL.command", "START_CITADEL.sh"):
                (root / name).write_text("start console\n", encoding="utf-8")
            for name in ("CyberSentinel-CounterChain.desktop",
                         "CyberSentinel-BoundaryWatch.desktop"):
                (root / name).write_text("[Desktop Entry]\n", encoding="utf-8")
            release = root / "release"
            original_root, original_release = package_local.ROOT, package_local.RELEASE
            package_local.ROOT, package_local.RELEASE = root, release
            try:
                package_local.build("CyberSentinel-CounterChain", "counterchain")
            finally:
                package_local.ROOT, package_local.RELEASE = original_root, original_release
            bundle = release / "CyberSentinel-CounterChain"
            self.assertEqual((bundle / "OPEN_DEMO.html").read_text(encoding="utf-8"),
                             "<!doctype html><title>offline</title>\n")
            self.assertIn("  OPEN_DEMO.html\n",
                          (bundle / "SHA256SUMS").read_text(encoding="utf-8"))
            self.assertFalse((bundle / "reference_artifacts").exists())
            self.assertEqual((bundle / "deploy" / "README.md").read_text(encoding="utf-8"),
                             "offline deploy\n")
            self.assertIn("  deploy/README.md\n",
                          (bundle / "SHA256SUMS").read_text(encoding="utf-8"))
            for name in ("START_CITADEL.command", "START_CITADEL.sh"):
                self.assertEqual((bundle / name).read_text(encoding="utf-8"),
                                 "start console\n")
                self.assertIn(f"  {name}\n",
                              (bundle / "SHA256SUMS").read_text(encoding="utf-8"))

    def test_release_directory_must_be_installer_owned(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            release = root / "release"
            release.mkdir(mode=0o700)
            original_root, original_release = package_local.ROOT, package_local.RELEASE
            package_local.ROOT, package_local.RELEASE = root, release
            try:
                with patch.object(package_local.os, "geteuid", return_value=os.geteuid() + 1):
                    with self.assertRaisesRegex(ValueError, "installer-owned"):
                        package_local.build("CyberSentinel-BoundaryWatch", "boundarywatch")
            finally:
                package_local.ROOT, package_local.RELEASE = original_root, original_release

    def test_existing_release_symlink_cannot_redirect_copy(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "boundarywatch"
            source.mkdir()
            (source / "module.py").write_text("safe\n", encoding="utf-8")
            (root / "BOUNDARYWATCH_START_HERE.md").write_text("start\n", encoding="utf-8")
            (root / "CyberSentinel-BoundaryWatch.desktop").write_text(
                "[Desktop Entry]\n", encoding="utf-8"
            )
            release = root / "release"
            release.mkdir(mode=0o700)
            old_target = release / "CyberSentinel-BoundaryWatch" / "boundarywatch"
            old_target.mkdir(parents=True)
            victim = root / "outside.txt"
            victim.write_text("unchanged\n", encoding="utf-8")
            (old_target / "module.py").symlink_to(victim)
            original_root, original_release = package_local.ROOT, package_local.RELEASE
            package_local.ROOT, package_local.RELEASE = root, release
            try:
                package_local.build("CyberSentinel-BoundaryWatch", "boundarywatch")
            finally:
                package_local.ROOT, package_local.RELEASE = original_root, original_release
            self.assertEqual(victim.read_text(encoding="utf-8"), "unchanged\n")
            installed = release / "CyberSentinel-BoundaryWatch" / "boundarywatch" / "module.py"
            self.assertFalse(installed.is_symlink())
            self.assertEqual(installed.read_text(encoding="utf-8"), "safe\n")


if __name__ == "__main__":
    unittest.main()
