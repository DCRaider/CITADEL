"""Integrity traversal stays bounded by immutable release files."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from counterchain.verify_integrity import verify


class VerifyPruneTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.desktop = Path(temp.name)
        self.root = self.desktop / "CyberSentinel-CounterChain"
        code = self.root / "counterchain" / "core.py"
        code.parent.mkdir(parents=True)
        code.write_text("safe release code\n", encoding="utf-8")
        self.launchers = []
        for name in ("CyberSentinel-CounterChain.desktop",
                     "CyberSentinel-BoundaryWatch.desktop"):
            path = self.desktop / name
            path.write_text("launcher\n", encoding="utf-8")
            self.launchers.append(path)
        lines = [f"{hashlib.sha256(code.read_bytes()).hexdigest()}  counterchain/core.py"]
        lines.extend(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  ../{path.name}"
            for path in self.launchers
        )
        manifest = self.root / "SHA256SUMS"
        manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.digest = hashlib.sha256(manifest.read_bytes()).hexdigest()

    def test_mutable_trees_are_pruned_before_descent(self) -> None:
        for relative in ("counterchain/data", "boundarywatch/data"):
            data = self.root / relative
            data.mkdir(parents=True)
            for index in range(50):
                (data / f"private-{index}.sqlite").write_bytes(b"mutable")
        original = os.walk
        visited = []

        def guarded_walk(*args, **kwargs):
            for directory, subdirs, files in original(*args, **kwargs):
                relative = Path(directory).relative_to(self.root)
                self.assertNotIn("data", relative.parts)
                visited.append(relative.as_posix())
                yield directory, subdirs, files

        with patch("counterchain.verify_integrity.os.walk", guarded_walk):
            self.assertEqual(verify(self.digest, package_root=self.root), [])
        self.assertIn("counterchain", visited)
        self.assertIn("boundarywatch", visited)

    def test_mutable_data_root_symlink_is_rejected(self) -> None:
        target = self.desktop / "outside"
        target.mkdir()
        (self.root / "counterchain/data").symlink_to(target, target_is_directory=True)
        problems = verify(self.digest, package_root=self.root)
        self.assertTrue(any("symlink" in issue.lower() for issue in problems))


if __name__ == "__main__":
    unittest.main()
