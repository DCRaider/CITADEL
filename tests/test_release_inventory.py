"""A verified release inventory separates code, inert source and mutable data."""

from __future__ import annotations

import hashlib
from pathlib import Path
import tempfile
import unittest

from counterchain.release_inventory import inventory


class ReleaseInventoryTests(unittest.TestCase):
    def test_exact_counts_and_excluded_mutable_data(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            desktop = Path(directory)
            package = desktop / "CyberSentinel-CounterChain"
            for relative, data in (
                ("counterchain/core.py", b"code"),
                ("counterchain/tests/test_core.py", b"test"),
                ("counterchain/README.md", b"documentation"),
                ("reference_artifacts/artex_source.tar", b"inert archive bytes"),
            ):
                path = package / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            mutable = package / "counterchain/data/cases.sqlite"
            mutable.parent.mkdir(parents=True)
            mutable.write_bytes(b"private mutable case bytes")
            launchers = []
            for name in ("CyberSentinel-CounterChain.desktop",
                         "CyberSentinel-BoundaryWatch.desktop"):
                path = desktop / name
                path.write_text("desktop launcher", encoding="utf-8")
                launchers.append(path)
            lines = [
                f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(package)}"
                for path in sorted(package.rglob("*"))
                if path.is_file() and "data" not in path.relative_to(package).parts
            ]
            lines += [
                f"{hashlib.sha256(path.read_bytes()).hexdigest()}  ../{path.name}"
                for path in launchers
            ]
            manifest = package / "SHA256SUMS"
            manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
            digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
            default = inventory(package, digest)
            self.assertEqual(default["mutable_data_excluded_from_manifest"],
                             {"included": False, "reason": "not_scanned"})
            result = inventory(package, digest, include_mutable=True)
            self.assertEqual(result["allowlisted_files"], 6)
            self.assertEqual(result["categories"]["inert_artex_source_tars"]["files"], 1)
            self.assertEqual(result["categories"]["runtime_and_operator_code"]["files"], 1)
            self.assertEqual(result["mutable_data_excluded_from_manifest"]["files"], 1)
            self.assertEqual(result["immutable_total_files_including_manifest"], 7)
            (mutable.parent / "second.sqlite").write_bytes(b"more mutable bytes")
            with self.assertRaisesRegex(ValueError, "entry cap"):
                inventory(package, digest, include_mutable=True,
                          max_mutable_entries=1)

    def test_wrong_independent_digest_rejects_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            root.mkdir(exist_ok=True)
            (root / "SHA256SUMS").write_text("", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "integrity"):
                inventory(root, "0" * 64)


if __name__ == "__main__":
    unittest.main()
