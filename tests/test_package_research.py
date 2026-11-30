"""The optional source bundle must stay separate from the runtime package."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

import package_research


class ResearchPackageTests(unittest.TestCase):
    def test_separate_manifest_and_symlink_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "reference_artifacts"
            source.mkdir()
            (source / "source.tar").write_bytes(b"inert source bytes")
            (source / "REPORT.md").write_text("Static review only\n", encoding="utf-8")
            old_root, old_release = package_research.ROOT, package_research.RELEASE
            package_research.ROOT, package_research.RELEASE = root, root / "release"
            try:
                count, digest = package_research.build()
                bundle = root / "release" / package_research.BUNDLE_NAME
                self.assertEqual(count, 2)
                self.assertEqual(digest, package_research._hash(bundle / "SHA256SUMS"))
                self.assertIn("  source.tar\n",
                              (bundle / "SHA256SUMS").read_text(encoding="utf-8"))
                self.assertNotIn("CyberSentinel-CounterChain/",
                                 (bundle / "SHA256SUMS").read_text(encoding="utf-8"))
                (source / "bad.tar").symlink_to(source / "source.tar")
                with self.assertRaisesRegex(ValueError, "unsupported entry"):
                    package_research.build()
            finally:
                package_research.ROOT, package_research.RELEASE = old_root, old_release


if __name__ == "__main__":
    unittest.main()
