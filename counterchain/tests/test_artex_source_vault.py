"""Offline source intake uses inert synthetic files, never an ARTEX artifact."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from time import perf_counter
import unittest
from unittest.mock import patch

import counterchain.artex_source_vault as source_vault
from counterchain.artex_sca import analyze_source_tree
from counterchain.artex_source_vault import (
    SourceInventory, SourceInventoryCatalog, SourceVaultError,
    copy_local_source, metadata_only_summary,
    plan_isolated_lab_handoff, verify_local_vault,
)


class SourceVaultTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "local_source"
        self.source.mkdir()
        self.vault = self.root / "private_vaults" / "copy-001"

    def _copy(self) -> dict:
        return copy_local_source(
            self.source, self.vault, security_domain="mission-a",
            claimed_family="baarai_fork", revision_claim="unverified-test-rev",
            source_ref="offline-media-001",
        )

    def test_exact_bytes_static_sca_and_no_execution(self) -> None:
        (self.source / "go.mod").write_text(
            "module example.test/demo\nrequire (\n github.com/example/a v1.2.3\n)\n"
            "replace github.com/example/a => ../local\n", encoding="utf-8"
        )
        (self.source / "Dockerfile").write_text(
            "FROM golang:latest\nRUN curl https://example.invalid/tool\n",
            encoding="utf-8",
        )
        (self.source / "compose.yaml").write_text(
            "services:\n  tool:\n    network_mode: host\n    cap_add: [NET_ADMIN]\n",
            encoding="utf-8",
        )
        (self.source / "package-lock.json").write_text(json.dumps({
            "packages": {
                "": {"name": "synthetic"},
                "node_modules/example": {"version": "1.0.0", "resolved":
                                         "https://example.invalid/example.tgz"},
            }
        }), encoding="utf-8")
        code = b"#!/bin/sh\nprintf executed > SHOULD_NOT_EXIST\n\x00binary-tail\n"
        (self.source / "entry.sh").write_bytes(code)
        (self.source / "entry.sh").chmod(0o755)

        result = self._copy()
        self.assertEqual(result["file_count"], 5)
        self.assertEqual((self.vault / "files" / "entry.sh").read_bytes(), code)
        self.assertFalse((self.root / "SHOULD_NOT_EXIST").exists())
        self.assertEqual(stat.S_IMODE(self.vault.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.vault / "files" / "entry.sh").stat().st_mode), 0o600)
        verified = verify_local_vault(
            self.vault, expected_manifest_sha256=result["manifest_sha256"]
        )
        self.assertTrue(verified["verified_copy_integrity"])
        self.assertTrue(verified["independent_manifest_anchor_checked"])
        self.assertFalse(verified["authentic_release_verified"])
        self.assertFalse(verified["malware_free_certified"])
        self.assertEqual(verified["manifest_sha256"], result["manifest_sha256"])

        sca = json.loads((self.vault / "sca_report.json").read_text(encoding="utf-8"))
        self.assertEqual(sca["advisory_matching"],
                         "not_performed_no_offline_advisory_snapshot")
        self.assertIn("go_module_replace_directive_review", sca["review_flags"])
        self.assertIn("container_base_not_digest_pinned", sca["review_flags"])
        self.assertIn("container_build_potential_network_fetch", sca["review_flags"])
        self.assertIn("container_host_network_review", sca["review_flags"])
        self.assertIn("container_net_admin_review", sca["review_flags"])
        self.assertIn("remote_package_resolution_review", sca["review_flags"])
        self.assertEqual(sca["dependency_count"], 2)
        summary = metadata_only_summary(
            self.vault, expected_manifest_sha256=result["manifest_sha256"]
        )
        self.assertEqual(summary["sca_dependency_count"], 2)
        self.assertNotIn("https://example.invalid", json.dumps(summary))
        self.assertNotIn("entry.sh", json.dumps(summary))
        self.assertNotIn("SHOULD_NOT_EXIST", json.dumps(summary))
        inventory = SourceInventory(
            self.vault, expected_manifest_sha256=result["manifest_sha256"],
            security_domain="mission-a",
        )
        self.assertEqual(inventory.summary()["tool_scope"],
                         "read_only_source_metadata_no_code_bytes")
        with self.assertRaises(SourceVaultError):
            SourceInventory(
                self.vault, expected_manifest_sha256=result["manifest_sha256"],
                security_domain="other-domain",
            )

        handoff = plan_isolated_lab_handoff(
            self.vault, lab_domain="authorized-lab", scope_ref="range-001",
            authorization_ref="approval-001", lab_environment_ref="lab-001",
            operator_id="operator-001",
            expected_manifest_sha256=result["manifest_sha256"],
        )
        self.assertEqual(handoff["manifest_sha256"], result["manifest_sha256"])
        self.assertFalse(handoff["model_execution_authority"])
        self.assertEqual(handoff["execution_authority"],
                         "none_this_record_is_not_an_approval")
        with self.assertRaises(SourceVaultError):
            plan_isolated_lab_handoff(
                self.vault, lab_domain="mission-a", scope_ref="range-001",
                authorization_ref="approval-001", lab_environment_ref="lab-001",
                operator_id="operator-001",
                expected_manifest_sha256=result["manifest_sha256"],
            )
        with self.assertRaises(SourceVaultError):
            verify_local_vault(self.vault, expected_manifest_sha256="0" * 64)

    def test_symlink_and_special_paths_are_rejected_without_partial_vault(self) -> None:
        (self.source / "safe.txt").write_text("safe", encoding="utf-8")
        os.symlink(self.root / "outside", self.source / "redirect")
        with self.assertRaises(SourceVaultError):
            self._copy()
        self.assertFalse(self.vault.exists())
        self.assertEqual(list(self.vault.parent.glob(".artex-stage-*")), [])

    def test_swapped_fifo_cannot_block_source_copy(self) -> None:
        """Exercise the descriptor open after a stat-to-open file swap."""
        fifo = self.source / "swapped.txt"
        os.mkfifo(fifo, 0o600)
        child = subprocess.run(
            [sys.executable, "-c",
             "import os; from pathlib import Path; "
             "from counterchain.artex_source_vault import _copy_regular_file; "
             "fd=os.open(os.environ['SOURCE_DIR'], os.O_RDONLY|os.O_DIRECTORY); "
             "_copy_regular_file(fd, 'swapped.txt', Path(os.environ['DEST_FILE']))"],
            cwd=Path(__file__).resolve().parents[2],
            env={**os.environ, "SOURCE_DIR": str(self.source),
                 "DEST_FILE": str(self.root / "copied.txt"),
                 "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True, text=True, timeout=3,
        )
        self.assertNotEqual(child.returncode, 0)
        self.assertIn("non-regular file", child.stderr)
        self.assertFalse((self.root / "copied.txt").exists())

    def test_rejects_vault_nested_under_source_before_creating_parent(self) -> None:
        (self.source / "safe.txt").write_text("safe", encoding="utf-8")
        nested = self.source / "new_private_parent" / "vault"
        with self.assertRaises(SourceVaultError):
            copy_local_source(
                self.source, nested, security_domain="mission-a",
                claimed_family="baarai_fork", revision_claim="unverified-test-rev",
                source_ref="offline-media-001",
            )
        self.assertFalse(nested.parent.exists())

    def test_integrity_rejects_tamper_and_extra_vault_files(self) -> None:
        (self.source / "safe.txt").write_text("safe", encoding="utf-8")
        copied_result = self._copy()
        inventory = SourceInventory(
            self.vault, expected_manifest_sha256=copied_result["manifest_sha256"],
            security_domain="mission-a",
        )
        copied = self.vault / "files" / "safe.txt"
        copied.write_text("changed", encoding="utf-8")
        with self.assertRaises(SourceVaultError):
            verify_local_vault(self.vault)
        self.assertEqual(inventory.summary()["verification_scope"],
                         "startup_or_operator_refresh_snapshot")
        with self.assertRaises(SourceVaultError):
            inventory.reverify()
        with self.assertRaises(SourceVaultError):
            inventory.summary()
        copied.write_text("safe", encoding="utf-8")
        (self.vault / "unexpected.py").write_text("print('not run')", encoding="utf-8")
        with self.assertRaises(SourceVaultError):
            verify_local_vault(self.vault)

    def test_vault_requires_service_owned_directory_and_files(self) -> None:
        (self.source / "safe.txt").write_text("safe", encoding="utf-8")
        result = self._copy()
        verify_local_vault(
            self.vault, expected_manifest_sha256=result["manifest_sha256"]
        )
        with patch("counterchain.artex_source_vault.os.geteuid",
                   return_value=os.geteuid() + 1):
            with self.assertRaisesRegex(SourceVaultError, "service-owned"):
                verify_local_vault(self.vault)

        source_file = self.vault / "files" / "safe.txt"
        real_lstat = Path.lstat

        def foreign_file_lstat(path: Path):
            info = real_lstat(path)
            if path == source_file:
                fields = list(info)
                fields[4] = os.geteuid() + 1
                return os.stat_result(fields)
            return info

        with patch("counterchain.artex_source_vault.Path.lstat",
                   foreign_file_lstat):
            with self.assertRaisesRegex(SourceVaultError, "Vault file must be service-owned"):
                verify_local_vault(self.vault)

    def test_catalog_lists_only_fixed_ids_and_never_accepts_model_paths(self) -> None:
        (self.source / "safe.txt").write_text("safe", encoding="utf-8")
        first = self._copy()
        second_path = self.root / "private_vaults" / "copy-002"
        second = copy_local_source(
            self.source, second_path, security_domain="mission-a",
            claimed_family="other_claim", revision_claim="second-revision",
            source_ref="offline-media-002",
        )
        catalog = SourceInventoryCatalog([
            ("historical", self.vault, first["manifest_sha256"]),
            ("community", second_path, second["manifest_sha256"]),
        ], security_domain="mission-a")
        listing = catalog.read()
        self.assertEqual(listing["source_ids"], ["community", "historical"])
        self.assertNotIn(str(self.vault), json.dumps(listing))
        detail = catalog.read("historical")
        self.assertEqual(detail["source_id"], "historical")
        self.assertTrue(detail["independent_manifest_anchor_checked"])
        self.assertNotIn(str(self.vault), json.dumps(detail))
        with self.assertRaises(SourceVaultError):
            catalog.read("/tmp/arbitrary-path")
        with self.assertRaises(SourceVaultError):
            SourceInventoryCatalog([
                ("historical", self.vault, "0" * 64)
            ], security_domain="mission-a")
        (self.vault / "files" / "safe.txt").write_text("changed", encoding="utf-8")
        with self.assertRaises(SourceVaultError):
            catalog._inventories["historical"].reverify()
        with self.assertRaises(SourceVaultError):
            catalog.read()

    def test_rejects_permissive_parent_and_oversize_file(self) -> None:
        (self.source / "safe.txt").write_text("safe", encoding="utf-8")
        self.vault.parent.mkdir()
        self.vault.parent.chmod(0o755)
        with self.assertRaises(SourceVaultError):
            self._copy()
        self.assertFalse(self.vault.exists())
        self.vault.parent.chmod(0o700)
        with patch.object(source_vault, "MAX_FILE_BYTES", 2):
            with self.assertRaises(SourceVaultError):
                self._copy()
        self.assertFalse(self.vault.exists())

    def test_compose_whitespace_is_bounded(self) -> None:
        content = "\n" * 50_000
        (self.source / "compose.yaml").write_text(content, encoding="utf-8")
        started = perf_counter()
        report = analyze_source_tree(self.source, [{
            "path": "compose.yaml", "size": len(content),
        }])
        self.assertLess(perf_counter() - started, 2.0)
        self.assertEqual(report["analyzed_files"], 1)
        self.assertNotIn("container_host_network_review", report["review_flags"])


if __name__ == "__main__":
    unittest.main()
