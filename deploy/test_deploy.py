"""Offline checks for the per-domain manifest and private init contract."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


DEPLOY = Path(__file__).resolve().parent
ROOT = DEPLOY.parent
sys.path.insert(0, str(DEPLOY))
sys.path.insert(0, str(ROOT))

from build_context import stage  # noqa: E402
from entrypoint import prepare, read_config, server_argv  # noqa: E402
from render import load_settings, render  # noqa: E402


class DeploymentTests(unittest.TestCase):
    def settings(self) -> dict:
        return load_settings(DEPLOY / "example-config.json")

    def test_manifest_has_one_writer_and_no_secret_source_in_main(self) -> None:
        settings = self.settings()
        manifest = render(settings)
        items = {item["kind"]: item for item in manifest["items"]}
        self.assertEqual(set(items), {"ServiceAccount", "ConfigMap", "Service",
                                      "StatefulSet", "NetworkPolicy"})
        stateful = items["StatefulSet"]["spec"]
        self.assertEqual(stateful["replicas"], 1)
        self.assertEqual(stateful["volumeClaimTemplates"][0]["spec"]["accessModes"],
                         ["ReadWriteOncePod"])
        pod = stateful["template"]["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertTrue(pod["securityContext"]["runAsNonRoot"])
        self.assertTrue(pod["containers"][0]["securityContext"]["readOnlyRootFilesystem"])
        self.assertTrue(any(mount["name"] == "projected-credentials" for mount in
                            pod["initContainers"][0]["volumeMounts"]))
        self.assertFalse(any(mount["name"] == "projected-credentials" for mount in
                             pod["containers"][0]["volumeMounts"]))
        self.assertEqual(pod["containers"][0]["ports"][0]["containerPort"], 8443)
        self.assertEqual(items["NetworkPolicy"]["spec"]["egress"], [])
        self.assertNotIn("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                         items["ConfigMap"]["data"]["config.json"])

    def test_rejects_unpinned_image(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            data = json.loads((DEPLOY / "example-config.json").read_text())
            data["image"] = "registry.example.invalid/citadel:latest"
            path = Path(folder) / "config.json"
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(ValueError, "pinned"):
                load_settings(path)

    def test_prepare_private_stores_and_server_arguments(self) -> None:
        config = self.settings()["runtime_config"]
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            state, runtime, source = (base / name for name in
                                      ("state", "runtime", "source"))
            for path in (state, runtime, source):
                path.mkdir(mode=0o700)
            for name in ("tls.crt", "tls.key", *(role + ".token" for role in
                                                  config["roles"])):
                (source / name).write_bytes((name + "-" + "x" * 48).encode())
            config_file = base / "config.json"
            config_file.write_text(json.dumps(config))
            self.assertEqual(read_config(config_file), config)
            variables = {
                "CITADEL_STATE_ROOT": str(state),
                "CITADEL_RUNTIME_ROOT": str(runtime),
                "CITADEL_SECRET_ROOT": str(source),
            }
            with patch.dict(os.environ, variables):
                prepare(config)
                argv = server_argv(config)
            self.assertIn("--host", argv)
            self.assertIn("0.0.0.0", argv)
            self.assertIn("--port", argv)
            self.assertIn("8443", argv)
            for name in ("incident", "rapid", "boundarywatch", "lab", "dossier"):
                path = state / "private" / (name + ".sqlite")
                self.assertTrue(path.is_file())
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual((state / "private").stat().st_mode & 0o777, 0o700)
            self.assertEqual((runtime / "private").stat().st_mode & 0o777, 0o700)
            self.assertEqual((runtime / "private" / "tls.key").stat().st_mode & 0o777,
                             0o600)

    def test_build_context_excludes_research_and_test_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            destination = Path(folder) / "context"
            count, digest = stage(destination)
            self.assertGreater(count, 50)
            self.assertEqual(len(digest), 64)
            self.assertTrue((destination / "counterchain" / "https_server.py").is_file())
            self.assertTrue((destination / "counterchain" / "console" /
                             "console.html").is_file())
            self.assertFalse((destination / "reference_artifacts").exists())
            self.assertFalse(list(destination.rglob("*.pyc")))
            self.assertFalse(list(destination.rglob("*test*.py")))


if __name__ == "__main__":
    unittest.main()
