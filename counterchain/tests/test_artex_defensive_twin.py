"""End-to-end checks for the fixed, non-network defensive twin."""

from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

from counterchain.artex_defensive_twin import (
    DEFAULT_SCENARIO, TwinScenarioError, evaluate_run, execute_scenario,
    load_scenario,
)
from counterchain.core import CounterChain
from counterchain.lab_store import LabStore


class DefensiveTwinTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scenario = load_scenario()

    def test_full_synthetic_execution_reaches_real_defensive_paths(self) -> None:
        run = execute_scenario(self.scenario)
        self.assertEqual(len(run["events"]), 117)
        self.assertEqual(len(run["lab_observations"]), 7)
        self.assertFalse(run["artex_executable_used"])
        self.assertFalse(run["external_action_performed"])
        self.assertTrue(all(row["target"].endswith(".demo.invalid")
                            for row in run["events"]))
        self.assertEqual(run["lab_observations"][0]["outcome"], "failure")

        summary = evaluate_run(run)
        rules = {rule for case in summary["cases"] for rule in case["rules"]}
        self.assertTrue({
            "MSFT_WEB_PATH_4XX_BURST", "FBI_API_RECORD_SEQUENCE",
            "FBI_CLOUD_CAPABILITY_SPREAD", "FBI_BLOB_TEST_WRITE_DELETE",
            "MICROSOFT_CLOUD_API_VERSION_RETRY",
            "PRIVILEGE_CHANGE_THEN_DISCOVERY",
        } <= rules)
        self.assertEqual(summary["accepted_events"], 117)
        self.assertEqual(summary["event_count"], 117)
        self.assertEqual(summary["lab_observation_count"], 7)
        self.assertEqual(set(summary["defender_phases"]),
                         {"observe", "protect", "detect", "respond", "recover"})
        self.assertTrue(all(case["ai_use"] == "unproven" and
                            case["artex_use"] == "unproven" and
                            case["status"] == "open"
                            for case in summary["cases"]))
        self.assertFalse(summary["external_action_performed"])

    def test_output_is_deterministic_and_replays_idempotently(self) -> None:
        original = deepcopy(self.scenario)
        run = execute_scenario(self.scenario)
        self.assertEqual(run, execute_scenario(self.scenario))
        self.assertEqual(self.scenario, original)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            chain = CounterChain(root / "cases.sqlite", security_domain="synthetic-twin")
            for offset in range(0, len(run["events"]), 100):
                first = chain.ingest_events(run["events"][offset:offset + 100])
                self.assertEqual(first["duplicates"], 0)
                replay = chain.ingest_events(run["events"][offset:offset + 100])
                self.assertEqual(replay["accepted"], 0)
            lab = LabStore(root / "lab.sqlite", security_domain="lab-synthetic-twin")
            self.assertEqual(lab.ingest_run(run["lab_manifest"],
                                            run["lab_observations"])["accepted"], 7)
            self.assertTrue(lab.ingest_run(run["lab_manifest"],
                                           run["lab_observations"])["idempotent_replay"])

    def test_scenario_cannot_select_target_or_action_execution(self) -> None:
        mutations = (
            {"web_target": "real.example.org"},
            {"cloud_target": "localhost"},
            {"source_ip": "10.0.0.4"},
            {"actor": "real/operator"},
            {"steps": [{"kind": "shell_command", "at_seconds": 0}]},
            {"steps": [{"kind": "web_path_error_hunt", "at_seconds": 0,
                         "command": "echo never"}]},
            {"steps": [{"kind": "web_path_error_hunt", "at_seconds": 0},
                       {"kind": "web_path_error_hunt", "at_seconds": 1}]},
        )
        for changed in mutations:
            with self.subTest(changed=changed), self.assertRaises(TwinScenarioError):
                execute_scenario({**self.scenario, **changed})

    def test_scenario_file_rejects_duplicate_keys(self) -> None:
        raw = DEFAULT_SCENARIO.read_text(encoding="utf-8")
        duplicate = raw.replace('"run_id": "defensive-twin-demo-001",',
                                '"run_id": "defensive-twin-demo-001", "run_id": "other",')
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scenario.json"
            path.write_text(duplicate, encoding="utf-8")
            with self.assertRaises(TwinScenarioError):
                load_scenario(path)
        self.assertEqual(json.loads(raw)["run_id"], "defensive-twin-demo-001")


if __name__ == "__main__":
    unittest.main()
