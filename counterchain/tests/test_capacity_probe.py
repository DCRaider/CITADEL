"""Boundaries and result contract for the ephemeral capacity probe."""

from __future__ import annotations

import contextlib
import io
import json
import unittest

from counterchain.capacity_probe import main, run_partition_probe, run_probe


class CapacityProbeTests(unittest.TestCase):
    def test_multiple_cases_and_partial_batches(self) -> None:
        result = run_probe(cases=3, batch_size=7)
        self.assertEqual(result["parameters"], {
            "requested_cases": 3, "synthetic_events": 30,
            "batch_size": 7, "batch_count": 5,
        })
        self.assertEqual(result["result"]["accepted_events"], 30)
        self.assertEqual(result["result"]["observed_cases"], 3)
        self.assertEqual(result["result"]["paged_unique_cases"], 3)
        self.assertTrue(result["result"]["case_check_passed"])
        timings = result["latency_seconds"]
        self.assertGreaterEqual(timings["max_batch"],
                                timings["p95_batch_nearest_rank"])
        self.assertGreaterEqual(timings["p95_batch_nearest_rank"],
                                timings["p50_batch"])
        self.assertGreaterEqual(timings["total_elapsed"], timings["total_ingest"])
        cost = result["reconciliation_cost"]
        self.assertEqual(cost["legacy_full_replay_counterfactual_rows"], 100)
        self.assertEqual(cost["measurement_status"], "measured")
        self.assertGreater(cost["actual_event_rows_loaded"], 0)
        self.assertLessEqual(cost["actual_event_rows_loaded"], 100)
        self.assertEqual(cost["mode"], "target_partition")
        self.assertIn("No production throughput", " ".join(result["limitations"]))

    def test_smaller_batches_increase_old_full_replay_counterfactual(self) -> None:
        one_batch = run_probe(cases=3, batch_size=30)
        three_batches = run_probe(cases=3, batch_size=10)
        self.assertTrue(one_batch["result"]["case_check_passed"])
        self.assertTrue(three_batches["result"]["case_check_passed"])
        self.assertEqual(one_batch["reconciliation_cost"]["legacy_full_replay_counterfactual_rows"], 30)
        self.assertEqual(three_batches["reconciliation_cost"]["legacy_full_replay_counterfactual_rows"], 60)
        self.assertEqual(one_batch["reconciliation_cost"]["actual_event_rows_loaded"], 30)
        self.assertEqual(three_batches["reconciliation_cost"]["actual_event_rows_loaded"], 30)

    def test_partition_workloads_expose_hot_target_cost(self) -> None:
        distributed = run_partition_probe("independent_targets", events=100,
                                          batch_size=20)
        hot = run_partition_probe("hot_target", events=100, batch_size=20)
        self.assertTrue(distributed["result"]["case_check_passed"])
        self.assertTrue(hot["result"]["case_check_passed"])
        self.assertEqual(distributed["reconciliation_cost"]["actual_event_rows_loaded"], 100)
        self.assertEqual(hot["reconciliation_cost"]["actual_event_rows_loaded"], 300)
        self.assertEqual(distributed["reconciliation_cost"]["largest_partition_events"], 10)
        self.assertEqual(hot["reconciliation_cost"]["largest_partition_events"], 100)
        self.assertEqual(hot["reconciliation_cost"]["legacy_full_replay_counterfactual_rows"], 300)

    def test_cli_json_and_bounds(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main(["--cases", "2", "--batch-size", "10"]), 0)
        self.assertEqual(json.loads(output.getvalue())["result"]["observed_cases"], 2)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(main([
                "--partition-workload", "independent_targets",
                "--events", "20", "--batch-size", "10",
            ]), 0)
        self.assertEqual(json.loads(output.getvalue())["reconciliation_cost"]
                         ["actual_event_rows_loaded"], 20)
        for cases, batch_size in ((0, 10), (201, 100), (2, 0), (2, 101),
                                  (11, 1), (True, 10)):
            with self.subTest(cases=cases, batch_size=batch_size), self.assertRaises(ValueError):
                run_probe(cases=cases, batch_size=batch_size)
        for workload, events, batch_size in (("unknown", 100, 20),
                                             ("hot_target", 0, 20),
                                             ("hot_target", 10001, 100),
                                             ("hot_target", 101, 0),
                                             ("hot_target", 101, 101),
                                             ("hot_target", 201, 2)):
            with self.subTest(workload=workload, events=events, batch_size=batch_size):
                with self.assertRaises(ValueError):
                    run_partition_probe(workload, events=events, batch_size=batch_size)


if __name__ == "__main__":
    unittest.main()
