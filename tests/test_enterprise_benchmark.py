"""Bounded local benchmark exercises both actual store APIs and hot-key cost."""

from __future__ import annotations

import unittest

from devtools.enterprise_benchmark import (
    _percentiles_ns, _sizes, _skews, run_cell,
    run_fanout_backpressure_probe, run_suite,
)


class EnterpriseBenchmarkTests(unittest.TestCase):
    def test_nearest_rank_tail_and_invalid_workload_bounds(self) -> None:
        metrics = _percentiles_ns([index * 1_000_000 for index in range(1, 11)])
        self.assertEqual((metrics["p50"], metrics["p95"], metrics["p99"]),
                         (5.0, 10.0, 10.0))
        for value in ("", "0", "100,100", "100,1000,2000,3000,4000", "100,nope"):
            with self.subTest(sizes=value), self.assertRaises(ValueError):
                _sizes(value)
        for value in ("", "hot,hot", "unknown"):
            with self.subTest(skews=value), self.assertRaises(ValueError):
                _skews(value)
        with self.assertRaises(ValueError):
            run_cell("counterchain", 101, "hot", batch_size=1)

    def test_same_witness_survives_hot_skew_and_replay_cost_is_disclosed(self) -> None:
        distributed = run_cell("counterchain", 200, "distributed")
        hot = run_cell("counterchain", 200, "hot")
        rapid = run_cell("rapid_guard", 200, "hot")
        for result in (distributed, hot, rapid):
            self.assertTrue(result["correctness"]["passed"])
            self.assertEqual(result["correctness"]["accepted"], 200)
            self.assertEqual(result["correctness"]["cited_witness_event_count"], 100)
            self.assertEqual(result["latency"]["ingest_batch"]["samples"], 2)
            self.assertGreater(result["throughput"]["ingest_only_events_per_second"], 0)
            self.assertEqual(result["backpressure"]["status"],
                             "not_measured_direct_store_path")
        self.assertEqual(distributed["workload"]["hot_target_events"], 100)
        self.assertEqual(hot["workload"]["hot_target_events"], 200)
        self.assertEqual(distributed["reconciliation"]["event_rows_loaded"], 200)
        self.assertEqual(hot["reconciliation"]["event_rows_loaded"], 300)
        self.assertEqual(rapid["correctness"]["pending_repair_keys"], 0)

    def test_isolated_worker_suite_reports_scope_and_all_cells(self) -> None:
        report = run_suite([100, 200], ["distributed", "hot"], batch_size=100)
        self.assertTrue(report["all_correctness_checks_passed"])
        self.assertEqual(report["parameters"]["cell_count"], 8)
        self.assertEqual(len(report["cells"]), 8)
        self.assertEqual(report["parameters"]["total_synthetic_events"], 1200)
        self.assertTrue(all(item["memory"]["sqlite_files_bytes"] > 0
                            for item in report["cells"]))
        self.assertTrue(report["fanout_backpressure_probe"]["correctness_passed"])
        self.assertTrue(any("not source-to-lead" in item for item in report["limitations"]))

    def test_fanout_admission_cap_is_atomic_and_recovers_after_both_sinks_drain(self) -> None:
        result = run_fanout_backpressure_probe()
        self.assertTrue(result["correctness_passed"])
        self.assertEqual(result["capacity_rejection_code"], "capacity")
        self.assertEqual(result["events_after_rejected_batch"], 100)
        self.assertEqual(result["unfinished_after_drain"], 0)
        self.assertEqual(result["recovered_batch_accepted"], 1)


if __name__ == "__main__":
    unittest.main()
