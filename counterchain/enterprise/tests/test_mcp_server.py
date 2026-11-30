"""Sharded MCP gateway advertises only reads it can answer."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from counterchain.core import CounterChain
from counterchain.enterprise.fanout import FanoutJournal
from counterchain.enterprise.mcp_server import TOOLS
from counterchain.enterprise.read_router import SUPPORTED_TOOL_NAMES


PACKAGE_PARENT = Path(__file__).resolve().parents[3]


def _burst(prefix: str, target: str, at: datetime) -> list[dict]:
    return [
        {
            "event_id": f"{prefix}-{index}",
            "timestamp": (at + timedelta(seconds=index)).isoformat(),
            "event_type": "web_request", "target": target,
            "source_ip": "192.0.2.77", "path": f"/route/{index % 8}",
            "source": "synthetic-web", "source_index": "web",
            "source_type": "access",
        }
        for index in range(10)
    ]


def _target_for(journal: FanoutJournal, partition: int) -> str:
    for number in range(1_000):
        target = f"target-{number}.demo.invalid"
        if journal.partition_for(target) == partition:
            return target
    raise AssertionError("No target mapped to test partition")


class ShardedMCPTests(unittest.TestCase):
    def test_stdio_handshake_narrow_tools_and_case_reads(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            domain = "enterprise-mcp-test"
            t0 = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)
            journal_path = root / "journal" / "fanout.sqlite"
            journal = FanoutJournal.initialize(
                journal_path, security_domain=domain,
                case_dir=root / "cases", rapid_dir=root / "rapid", partitions=2,
            )
            ids = []
            for partition, at in ((0, t0), (1, t0 + timedelta(hours=1))):
                path = journal.verify_sink(partition, "case")
                writer = CounterChain(path, security_domain=domain)
                writer.ingest_events(_burst(str(partition), _target_for(journal, partition), at))
                ids.append(writer.list_incidents()["incidents"][0]["incident_id"])
            requests = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                 "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                            "clientInfo": {"name": "test", "version": "1"}}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                    "name": "counterchain_list_incidents", "arguments": {"limit": 2},
                }},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
                    "name": "counterchain_get_case_brief",
                    "arguments": {"incident_id": ids[0]},
                }},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
                    "name": "counterchain_get_behavior_forecast",
                    "arguments": {"incident_id": ids[0]},
                }},
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {
                    "name": "counterchain_get_defense_playbook", "arguments": {},
                }},
                {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {
                    "name": "counterchain_get_incident",
                    "arguments": {"incident_id": ids[0], "db_path": "/tmp/other.sqlite"},
                }},
            ]
            completed = subprocess.run(
                [sys.executable, "-m", "counterchain.enterprise.mcp_server",
                 "--security-domain", domain, "--journal", str(journal_path)],
                cwd=PACKAGE_PARENT,
                input="".join(json.dumps(row) + "\n" for row in requests),
                capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            responses = [json.loads(line) for line in completed.stdout.splitlines()]
            self.assertEqual([row["id"] for row in responses], [1, 2, 3, 4, 5, 6, 7])
            self.assertEqual(responses[0]["result"]["protocolVersion"], "2025-11-25")
            offered = {tool["name"] for tool in responses[1]["result"]["tools"]}
            self.assertEqual(offered, SUPPORTED_TOOL_NAMES)
            self.assertEqual(len(TOOLS), 9)
            listing = responses[2]["result"]["structuredContent"]
            self.assertEqual(listing["total"], 2)
            self.assertEqual({row["incident_id"] for row in listing["incidents"]}, set(ids))
            self.assertEqual(listing["pagination_consistency"],
                             "best_effort_no_cross_shard_snapshot")
            brief = responses[3]["result"]["structuredContent"]
            self.assertEqual(brief["incident_id"], ids[0])
            self.assertIn("counterchain_model_use_policy", responses[3]["result"]["_meta"])
            forecast = responses[4]["result"]["structuredContent"]
            self.assertEqual(forecast["conditional_next_stage_estimates"], [])
            self.assertEqual(forecast["cross_shard_reference_status"], "unavailable")
            self.assertTrue(responses[5]["result"]["isError"])
            self.assertEqual(responses[5]["result"]["structuredContent"]["error"]["code"],
                             "invalid_tool")
            self.assertTrue(responses[6]["result"]["isError"])
            self.assertEqual(responses[6]["result"]["structuredContent"]["error"]["code"],
                             "invalid_args")

    def test_startup_requires_absolute_journal_and_rejects_manual_shards(self) -> None:
        completed = subprocess.run(
            [sys.executable, "-m", "counterchain.enterprise.mcp_server",
             "--security-domain", "enterprise-test", "--journal", "relative.sqlite"],
            cwd=PACKAGE_PARENT, input="", capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(completed.returncode, 2)
        self.assertIn("journal setup failed", completed.stderr)
        manual = subprocess.run(
            [sys.executable, "-m", "counterchain.enterprise.mcp_server",
             "--security-domain", "enterprise-test", "--journal", "/tmp/journal.sqlite",
             "--shard", "a=/tmp/other.sqlite"],
            cwd=PACKAGE_PARENT, input="", capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(manual.returncode, 2)
        self.assertIn("unrecognized arguments", manual.stderr)

    def test_startup_rejects_replaced_same_domain_case_shard(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            domain = "enterprise-mcp-test"
            journal_path = root / "journal" / "fanout.sqlite"
            journal = FanoutJournal.initialize(
                journal_path, security_domain=domain,
                case_dir=root / "cases", rapid_dir=root / "rapid", partitions=1,
            )
            replacement = root / "replacement.sqlite"
            CounterChain(replacement, security_domain=domain)
            os.replace(replacement, journal.sink_path(0, "case"))
            completed = subprocess.run(
                [sys.executable, "-m", "counterchain.enterprise.mcp_server",
                 "--security-domain", domain, "--journal", str(journal_path)],
                cwd=PACKAGE_PARENT, input="", capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(completed.returncode, 2)
            self.assertIn("journal or shard setup failed", completed.stderr)

    def test_startup_rejects_tampered_shard_identity(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            domain = "enterprise-mcp-test"
            journal_path = root / "journal" / "fanout.sqlite"
            journal = FanoutJournal.initialize(
                journal_path, security_domain=domain,
                case_dir=root / "cases", rapid_dir=root / "rapid", partitions=1,
            )
            with sqlite3.connect(journal.sink_path(0, "case")) as connection:
                connection.execute(
                    "UPDATE metadata SET value=? WHERE key='enterprise_store_uuid'",
                    ("0" * 48,),
                )
            completed = subprocess.run(
                [sys.executable, "-m", "counterchain.enterprise.mcp_server",
                 "--security-domain", domain, "--journal", str(journal_path)],
                cwd=PACKAGE_PARENT, input="", capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(completed.returncode, 2)
            self.assertIn("journal or shard setup failed", completed.stderr)


if __name__ == "__main__":
    unittest.main()
