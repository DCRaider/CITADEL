"""Temporary synthetic capacity probe for the offline field parity path."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import resource
import sys
import tempfile
import time

from counterchain.field_parity import evaluate_manifest


def main(event_count: int) -> None:
    with tempfile.TemporaryDirectory(prefix="counterchain-scale-") as directory:
        root = Path(directory)
        root.chmod(0o700)
        path = root / "events.jsonl"
        labels = []
        digest = hashlib.sha256()
        base = datetime(2026, 11, 30, 12, tzinfo=timezone.utc)
        with path.open("wb") as stream:
            for index in range(event_count):
                event_id = f"synthetic-{index:06d}"
                labels.append(event_id)
                row = {
                    "event_id": event_id,
                    "timestamp": (base + timedelta(milliseconds=6 * index))
                    .isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                    "event_type": "auth", "source_ip": "192.0.2.25",
                    "target": "synthetic.example.test", "actor": (
                        f"account-{index}" if index < 5 else "account-repeat"),
                    "outcome": "failure", "source": "synthetic-probe",
                    "raw_ref": f"probe:record:{index}",
                    "source_record_sha256": hashlib.sha256(
                        f"synthetic-raw-{index}".encode()).hexdigest(),
                }
                line = json.dumps(row, sort_keys=True, separators=(",", ":")).encode() + b"\n"
                stream.write(line)
                digest.update(line)
        path.chmod(0o600)
        manifest = {
            "schema_version": "1.0", "capture_id": "synthetic-scale-probe",
            "security_domain": "probe", "telemetry_file": "events.jsonl",
            "telemetry_sha256": digest.hexdigest(), "event_count": event_count,
            "collection": {
                "source_system": "synthetic-probe", "collector_id": "none",
                "mapping_version": "probe-v1", "collection_ref": "synthetic-only",
                "clock_basis": "none",
            },
            "labels": [{
                "label_id": "invented-episode", "kind": "artex_activity",
                "event_ids": labels,
                "expected_rule_ids": ["RAPID_AUTH_ACCOUNT_SPREAD"],
                "basis_ref": "synthetic-probe-claim",
            }],
        }
        manifest_path = root / "manifest.json"
        raw = json.dumps(manifest, sort_keys=True,
                         separators=(",", ":")).encode()
        manifest_path.write_bytes(raw)
        manifest_path.chmod(0o600)
        start = time.perf_counter()
        report = evaluate_manifest(
            manifest_path, expected_security_domain="probe",
            expected_manifest_sha256=hashlib.sha256(raw).hexdigest(),
        )
        elapsed = time.perf_counter() - start
        print(json.dumps({
            "status": report["parity"]["status"],
            "events": report["capture"]["event_count"],
            "rapid_status": report["metrics"]["rapid"]["status"],
            "accepted": report["metrics"]["rapid"]["accepted_events"],
            "leads": report["metrics"]["rapid"]["lead_count"],
            "case_status": report["metrics"]["case_engine"]["status"],
            "event_order": report["replay"]["event_order"],
            "elapsed_seconds": round(elapsed, 3),
            "max_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "synthetic_only": True,
        }, sort_keys=True))


if __name__ == "__main__":
    main(int(sys.argv[1]))
