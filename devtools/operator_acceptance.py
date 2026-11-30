"""One-off exact-bundle offline operator acceptance probe (not a release file)."""

from __future__ import annotations

import json
import hashlib
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener


PACKAGE = Path(os.environ.get(
    "CC_ACCEPTANCE_PACKAGE",
    str(Path(__file__).resolve().parents[1] / "release" / "CyberSentinel-CounterChain"),
))
DIGEST = os.environ["CC_ACCEPTANCE_DIGEST"]
ENV = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1",
       "HTTPS_PROXY": "http://127.0.0.1:1", "HTTP_PROXY": "http://127.0.0.1:1"}


def make_field_report(private: Path, security_domain: str) -> tuple[Path, str]:
    """Use only synthetic normalized observations and the exact packaged CLI."""
    base = datetime(2026, 11, 28, 12, tzinfo=timezone.utc)
    rows = [{
        "event_id": f"accept-auth-{index}",
        "timestamp": (base + timedelta(seconds=index)).isoformat()
                     .replace("+00:00", "Z"),
        "event_type": "auth", "source_ip": "192.0.2.25",
        "target": "identity.demo.invalid", "actor": f"account-{index}",
        "outcome": "failure", "source": "synthetic-acceptance",
        "raw_ref": f"synthetic:auth:{index}",
        "source_record_sha256": hashlib.sha256(
            f"synthetic-original-{index}".encode()).hexdigest(),
    } for index in range(5)]
    telemetry = b"".join(json.dumps(row, sort_keys=True,
                                     separators=(",", ":")).encode() + b"\n"
                         for row in rows)
    event_file = private / "synthetic-events.jsonl"
    event_file.write_bytes(telemetry)
    event_file.chmod(0o600)
    manifest = {
        "schema_version": "1.0", "capture_id": "acceptance-synthetic",
        "security_domain": security_domain,
        "telemetry_file": event_file.name,
        "telemetry_sha256": hashlib.sha256(telemetry).hexdigest(),
        "event_count": len(rows),
        "collection": {
            "source_system": "synthetic-acceptance",
            "collector_id": "local-test", "mapping_version": "v1",
            "collection_ref": "synthetic-only", "clock_basis": "none",
        },
        "labels": [{
            "label_id": "claimed-auth-test", "kind": "artex_activity",
            "event_ids": [row["event_id"] for row in rows],
            "expected_rule_ids": ["RAPID_AUTH_ACCOUNT_SPREAD"],
            "basis_ref": "synthetic:test-label",
        }],
    }
    manifest_file = private / "synthetic-manifest.json"
    encoded = json.dumps(manifest, sort_keys=True,
                         separators=(",", ":")).encode()
    manifest_file.write_bytes(encoded)
    manifest_file.chmod(0o600)
    manifest_pin = hashlib.sha256(encoded).hexdigest()
    report_file = private / "field-report.json"
    generated = subprocess.run(
        [sys.executable, "-m", "counterchain.field_parity",
         "--manifest", str(manifest_file), "--manifest-sha256", manifest_pin,
         "--security-domain", security_domain, "--output", str(report_file)],
        cwd=PACKAGE, env=ENV, text=True, capture_output=True, timeout=30,
        check=False,
    )
    if generated.returncode:
        raise RuntimeError("Field report generation failed: " + generated.stderr.strip())
    output = json.loads(generated.stdout)
    if (output.get("status") != "report_written"
            or output.get("parity_status") != "not_established"):
        raise RuntimeError("Field report generation returned an unsafe status")
    file_pin = output["file_sha256"]
    if hashlib.sha256(report_file.read_bytes()).hexdigest() != file_pin:
        raise RuntimeError("Generated field report file digest differs")
    return report_file, file_pin


def read_mcp_field(config: dict) -> dict:
    field = config["field_parity_report"]
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                    "clientInfo": {"name": "exact-release-acceptance", "version": "1"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "counterchain_get_field_parity", "arguments": {},
        }},
    ]
    result = subprocess.run(
        [sys.executable, "-m", "counterchain.mcp_server",
         "--db", config["incident_db"],
         "--security-domain", config["security_domain"],
         "--field-report", field["path"],
         "--field-report-sha256", field["sha256"]],
        cwd=PACKAGE, env=ENV,
        input="".join(json.dumps(request) + "\n" for request in requests),
        text=True, capture_output=True, timeout=30, check=False,
    )
    if result.returncode:
        raise RuntimeError("Pinned MCP field read failed: " + result.stderr.strip())
    lines = [json.loads(line) for line in result.stdout.splitlines()]
    if len(lines) != 2 or lines[1].get("result", {}).get("isError"):
        raise RuntimeError("Pinned MCP field read returned an error")
    body = lines[1]["result"]["structuredContent"]
    check_field_projection(body, config["security_domain"])
    return {"status": "mcp_field_parity_read_passed",
            "real_artex_parity_status": body["real_artex_parity_status"],
            "rapid_auth_leads": body["metrics"]["rapid"]["rule_counts"]
            ["RAPID_AUTH_ACCOUNT_SPREAD"], "raw_events_returned": 0}


def check_field_projection(body: dict, security_domain: str) -> None:
    if (body.get("security_domain") != security_domain
            or body.get("real_artex_parity_status") != "not_established"
            or body.get("report_integrity") != "verified_against_independent_operator_pin"
            or body.get("metrics", {}).get("rapid", {}).get("rule_counts", {})
            .get("RAPID_AUTH_ACCOUNT_SPREAD") != 1
            or any(key in body for key in ("labels", "events", "collection", "path"))):
        raise RuntimeError("Field projection violated exact acceptance contract")


def read_https_field(config: dict) -> dict:
    context = ssl.create_default_context(cafile=config["trustfile"])
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context))
    token = Path(config["tokens"]["llm"]).read_text(encoding="ascii").strip()
    request = Request(
        "https://127.0.0.1:8443/v1/tools/call",
        data=json.dumps({"name": "counterchain_get_field_parity",
                         "arguments": {}}).encode(),
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + token},
    )
    with opener.open(request, timeout=8) as response:
        if response.status != 200:
            raise RuntimeError("HTTPS field read did not return 200")
        body = json.loads(response.read(65_536))
    projection = body["result"]
    check_field_projection(projection, config["security_domain"])
    return {"status": "https_field_parity_read_passed",
            "real_artex_parity_status": projection["real_artex_parity_status"],
            "rapid_auth_leads": projection["metrics"]["rapid"]["rule_counts"]
            ["RAPID_AUTH_ACCOUNT_SPREAD"], "raw_events_returned": 0}


def command(name: str, config_path: Path) -> dict:
    result = subprocess.run(
        [sys.executable, "-m", "counterchain.operator_deploy", name,
         "--config", str(config_path), "--manifest-sha256", DIGEST],
        cwd=PACKAGE, env=ENV, text=True, capture_output=True, timeout=120,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(f"{name} failed: {result.stderr.strip()}")
    return json.loads(result.stdout)


def main() -> None:
    observed_digest = hashlib.sha256((PACKAGE / "SHA256SUMS").read_bytes()).hexdigest()
    if observed_digest != DIGEST:
        raise RuntimeError("Exact package manifest digest changed")
    with tempfile.TemporaryDirectory(prefix="cc-operator-accept-") as tmp:
        private = Path(tmp)
        os.chmod(private, 0o700)
        cert = private / "cert.pem"
        key = private / "key.pem"
        trust = private / "trust.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-days", "1", "-subj", "/CN=127.0.0.1",
             "-addext", "subjectAltName=IP:127.0.0.1",
             "-keyout", str(key), "-out", str(cert)],
            capture_output=True, text=True, check=True, timeout=30,
        )
        trust.write_bytes(cert.read_bytes())
        for path in (cert, key, trust):
            os.chmod(path, 0o600)
        config = json.loads((PACKAGE / "counterchain/operator_config.example.json").read_text())
        config.update({
            "security_domain": "acceptance-mission",
            "lab_security_domain": "lab-acceptance-mission",
            "incident_db": str(private / "cases.sqlite"),
            "rapid_db": str(private / "rapid.sqlite"),
            "lab_db": str(private / "lab.sqlite"),
            "dossier_db": str(private / "dossier.sqlite"),
            "boundarywatch_db": str(private / "boundarywatch.sqlite"),
            "certfile": str(cert), "keyfile": str(key), "trustfile": str(trust),
            "source_vaults": [],
        })
        report_file, report_pin = make_field_report(private, config["security_domain"])
        config["field_parity_report"] = {"path": str(report_file), "sha256": report_pin}
        source = private / "synthetic_source"
        source.mkdir(mode=0o700)
        (source / "README.txt").write_text(
            "Synthetic, inert acceptance source metadata only.\n", encoding="utf-8")
        vault = private / "synthetic_vault"
        copied = subprocess.run(
            [sys.executable, "-m", "counterchain.artex_source_vault",
             "copy-local", "--source", str(source), "--vault", str(vault),
             "--security-domain", config["security_domain"],
             "--claimed-family", "other_claim", "--revision-claim", "test-only",
             "--source-ref", "synthetic-acceptance"],
            cwd=PACKAGE, env=ENV, capture_output=True, text=True, check=True,
            timeout=30,
        )
        config["source_vaults"] = [{
            "source_id": "synthetic-acceptance", "path": str(vault),
            "manifest_sha256": json.loads(copied.stdout)["manifest_sha256"],
        }]
        for role in config["tokens"]:
            path = private / f"{role}.token"
            path.write_text(secrets.token_urlsafe(48), encoding="ascii")
            os.chmod(path, 0o600)
            config["tokens"][role] = str(path)
        config_path = private / "operator.json"
        config_path.write_text(json.dumps(config), encoding="utf-8")
        os.chmod(config_path, 0o600)

        outputs = [command(name, config_path) for name in
                   ("init-stores", "preflight", "mcp-smoke")]
        outputs.append(read_mcp_field(config))
        process = subprocess.Popen(
            [sys.executable, "-m", "counterchain.operator_deploy", "start",
             "--config", str(config_path), "--manifest-sha256", DIGEST],
            cwd=PACKAGE, env=ENV, stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE, text=True,
        )
        try:
            for attempt in range(50):
                if process.poll() is not None:
                    raise RuntimeError(f"Service exited: {process.stderr.read()}")
                try:
                    outputs.append(command("smoke", config_path))
                    outputs.append(read_https_field(config))
                    break
                except RuntimeError as error:
                    if "Connection refused" not in str(error) or attempt == 49:
                        raise
                    time.sleep(0.1)
        finally:
            process.terminate()
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate(timeout=5)
        print(json.dumps({"package_manifest_sha256": observed_digest,
                          "results": outputs}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
