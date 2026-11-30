"""Offline operator lifecycle for one CounterChain HTTPS security domain.

This standard-library CLI accepts only paths to private credentials. The
model never calls it. It makes no outbound request; smoke uses authenticated
loopback HTTPS with proxy bypass and certificate verification.
"""

from __future__ import annotations

import argparse
from contextlib import redirect_stdout
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys
import urllib.error
import urllib.request

from counterchain.artex_attribution import AttributionDossierStore, AttributionError
from counterchain.artex_source_vault import SourceInventoryCatalog, SourceVaultError
from counterchain.rapid_guard import RapidGuardStore, RapidGuardError
from counterchain.field_report import PinnedFieldReport, FieldReportError
from counterchain.core import CounterChain, CounterChainError
from counterchain.https_server import _read_token, _validate_tls_path
from counterchain.lab_store import LabStore, LabStoreError
from counterchain.mcp_server import TOOLS as COUNTERCHAIN_TOOLS
from counterchain.model_use_policy import (
    MODEL_RESULT_NOTICE, MODEL_USE_INSTRUCTIONS, model_use_policy,
)
from counterchain.verify_integrity import verify as verify_package
from boundarywatch.core import BoundaryWatch, BoundaryWatchError
from boundarywatch.tool_api import TOOL_SCHEMAS as BOUNDARYWATCH_TOOLS


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
BASE_ROLES = {"ingest", "llm", "approver", "verifier"}
OPTIONAL_ROLES = {
    "lab_ingest", "dossier_ingest", "dossier_reviewer",
    "rapid_ingest", "rapid_repair",
    "boundarywatch_policy_ingest", "boundarywatch_sensor_ingest",
    "boundarywatch_demo_ingest",
}
IDENTITIES = {
    "approver_id", "verifier_id", "ingest_id",
    "dossier_collector_id", "dossier_reviewer_id",
}
CONFIG_KEYS = {
    "schema_version", "security_domain", "host", "port", "incident_db",
    "lab_db", "lab_security_domain", "dossier_db", "boundarywatch_db", "rapid_db",
    "certfile", "keyfile", "trustfile", "tokens", "identities",
    "source_vaults", "field_parity_report",
}
PATH_KEYS = {
    "incident_db", "lab_db", "dossier_db", "boundarywatch_db", "rapid_db",
    "certfile", "keyfile", "trustfile",
}
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}\Z")
MAX_JSON_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 1024 * 1024


def _unique_keys(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate configuration key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise ValueError("Non-finite JSON values are forbidden")


def _absolute_path(value: object, label: str) -> Path:
    if (not isinstance(value, str) or not value.startswith("/")
            or "\x00" in value or ".." in value.split("/")
            or len(value) > 4096):
        raise ValueError(f"{label} must be an absolute path without '..'")
    return Path(value)


def _identifier(value: object, label: str) -> str:
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise ValueError(f"{label} must be a bounded opaque identifier")
    return value


def _private_config(path: Path) -> bytes:
    _absolute_path(str(path), "config")
    if not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        raise ValueError("Private configuration admission requires no-follow opens")
    directory_fd: int | None = None
    config_fd: int | None = None
    try:
        directory_fd = os.open(
            path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
        )
        parent_info = os.fstat(directory_fd)
        if (not stat.S_ISDIR(parent_info.st_mode)
                or parent_info.st_uid != os.geteuid()
                or stat.S_IMODE(parent_info.st_mode) & 0o077):
            raise ValueError("Configuration parent must be service-owned and private")
        config_fd = os.open(
            path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory_fd,
        )
        info = os.fstat(config_fd)
        if (not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) & 0o077):
            raise ValueError("Configuration must be a service-owned private regular file")
        if info.st_size > MAX_JSON_BYTES:
            raise ValueError("Configuration exceeds 64 KiB")
        with os.fdopen(config_fd, "rb", closefd=False) as stream:
            raw = stream.read(MAX_JSON_BYTES + 1)
        if len(raw) > MAX_JSON_BYTES:
            raise ValueError("Configuration exceeds 64 KiB")
        return raw
    except OSError as exc:
        raise ValueError("Private configuration is unavailable or symlinked") from exc
    finally:
        if config_fd is not None:
            os.close(config_fd)
        if directory_fd is not None:
            os.close(directory_fd)


def load_config(path: Path) -> dict:
    """Parse a private, path-only configuration; reject aliases and extras."""
    try:
        config = json.loads(
            _private_config(path), object_pairs_hook=_unique_keys,
            parse_constant=_reject_constant,
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("Configuration is not strict UTF-8 JSON") from exc
    if (not isinstance(config, dict) or set(config) - CONFIG_KEYS
            or (CONFIG_KEYS - {"rapid_db", "field_parity_report"}) - set(config)):
        raise ValueError("Configuration has missing or unexpected fields")
    config.setdefault("rapid_db", None)
    config.setdefault("field_parity_report", None)
    if type(config["schema_version"]) is not int or config["schema_version"] != 1:
        raise ValueError("Unsupported deployment configuration version")
    _identifier(config["security_domain"], "security_domain")
    if config["security_domain"] in {"local-demo", "synthetic-lab"}:
        raise ValueError("Operator deployment requires a non-demo security domain")
    host = config["host"]
    try:
        if (not isinstance(host, str)
                or not isinstance(ipaddress.ip_address(host), ipaddress.IPv4Address)
                or not ipaddress.ip_address(host).is_loopback):
            raise ValueError
    except ValueError as exc:
        raise ValueError("Operator listener must bind an IP loopback address") from exc
    if type(config["port"]) is not int or config["port"] != 8443:
        raise ValueError("Operator listener must use HTTPS port 8443")
    if config["lab_db"] is None:
        if config["lab_security_domain"] is not None:
            raise ValueError("lab_security_domain requires lab_db")
    else:
        _identifier(config["lab_security_domain"], "lab_security_domain")
        if not config["lab_security_domain"].startswith("lab-"):
            raise ValueError("lab_security_domain must begin with 'lab-'")
        if config["lab_security_domain"] == config["security_domain"]:
            raise ValueError("Lab and incident domains must differ")
    for key in PATH_KEYS:
        if config[key] is None:
            if key in {"incident_db", "certfile", "keyfile", "trustfile"}:
                raise ValueError(f"{key} is required")
            continue
        _absolute_path(config[key], key)
    db_paths = [
        config[key] for key in
        ("incident_db", "lab_db", "dossier_db", "boundarywatch_db", "rapid_db")
        if config[key] is not None
    ]
    if len(set(db_paths)) != len(db_paths):
        raise ValueError("Each configured store requires a distinct path")
    tokens = config["tokens"]
    if not isinstance(tokens, dict) or set(tokens) - (BASE_ROLES | OPTIONAL_ROLES):
        raise ValueError("Unknown token role")
    required = set(BASE_ROLES)
    if config["lab_db"] is not None:
        required.add("lab_ingest")
    if config["dossier_db"] is not None:
        required.update(("dossier_ingest", "dossier_reviewer"))
    if config["boundarywatch_db"] is not None:
        required.update(("boundarywatch_policy_ingest", "boundarywatch_sensor_ingest"))
    if config["rapid_db"] is not None:
        required.update(("rapid_ingest", "rapid_repair"))
    if not required.issubset(tokens):
        raise ValueError("A configured store is missing a required token role")
    if "lab_ingest" in tokens and config["lab_db"] is None:
        raise ValueError("lab_ingest requires lab_db")
    if ({"dossier_ingest", "dossier_reviewer"} & set(tokens)
            and config["dossier_db"] is None):
        raise ValueError("Dossier token requires dossier_db")
    if any(key.startswith("boundarywatch_") for key in tokens) and config["boundarywatch_db"] is None:
        raise ValueError("BoundaryWatch token requires boundarywatch_db")
    if ({"rapid_ingest", "rapid_repair"} & set(tokens)) and config["rapid_db"] is None:
        raise ValueError("Rapid Guard token requires rapid_db")
    for role, value in tokens.items():
        _absolute_path(value, f"tokens.{role}")
    if len(set(tokens.values())) != len(tokens):
        raise ValueError("Token roles require distinct file paths")
    identities = config["identities"]
    if not isinstance(identities, dict) or set(identities) != IDENTITIES:
        raise ValueError("Explicit operator identity fields are required")
    for key, value in identities.items():
        _identifier(value, key)
    if identities["approver_id"] == identities["verifier_id"]:
        raise ValueError("Approval and recovery verification identities must differ")
    if identities["dossier_collector_id"] == identities["dossier_reviewer_id"]:
        raise ValueError("Dossier collector and reviewer identities must differ")
    vaults = config["source_vaults"]
    if not isinstance(vaults, list) or len(vaults) > 8:
        raise ValueError("source_vaults must contain at most eight entries")
    ids = set()
    for item in vaults:
        if not isinstance(item, dict) or set(item) != {"source_id", "path", "manifest_sha256"}:
            raise ValueError("Invalid source vault reference")
        source_id = _identifier(item["source_id"], "source_id")
        if source_id in ids:
            raise ValueError("Duplicate source_id")
        ids.add(source_id)
        _absolute_path(item["path"], "source vault path")
        if not isinstance(item["manifest_sha256"], str) or not re.fullmatch(
            r"[0-9a-f]{64}", item["manifest_sha256"]
        ):
            raise ValueError("Source vault digest must be lowercase SHA-256")
    field = config["field_parity_report"]
    if field is not None:
        if not isinstance(field, dict) or set(field) != {"path", "sha256"}:
            raise ValueError("field_parity_report must have path and sha256")
        _absolute_path(field["path"], "field parity report path")
        if (not isinstance(field["sha256"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", field["sha256"])):
            raise ValueError("Field parity report digest must be lowercase SHA-256")
    return config


def _store_paths(config: dict) -> dict[str, Path]:
    return {
        key: Path(config[key]) for key in
        ("incident_db", "lab_db", "dossier_db", "boundarywatch_db", "rapid_db")
        if config[key] is not None
    }


def _check_release(manifest_sha256: str) -> None:
    with redirect_stdout(io.StringIO()):
        problems = verify_package(manifest_sha256, package_root=PACKAGE_ROOT)
    if problems:
        raise ValueError("Package integrity failed: " + "; ".join(problems))


def _check_credentials(config: dict) -> dict[str, str]:
    tokens = {
        role: _read_token(Path(path)) for role, path in config["tokens"].items()
    }
    if len(set(tokens.values())) != len(tokens):
        raise ValueError("Each token role requires a different secret")
    _validate_tls_path(Path(config["certfile"]), private_key=False)
    _validate_tls_path(Path(config["keyfile"]), private_key=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(config["certfile"], config["keyfile"])
    trust = _absolute_path(config["trustfile"], "trustfile")
    _validate_tls_path(trust, private_key=False)
    ssl.create_default_context(cafile=str(trust))
    return tokens


def _check_existing_stores(config: dict) -> None:
    paths = _store_paths(config)
    for label, path in paths.items():
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"{label} must already exist as a regular private database")
    chain = CounterChain(paths["incident_db"], read_only=True,
                         security_domain=config["security_domain"])
    chain.is_ready()
    if "lab_db" in paths:
        lab = LabStore(paths["lab_db"], security_domain=config["lab_security_domain"],
                       read_only=True)
        lab.list_runs(limit=1)
    if "dossier_db" in paths:
        dossier = AttributionDossierStore(paths["dossier_db"],
                                          security_domain=config["security_domain"],
                                          read_only=True)
        dossier.list_dossiers(limit=1)
    if "boundarywatch_db" in paths:
        watch = BoundaryWatch(paths["boundarywatch_db"],
                              security_domain=config["security_domain"], read_only=True)
        watch.is_ready()
    if "rapid_db" in paths:
        rapid = RapidGuardStore(paths["rapid_db"],
                                security_domain=config["security_domain"], read_only=True)
        rapid.get_snapshot(limit=1)


def _check_source_vaults(config: dict) -> int:
    vault_args = [
        (item["source_id"], item["path"], item["manifest_sha256"])
        for item in config["source_vaults"]
    ]
    if vault_args:
        SourceInventoryCatalog(vault_args, security_domain=config["security_domain"])
    return len(vault_args)


def _check_field_report(config: dict) -> bool:
    field = config.get("field_parity_report")
    if field is None:
        return False
    PinnedFieldReport(field["path"], field["sha256"],
                      security_domain=config["security_domain"]).read()
    return True


def preflight(config: dict, manifest_sha256: str) -> dict:
    """Check package, private inputs, domain-bound stores and source copies."""
    _check_release(manifest_sha256)
    _check_credentials(config)
    _check_existing_stores(config)
    source_count = _check_source_vaults(config)
    report_checked = _check_field_report(config)
    return {
        "status": "preflight_passed",
        "port": 8443,
        "security_domain": config["security_domain"],
        "stores_checked": sorted(_store_paths(config)),
        "role_count": len(config["tokens"]),
        "source_vaults_checked": source_count,
        "field_parity_report_checked": report_checked,
        "network_requests": 0,
    }


def init_stores(config: dict, manifest_sha256: str) -> dict:
    """Explicit first-use creation of new, empty domain-bound private stores."""
    _check_release(manifest_sha256)
    _check_credentials(config)
    _check_source_vaults(config)
    _check_field_report(config)
    paths = _store_paths(config)
    for name, path in paths.items():
        parent = path.parent
        if path.exists() or path.is_symlink():
            raise ValueError(f"{name} already exists; init-stores never edits an existing DB")
        if parent.is_symlink() or not parent.is_dir():
            raise ValueError(f"{name} parent must be an existing private directory")
        info = parent.stat()
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise ValueError(f"{name} parent must be service-owned and private")
    CounterChain(paths["incident_db"], security_domain=config["security_domain"])
    if "lab_db" in paths:
        LabStore(paths["lab_db"], security_domain=config["lab_security_domain"])
    if "dossier_db" in paths:
        AttributionDossierStore(paths["dossier_db"],
                                security_domain=config["security_domain"])
    if "boundarywatch_db" in paths:
        BoundaryWatch(paths["boundarywatch_db"],
                      security_domain=config["security_domain"])
    if "rapid_db" in paths:
        RapidGuardStore(paths["rapid_db"], security_domain=config["security_domain"])
    return {
        "status": "stores_initialized",
        "security_domain": config["security_domain"],
        "stores_created": sorted(paths),
        "network_requests": 0,
    }


def https_argv(config: dict) -> list[str]:
    result = [
        sys.executable, "-m", "counterchain.https_server",
        "--db", config["incident_db"],
        "--security-domain", config["security_domain"],
        "--certfile", config["certfile"], "--keyfile", config["keyfile"],
        "--host", config["host"], "--port", "8443",
    ]
    for key, flag in (
        ("lab_db", "--lab-db"), ("lab_security_domain", "--lab-security-domain"),
        ("dossier_db", "--dossier-db"),
        ("boundarywatch_db", "--boundarywatch-db"),
        ("rapid_db", "--rapid-db"),
    ):
        if config[key] is not None:
            result.extend((flag, config[key]))
    for role, path in sorted(config["tokens"].items()):
        result.extend((f"--{role.replace('_', '-')}-token-file", path))
    for key, value in sorted(config["identities"].items()):
        result.extend((f"--{key.replace('_', '-')}", value))
    for item in config["source_vaults"]:
        result.extend((
            "--artex-source-vault", item["source_id"],
            item["path"], item["manifest_sha256"],
        ))
    field = config.get("field_parity_report")
    if field is not None:
        result.extend(("--field-report", field["path"],
                       "--field-report-sha256", field["sha256"]))
    return result


def _request(opener: urllib.request.OpenerDirector, url: str,
             token: str | None = None, body: dict | None = None) -> dict:
    raw = None if body is None else json.dumps(body, separators=(",", ":")).encode()
    headers = {"Accept": "application/json"}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if raw is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=raw, headers=headers)
    with opener.open(request, timeout=8) as response:
        if response.status != 200:
            raise ValueError(f"Unexpected HTTPS status {response.status}")
        data = response.read(MAX_RESPONSE_BYTES + 1)
    if len(data) > MAX_RESPONSE_BYTES:
        raise ValueError("HTTPS smoke response exceeded 1 MiB")
    result = json.loads(data)
    if not isinstance(result, dict):
        raise ValueError("HTTPS smoke response is not an object")
    return result


def smoke_https(config: dict) -> dict:
    """Use verified TLS and an explicit empty proxy handler; read-only calls."""
    context = ssl.create_default_context(cafile=config["trustfile"])
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=context),
    )
    base = f"https://{config['host']}:{config['port']}"
    health = _request(opener, base + "/health")
    ready = _request(opener, base + "/ready")
    if health.get("status") != "alive" or ready.get("status") != "ready":
        raise ValueError("Service health or readiness failed")
    token = _read_token(Path(config["tokens"]["llm"]))
    tools = _request(opener, base + "/v1/tools/list", token)
    if tools.get("model_use_policy") != model_use_policy():
        raise ValueError("HTTPS tool list is missing the model-use boundary")
    names = {item.get("name") for item in tools.get("tools", []) if isinstance(item, dict)}
    expected = {item["name"] for item in COUNTERCHAIN_TOOLS}
    if config["boundarywatch_db"] is not None:
        expected |= {item["name"] for item in BOUNDARYWATCH_TOOLS}
    if names != expected or len(tools.get("tools", [])) != len(expected):
        raise ValueError("HTTPS read-tool contract differs from deployment configuration")
    profile = _request(opener, base + "/v1/tools/call", token, {
        "name": "counterchain_get_artex_profile", "arguments": {},
    })
    if not isinstance(profile.get("result"), dict):
        raise ValueError("ARTEX defensive profile read failed")
    if profile.get("model_use_policy") != model_use_policy():
        raise ValueError("HTTPS tool result is missing the model-use boundary")
    if config["source_vaults"]:
        inventory = _request(opener, base + "/v1/tools/call", token, {
            "name": "counterchain_get_artex_source_inventory", "arguments": {},
        })
        actual_ids = inventory.get("result", {}).get("source_ids")
        expected_ids = sorted(item["source_id"] for item in config["source_vaults"])
        if actual_ids != expected_ids:
            raise ValueError("Configured source IDs differ from read-only inventory")
    rapid_status = "unconfigured"
    rapid_pending_repair_keys = 0
    if config["rapid_db"] is not None:
        rapid = _request(opener, base + "/v1/tools/call", token, {
            "name": "counterchain_get_rapid_guard", "arguments": {"limit": 1},
        })
        result = rapid.get("result", {})
        if (not isinstance(result, dict)
                or result.get("security_domain") != config["security_domain"]
                or result.get("case_engine_sync") != "not_tracked"):
            raise ValueError("Rapid Guard read-only smoke failed")
        rapid_status = result.get("status")
        rapid_pending_repair_keys = result.get("pending_repair_keys")
    field_status = "unconfigured"
    if config.get("field_parity_report") is not None:
        field = _request(opener, base + "/v1/tools/call", token, {
            "name": "counterchain_get_field_parity", "arguments": {},
        }).get("result", {})
        if (not isinstance(field, dict)
                or field.get("security_domain") != config["security_domain"]
                or field.get("real_artex_parity_status") != "not_established"
                or field.get("report_integrity") != "verified_against_independent_operator_pin"):
            raise ValueError("Field parity read-only smoke failed")
        field_status = field.get("status")
    return {
        "status": "https_smoke_passed",
        "url": base,
        "tool_count": len(expected),
        "source_id_count": len(config["source_vaults"]),
        "rapid_status": rapid_status,
        "rapid_pending_repair_keys": rapid_pending_repair_keys,
        "field_parity_status": field_status,
        "writes_sent": 0,
        "proxy_used": False,
        "tls_verified": True,
    }


def _rpc_smoke(argv: list[str], expected_names: set[str],
               probe_name: str | None = None) -> None:
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                    "clientInfo": {"name": "offline-deploy-smoke", "version": "1"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    ]
    if probe_name is not None:
        messages.append({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": probe_name, "arguments": {}},
        })
    input_text = "".join(json.dumps(item) + "\n" for item in messages)
    environment = dict(os.environ)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        argv, cwd=PACKAGE_ROOT, input=input_text, text=True,
        capture_output=True, timeout=90, env=environment, check=False,
    )
    if result.returncode != 0:
        raise ValueError("MCP process did not start or exit cleanly")
    lines = result.stdout.splitlines()
    if len(lines) != len(messages):
        raise ValueError("MCP response count differs from initialize/list contract")
    responses = [json.loads(line) for line in lines]
    first, second = responses[:2]
    if first.get("result", {}).get("serverInfo", {}).get("name") is None:
        raise ValueError("MCP initialization failed")
    if probe_name is not None and first.get("result", {}).get("instructions") != MODEL_USE_INSTRUCTIONS:
        raise ValueError("MCP initialization is missing model-use instructions")
    names = {item.get("name") for item in second.get("result", {}).get("tools", [])}
    if names != expected_names:
        raise ValueError("MCP tool inventory differs from read-only contract")
    if probe_name is not None:
        payload = responses[2].get("result", {})
        if payload.get("_meta", {}).get("counterchain_model_use_policy") != model_use_policy():
            raise ValueError("MCP tool result is missing model-use metadata")
        content = payload.get("content", [])
        if not any(isinstance(item, dict) and item.get("text") == MODEL_RESULT_NOTICE
                   for item in content):
            raise ValueError("MCP tool result is missing the source-data notice")


def smoke_mcp(config: dict) -> dict:
    chain = [
        sys.executable, "-m", "counterchain.mcp_server",
        "--db", config["incident_db"],
        "--security-domain", config["security_domain"],
    ]
    if config["lab_db"] is not None:
        chain.extend(("--lab-db", config["lab_db"],
                      "--lab-security-domain", config["lab_security_domain"]))
    if config["dossier_db"] is not None:
        chain.extend(("--dossier-db", config["dossier_db"]))
    if config["rapid_db"] is not None:
        chain.extend(("--rapid-db", config["rapid_db"]))
    field = config.get("field_parity_report")
    if field is not None:
        chain.extend(("--field-report", field["path"],
                      "--field-report-sha256", field["sha256"]))
    for item in config["source_vaults"]:
        chain.extend(("--artex-source-vault", item["source_id"],
                      item["path"], item["manifest_sha256"]))
    _rpc_smoke(chain, {item["name"] for item in COUNTERCHAIN_TOOLS},
               "counterchain_get_artex_profile")
    if config["boundarywatch_db"] is not None:
        watch = [
            sys.executable, "-m", "boundarywatch.mcp_server",
            "--db", config["boundarywatch_db"],
            "--security-domain", config["security_domain"],
        ]
        _rpc_smoke(watch, {item["name"] for item in BOUNDARYWATCH_TOOLS})
    return {
        "status": "mcp_smoke_passed",
        "counterchain_read_tools": len(COUNTERCHAIN_TOOLS),
        "boundarywatch_read_tools": (
            len(BOUNDARYWATCH_TOOLS) if config["boundarywatch_db"] else 0
        ),
        "writes_sent": 0,
        "network_requests": 0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=(
        "init-stores", "preflight", "start", "smoke", "mcp-smoke",
    ))
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True,
                        help="Independent digest retained outside this package")
    args = parser.parse_args()
    try:
        config = load_config(args.config)
        if args.command == "init-stores":
            result = init_stores(config, args.manifest_sha256)
        else:
            result = preflight(config, args.manifest_sha256)
        if args.command == "start":
            os.execv(sys.executable, https_argv(config))
        if args.command == "smoke":
            result = smoke_https(config)
        elif args.command == "mcp-smoke":
            result = smoke_mcp(config)
    except (OSError, ValueError, ssl.SSLError, urllib.error.URLError,
            subprocess.TimeoutExpired, CounterChainError, LabStoreError,
            AttributionError, BoundaryWatchError, SourceVaultError,
            RapidGuardError, FieldReportError) as exc:
        print(f"operator_deploy: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
