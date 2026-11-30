"""Non-root, offline pod preparation and HTTPS startup for one security domain.

The operator creates the Kubernetes Secret and PVC. The init container copies
projected credentials into a service-owned memory volume and creates or checks
domain-bound SQLite stores. The main container mounts only that private copy.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys


STORES = ("incident", "rapid", "boundarywatch", "lab", "dossier")
BASE_ROLES = ("ingest", "llm", "approver", "verifier")
STORE_ROLES = {
    "rapid": ("rapid_ingest", "rapid_repair"),
    "boundarywatch": ("boundarywatch_policy_ingest", "boundarywatch_sensor_ingest"),
    "lab": ("lab_ingest",),
    "dossier": ("dossier_ingest", "dossier_reviewer"),
}
IDENTITIES = (
    "approver_id", "verifier_id", "ingest_id", "dossier_collector_id",
    "dossier_reviewer_id",
)
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")


def read_config(path: Path) -> dict:
    raw = path.read_bytes()
    if len(raw) > 16_384:
        raise ValueError("Config exceeds 16 KiB")
    data = json.loads(raw)
    if not isinstance(data, dict) or set(data) != {
        "security_domain", "lab_security_domain", "stores", "roles", "identities"
    }:
        raise ValueError("Config has unexpected fields")
    if not isinstance(data["security_domain"], str) or not IDENTIFIER.fullmatch(
        data["security_domain"]
    ):
        raise ValueError("Invalid security domain")
    if not isinstance(data["stores"], dict) or set(data["stores"]) != set(STORES):
        raise ValueError("Store selection is incomplete")
    if any(type(value) is not bool for value in data["stores"].values()):
        raise ValueError("Store selection must be boolean")
    if not data["stores"]["incident"]:
        raise ValueError("Incident store is required")
    lab_domain = data["lab_security_domain"]
    if data["stores"]["lab"]:
        if not isinstance(lab_domain, str) or not IDENTIFIER.fullmatch(lab_domain):
            raise ValueError("Lab domain is required")
        if lab_domain == data["security_domain"]:
            raise ValueError("Lab domain must differ from incident domain")
    elif lab_domain is not None:
        raise ValueError("Lab domain without lab store")
    expected = set(BASE_ROLES)
    for store, roles in STORE_ROLES.items():
        if data["stores"][store]:
            expected.update(roles)
    if (not isinstance(data["roles"], list)
            or any(not isinstance(role, str) for role in data["roles"])
            or set(data["roles"]) != expected
            or len(data["roles"]) != len(expected)):
        raise ValueError("Token role set does not match enabled stores")
    if not isinstance(data["identities"], dict) or set(data["identities"]) != set(IDENTITIES):
        raise ValueError("Operator identities are incomplete")
    if any(not isinstance(value, str) or not IDENTIFIER.fullmatch(value)
           for value in data["identities"].values()):
        raise ValueError("Invalid operator identity")
    if data["identities"]["approver_id"] == data["identities"]["verifier_id"]:
        raise ValueError("Approver and verifier identities must differ")
    if (data["identities"]["dossier_collector_id"]
            == data["identities"]["dossier_reviewer_id"]):
        raise ValueError("Dossier collector and reviewer identities must differ")
    return data


def roots() -> tuple[Path, Path, Path]:
    """Environment overrides permit local testing; manifests set fixed paths."""
    state = Path(os.environ.get("CITADEL_STATE_ROOT", "/state"))
    runtime = Path(os.environ.get("CITADEL_RUNTIME_ROOT", "/run/citadel"))
    source = Path(os.environ.get("CITADEL_SECRET_ROOT", "/run/citadel/source"))
    for path in (state, runtime, source):
        if not path.is_absolute() or path.is_symlink():
            raise ValueError("Volume paths must be absolute, non-symlinked")
    return state, runtime, source


def private_dir(parent: Path) -> Path:
    if parent.is_symlink() or not parent.is_dir():
        raise ValueError("Required volume is unavailable")
    path = parent / "private"
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("Private directory must be service-owned mode 0700")
    return path


def copy_secret(source: Path, target: Path) -> None:
    # Kubernetes projected Secret keys are symlinks under a kubelet-owned mount.
    # They are read as data; only our own private destination is retained.
    data = source.read_bytes()
    if not data or len(data) > 1_048_576:
        raise ValueError(f"Invalid size for projected credential {source.name}")
    temporary = target.with_name(target.name + "." + secrets.token_hex(8) + ".new")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(temporary, flags, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if target.is_symlink():
            raise ValueError("Credential destination is a symlink")
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)


def prepare(config: dict) -> None:
    os.umask(0o077)
    state_root, runtime_root, secret_root = roots()
    state = private_dir(state_root)
    credentials = private_dir(runtime_root)
    for name in ("tls.crt", "tls.key", *(role + ".token" for role in config["roles"])):
        copy_secret(secret_root / name, credentials / name)
    from counterchain.core import CounterChain

    CounterChain(state / "incident.sqlite", security_domain=config["security_domain"])
    if config["stores"]["rapid"]:
        from counterchain.rapid_guard import RapidGuardStore
        RapidGuardStore(state / "rapid.sqlite", security_domain=config["security_domain"])
    if config["stores"]["boundarywatch"]:
        from boundarywatch.core import BoundaryWatch
        BoundaryWatch(state / "boundarywatch.sqlite",
                      security_domain=config["security_domain"])
    if config["stores"]["lab"]:
        from counterchain.lab_store import LabStore
        LabStore(state / "lab.sqlite", security_domain=config["lab_security_domain"])
    if config["stores"]["dossier"]:
        from counterchain.artex_attribution import AttributionDossierStore
        AttributionDossierStore(state / "dossier.sqlite",
                                security_domain=config["security_domain"])
    print("CITADEL private inputs and domain stores prepared", flush=True)


def server_argv(config: dict) -> list[str]:
    state_root, runtime_root, _ = roots()
    state = state_root / "private"
    credentials = runtime_root / "private"
    args = [
        sys.executable, "-m", "counterchain.https_server",
        "--db", str(state / "incident.sqlite"),
        "--security-domain", config["security_domain"],
        "--host", "0.0.0.0", "--port", "8443",
        "--certfile", str(credentials / "tls.crt"),
        "--keyfile", str(credentials / "tls.key"),
    ]
    for store, flag in (
        ("rapid", "--rapid-db"), ("boundarywatch", "--boundarywatch-db"),
        ("lab", "--lab-db"), ("dossier", "--dossier-db"),
    ):
        if config["stores"][store]:
            args.extend((flag, str(state / (store + ".sqlite"))))
    if config["stores"]["lab"]:
        args.extend(("--lab-security-domain", config["lab_security_domain"]))
    for role in config["roles"]:
        args.extend(("--" + role.replace("_", "-") + "-token-file",
                     str(credentials / (role + ".token"))))
    for name, value in config["identities"].items():
        args.extend(("--" + name.replace("_", "-"), value))
    return args


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in {"prepare", "serve"}:
        print("usage: entrypoint.py prepare|serve", file=sys.stderr)
        return 2
    try:
        config_path = Path(os.environ.get("CITADEL_CONFIG", "/etc/citadel/config.json"))
        config = read_config(config_path)
        if sys.argv[1] == "prepare":
            prepare(config)
            return 0
        state_root, runtime_root, _ = roots()
        private_dir(state_root)
        private_dir(runtime_root)
        os.execv(sys.executable, server_argv(config))
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"CITADEL pod startup failed: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
