"""Offline, non-executing intake for a locally supplied ARTEX source copy.

This module never contacts a repository, imports the copied code, or runs it.
It preserves regular-file bytes in a private vault and exposes only bounded
manifest metadata. A supplied repository name or revision is a claim until an
independent reviewer verifies the supplier, custody, and reference release.
"""

from __future__ import annotations

import argparse
from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import tempfile
from typing import Any

from .artex_sca import KNOWN_REVIEW_FLAGS, analyze_source_tree


SCHEMA_VERSION = "1.0"
MAX_FILES = 50_000
MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_PATH_BYTES = 1_024
MAX_DEPTH = 32
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_CONFIGURED_VAULTS = 8
MAX_MODEL_VAULT_BYTES = 256 * 1024 * 1024
MAX_MODEL_VAULT_FILES = 10_000
CHUNK_BYTES = 1024 * 1024
CLAIMED_FAMILIES = frozenset({"original_artex", "baarai_fork", "other_claim"})
_OPAQUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


class SourceVaultError(ValueError):
    """The supplied copy or vault violates the offline intake contract."""


def _opaque(value: object, field: str) -> str:
    if type(value) is not str or _OPAQUE.fullmatch(value) is None:
        raise SourceVaultError(f"{field} must be a bounded opaque identifier")
    return value


def _private_dir(path: Path, *, create: bool) -> None:
    if path.is_symlink():
        raise SourceVaultError("Vault directory is a symlink")
    if create:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        info = path.lstat()
    except OSError as exc:
        raise SourceVaultError("Vault directory is unavailable") from exc
    if (not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077
            or info.st_uid != os.geteuid()):
        raise SourceVaultError("Vault directory must be service-owned and private (0700)")


def _relative_name(path: Path) -> str:
    parts = path.parts
    if (path.is_absolute() or not parts or len(parts) > MAX_DEPTH or any(
        part in {"", ".", ".."} or any(ord(char) < 32 or ord(char) == 127 for char in part)
        for part in parts
    )):
        raise SourceVaultError("Source path has unsafe components")
    name = PurePosixPath(*parts).as_posix()
    if len(name.encode("utf-8")) > MAX_PATH_BYTES:
        raise SourceVaultError("Source path exceeds the limit")
    return name


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _copy_regular_file(dir_fd: int, name: str, destination: Path) -> tuple[int, str]:
    # A source owner can swap a previously stat'ed regular file for a FIFO
    # before this open. O_NONBLOCK lets the descriptor be checked and rejected
    # without allowing that race to stall an offline intake indefinitely.
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_NONBLOCK"):
        raise SourceVaultError("Source intake requires no-follow nonblocking opens")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    source_fd = os.open(name, flags, dir_fd=dir_fd)
    try:
        before = os.fstat(source_fd)
        if not stat.S_ISREG(before.st_mode):
            raise SourceVaultError("Source contains a non-regular file")
        if before.st_size > MAX_FILE_BYTES:
            raise SourceVaultError("Source file exceeds the per-file limit")
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        target_fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                            os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(target_fd, 0o600)
            digest = hashlib.sha256()
            copied = 0
            while True:
                block = os.read(source_fd, CHUNK_BYTES)
                if not block:
                    break
                copied += len(block)
                if copied > MAX_FILE_BYTES:
                    raise SourceVaultError("Source file changed beyond the per-file limit")
                digest.update(block)
                view = memoryview(block)
                while view:
                    view = view[os.write(target_fd, view):]
            os.fsync(target_fd)
        finally:
            os.close(target_fd)
        after = os.fstat(source_fd)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns
        ) or copied != before.st_size:
            raise SourceVaultError("Source file changed during copy")
        return copied, digest.hexdigest()
    finally:
        os.close(source_fd)


def copy_local_source(source_dir: str | Path, vault_dir: str | Path, *,
                      security_domain: str, claimed_family: str,
                      revision_claim: str, source_ref: str) -> dict[str, Any]:
    """Copy all regular source files byte-for-byte into a private new vault.

    No download or code execution occurs. The destination must be new and its
    parent private. A failure removes the staging copy and leaves no vault.
    """
    if not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        raise SourceVaultError("Source intake requires no-follow directory opens")
    domain = _opaque(security_domain, "security_domain")
    if claimed_family not in CLAIMED_FAMILIES:
        raise SourceVaultError("claimed_family is unsupported")
    revision = _opaque(revision_claim, "revision_claim")
    reference = _opaque(source_ref, "source_ref")
    source = Path(source_dir)
    vault = Path(vault_dir)
    if source.is_symlink() or not source.is_dir():
        raise SourceVaultError("Source must be an existing non-symlink directory")
    if vault.exists() or vault.is_symlink():
        raise SourceVaultError("Vault destination already exists")
    source_real = source.resolve(strict=True)
    vault_real = vault.parent.resolve(strict=False) / vault.name
    if source_real == vault_real or source_real in vault_real.parents or vault_real in source_real.parents:
        raise SourceVaultError("Source and vault paths must be separate")
    _private_dir(vault.parent, create=True)
    vault_real = vault.parent.resolve(strict=True) / vault.name
    if source_real == vault_real or source_real in vault_real.parents or vault_real in source_real.parents:
        raise SourceVaultError("Source and vault paths must be separate")
    stage = Path(tempfile.mkdtemp(prefix=".artex-stage-", dir=vault.parent))
    try:
        os.chmod(stage, 0o700)
        files_root = stage / "files"
        files_root.mkdir(mode=0o700)
        files: list[dict[str, Any]] = []
        total = 0
        root_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        source_fd = os.open(source, root_flags)
        try:
            if not stat.S_ISDIR(os.fstat(source_fd).st_mode):
                raise SourceVaultError("Source root changed during intake")
            for root_text, dirs, names, root_fd in os.fwalk(
                ".", dir_fd=source_fd, follow_symlinks=False
            ):
                relative_root = Path(root_text).relative_to(Path("."))
                if len(relative_root.parts) > MAX_DEPTH:
                    raise SourceVaultError("Source tree exceeds maximum depth")
                for dirname in sorted(dirs):
                    _relative_name(relative_root / dirname)
                    info = os.stat(dirname, dir_fd=root_fd, follow_symlinks=False)
                    if not stat.S_ISDIR(info.st_mode):
                        raise SourceVaultError("Source contains a symlink or special directory")
                for filename in sorted(names):
                    relative = relative_root / filename
                    name = _relative_name(relative)
                    info = os.stat(filename, dir_fd=root_fd, follow_symlinks=False)
                    if not stat.S_ISREG(info.st_mode):
                        raise SourceVaultError("Source contains a symlink or special file")
                    if info.st_size > MAX_FILE_BYTES:
                        raise SourceVaultError("Source file exceeds the per-file limit")
                    if len(files) >= MAX_FILES or total + info.st_size > MAX_TOTAL_BYTES:
                        raise SourceVaultError("Source exceeds the vault capacity")
                    size, digest = _copy_regular_file(root_fd, filename, files_root / relative)
                    total += size
                    files.append({"path": name, "size": size, "sha256": digest})
        finally:
            os.close(source_fd)
        if not files:
            raise SourceVaultError("Source directory contains no regular files")
        files.sort(key=lambda item: item["path"])
        inventory_hash = _sha256(_canonical_bytes(files))
        sca_report = analyze_source_tree(files_root, files)
        sca_encoded = _canonical_bytes(sca_report) + b"\n"
        if len(sca_encoded) > MAX_MANIFEST_BYTES:
            raise SourceVaultError("SCA inventory exceeds the size limit")
        sca_path = stage / "sca_report.json"
        sca_fd = os.open(sca_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.fchmod(sca_fd, 0o600)
            with os.fdopen(sca_fd, "wb", closefd=False) as stream:
                stream.write(sca_encoded)
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            os.close(sca_fd)
        manifest = {
            "schema_version": SCHEMA_VERSION,
            "kind": "offline_artex_source_copy",
            "security_domain": domain,
            "claimed_family": claimed_family,
            "revision_claim": revision,
            "source_ref": reference,
            "provenance_status": "operator_supplied_unverified",
            "execution_status": "never_executed_by_vault",
            "imported_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "file_count": len(files),
            "total_bytes": total,
            "inventory_sha256": inventory_hash,
            "sca_report_sha256": _sha256(sca_encoded),
            "sca_review_flags": sca_report["review_flags"],
            "sca_dependency_count": sca_report["dependency_count"],
            "files": files,
        }
        encoded = _canonical_bytes(manifest) + b"\n"
        if len(encoded) > MAX_MANIFEST_BYTES:
            raise SourceVaultError("Manifest exceeds the size limit")
        manifest_path = stage / "manifest.json"
        fd = os.open(manifest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            os.close(fd)
        if vault.exists() or vault.is_symlink():
            raise SourceVaultError("Vault destination was occupied during import")
        os.rename(stage, vault)
        return {
            "vault": str(vault), "file_count": len(files), "total_bytes": total,
            "inventory_sha256": inventory_hash,
            "manifest_sha256": _sha256(encoded),
            "sca_report_sha256": _sha256(sca_encoded),
            "sca_review_flags": sca_report["review_flags"],
            "sca_dependency_count": sca_report["dependency_count"],
            "provenance_status": manifest["provenance_status"],
            "execution_status": manifest["execution_status"],
        }
    except (OSError, UnicodeError) as exc:
        raise SourceVaultError("Offline source copy failed") from exc
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def verify_local_vault(vault_dir: str | Path, *,
                       expected_manifest_sha256: str | None = None) -> dict[str, Any]:
    """Rehash every copied file and reject extra files, symlinks, or weak modes."""
    vault = Path(vault_dir)
    _private_dir(vault, create=False)
    manifest_path = vault / "manifest.json"
    sca_path = vault / "sca_report.json"
    files_root = vault / "files"
    if {item.name for item in vault.iterdir()} != {"manifest.json", "sca_report.json", "files"}:
        raise SourceVaultError("Vault has unexpected top-level entries")
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise SourceVaultError("Vault manifest is missing or symlinked")
    if manifest_path.stat().st_size > MAX_MANIFEST_BYTES:
        raise SourceVaultError("Vault manifest exceeds the size limit")
    manifest_info = manifest_path.stat()
    if (stat.S_IMODE(manifest_info.st_mode) & 0o077
            or manifest_info.st_uid != os.geteuid()):
        raise SourceVaultError("Vault manifest must be service-owned and private")
    try:
        encoded = manifest_path.read_bytes()
        manifest = json.loads(encoded)
    except (OSError, ValueError, UnicodeError) as exc:
        raise SourceVaultError("Vault manifest cannot be read") from exc
    manifest_hash = _sha256(encoded)
    if expected_manifest_sha256 is not None:
        if (type(expected_manifest_sha256) is not str
                or _SHA256.fullmatch(expected_manifest_sha256) is None
                or not hmac.compare_digest(manifest_hash, expected_manifest_sha256)):
            raise SourceVaultError("Vault manifest differs from independent digest")
    if type(manifest) is not dict or manifest.get("schema_version") != SCHEMA_VERSION:
        raise SourceVaultError("Vault manifest schema is unsupported")
    if (manifest.get("kind") != "offline_artex_source_copy"
            or manifest.get("claimed_family") not in CLAIMED_FAMILIES
            or manifest.get("provenance_status") != "operator_supplied_unverified"
            or manifest.get("execution_status") != "never_executed_by_vault"):
        raise SourceVaultError("Vault manifest claims are inconsistent")
    for field in ("security_domain", "revision_claim", "source_ref"):
        _opaque(manifest.get(field), field)
    rows = manifest.get("files")
    if type(rows) is not list or not 1 <= len(rows) <= MAX_FILES:
        raise SourceVaultError("Vault file inventory is invalid")
    expected: dict[str, tuple[int, str]] = {}
    for row in rows:
        if type(row) is not dict or set(row) != {"path", "size", "sha256"}:
            raise SourceVaultError("Vault file record is invalid")
        name = row["path"]
        if type(name) is not str or _relative_name(Path(name)) != name or name in expected:
            raise SourceVaultError("Vault inventory path is invalid or duplicated")
        size, digest = row["size"], row["sha256"]
        if type(size) is not int or not 0 <= size <= MAX_FILE_BYTES or type(digest) is not str or not _SHA256.fullmatch(digest):
            raise SourceVaultError("Vault inventory size or hash is invalid")
        expected[name] = (size, digest)
    total_bytes = sum(size for size, _ in expected.values())
    if (manifest.get("file_count") != len(expected)
            or total_bytes > MAX_TOTAL_BYTES
            or manifest.get("total_bytes") != total_bytes
            or manifest.get("inventory_sha256") != _sha256(_canonical_bytes(rows))):
        raise SourceVaultError("Vault inventory summary is inconsistent")
    if sca_path.is_symlink() or not sca_path.is_file():
        raise SourceVaultError("Vault SCA report is missing or symlinked")
    sca_info = sca_path.stat()
    if (sca_info.st_size > MAX_MANIFEST_BYTES
            or stat.S_IMODE(sca_info.st_mode) & 0o077
            or sca_info.st_uid != os.geteuid()):
        raise SourceVaultError("Vault SCA report must be service-owned, bounded and private")
    try:
        sca_encoded = sca_path.read_bytes()
        sca_report = json.loads(sca_encoded)
    except (OSError, ValueError, UnicodeError) as exc:
        raise SourceVaultError("Vault SCA report cannot be read") from exc
    if (type(sca_report) is not dict
            or sca_report.get("kind") != "offline_static_sca_inventory"
            or manifest.get("sca_report_sha256") != _sha256(sca_encoded)
            or manifest.get("sca_review_flags") != sca_report.get("review_flags")
            or manifest.get("sca_dependency_count") != sca_report.get("dependency_count")):
        raise SourceVaultError("Vault SCA report differs from its manifest")
    flags = sca_report.get("review_flags")
    if (type(flags) is not list or flags != sorted(set(flags))
            or any(type(flag) is not str or flag not in KNOWN_REVIEW_FLAGS for flag in flags)
            or type(sca_report.get("dependency_count")) is not int
            or not 0 <= sca_report["dependency_count"] <= 10_000):
        raise SourceVaultError("Vault SCA review fields are invalid")
    _private_dir(files_root, create=False)
    found: set[str] = set()
    for root_text, dirs, names in os.walk(files_root, followlinks=False):
        root = Path(root_text)
        for dirname in dirs:
            subdir = root / dirname
            _relative_name(subdir.relative_to(files_root))
            _private_dir(subdir, create=False)
        for filename in names:
            path = root / filename
            name = _relative_name(path.relative_to(files_root))
            if name not in expected or path.is_symlink():
                raise SourceVaultError("Vault contains an unexpected file or symlink")
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode)
                    or stat.S_IMODE(info.st_mode) & 0o077
                    or info.st_uid != os.geteuid()):
                raise SourceVaultError("Vault file must be service-owned, private and regular")
            size, expected_hash = expected[name]
            if info.st_size != size:
                raise SourceVaultError("Vault file size changed")
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                for block in iter(lambda: stream.read(CHUNK_BYTES), b""):
                    digest.update(block)
            if digest.hexdigest() != expected_hash:
                raise SourceVaultError("Vault file hash changed")
            found.add(name)
    if found != set(expected):
        raise SourceVaultError("Vault is missing an inventoried file")
    return {
        "verified_copy_integrity": True,
        "manifest_sha256": manifest_hash,
        "independent_manifest_anchor_checked": expected_manifest_sha256 is not None,
        "inventory_sha256": manifest["inventory_sha256"],
        "file_count": len(expected),
        "total_bytes": manifest["total_bytes"],
        "claimed_family": manifest.get("claimed_family"),
        "revision_claim": manifest.get("revision_claim"),
        "security_domain": manifest.get("security_domain"),
        "provenance_status": "operator_supplied_unverified",
        "execution_status": "never_executed_by_vault",
        "sca_report_sha256": manifest["sca_report_sha256"],
        "sca_review_flags": manifest["sca_review_flags"],
        "sca_dependency_count": manifest["sca_dependency_count"],
        "authentic_release_verified": False,
        "malware_free_certified": False,
    }


def metadata_only_summary(vault_dir: str | Path, *,
                          expected_manifest_sha256: str | None = None) -> dict[str, Any]:
    """Return no source text, code, command, URL, or file path to a model."""
    verified = verify_local_vault(
        vault_dir, expected_manifest_sha256=expected_manifest_sha256
    )
    encoded = (Path(vault_dir) / "manifest.json").read_bytes()
    if _sha256(encoded) != verified["manifest_sha256"]:
        raise SourceVaultError("Vault manifest changed after verification")
    manifest = json.loads(encoded)
    suffixes = Counter()
    for row in manifest["files"]:
        suffix = Path(row["path"]).suffix.lower().removeprefix(".")
        label = "." + suffix if re.fullmatch(r"[a-z0-9]{1,16}", suffix) else "[other]"
        suffixes[label] += 1
    return {**verified, "extension_counts": dict(suffixes.most_common(20))}


class SourceInventory:
    """Operator-bound, metadata-only view for one CyberSentinel security domain.

    The caller fixes both vault path and external digest at process startup.
    Full verification happens at startup or an explicit operator refresh;
    model reads return only a cached bounded metadata snapshot. Neither a
    model argument nor a source file can choose the vault path.
    """

    def __init__(self, vault_dir: str | Path, *,
                 expected_manifest_sha256: str, security_domain: str) -> None:
        self.vault_dir = Path(vault_dir)
        self.expected_manifest_sha256 = expected_manifest_sha256
        self.security_domain = _opaque(security_domain, "security_domain")
        self._cached: dict[str, Any] = {}
        self.reverify()

    def reverify(self) -> dict[str, Any]:
        """Operator-side full rehash; never call from a model request path."""
        self._cached = {}
        result = metadata_only_summary(
            self.vault_dir,
            expected_manifest_sha256=self.expected_manifest_sha256,
        )
        if result["security_domain"] != self.security_domain:
            raise SourceVaultError("ARTEX source vault belongs to a different security domain")
        if (result["file_count"] > MAX_MODEL_VAULT_FILES
                or result["total_bytes"] > MAX_MODEL_VAULT_BYTES):
            raise SourceVaultError("Source copy exceeds model inventory startup limit")
        self._cached = {
            **result,
            "tool_scope": "read_only_source_metadata_no_code_bytes",
            "verified_at": datetime.now(timezone.utc).isoformat(
                timespec="seconds"
            ).replace("+00:00", "Z"),
            "verification_scope": "startup_or_operator_refresh_snapshot",
            "current_file_integrity": "not_rechecked_on_model_read",
            "interpretation": (
                "Static local copy inventory and composition review only; "
                "supplier identity, safe execution, and original ARTEX provenance remain unverified."
            ),
        }
        return deepcopy(self._cached)

    def summary(self) -> dict[str, Any]:
        """Return cached metadata without touching source files on model reads."""
        if not self._cached:
            raise SourceVaultError("Source inventory has no verified metadata snapshot")
        return deepcopy(self._cached)

    def is_ready(self) -> bool:
        """Cheap cache state for readiness; no file access or full rehash."""
        return bool(self._cached)


class SourceInventoryCatalog:
    """Bounded set of startup-configured source copies for one domain."""

    def __init__(self, entries: list[tuple[str, str | Path, str]], *,
                 security_domain: str) -> None:
        self.security_domain = _opaque(security_domain, "security_domain")
        if not 1 <= len(entries) <= MAX_CONFIGURED_VAULTS:
            raise SourceVaultError("Source inventory catalog must contain 1 to 8 vaults")
        inventories: dict[str, SourceInventory] = {}
        for source_id, path, digest in entries:
            key = _opaque(source_id, "source_id")
            if key in inventories:
                raise SourceVaultError("Duplicate source_id in inventory catalog")
            inventories[key] = SourceInventory(
                path, expected_manifest_sha256=digest,
                security_domain=self.security_domain,
            )
        self._inventories = inventories

    def read(self, source_id: str | None = None) -> dict[str, Any]:
        if not self.is_ready():
            raise SourceVaultError("Source inventory catalog has no verified metadata snapshot")
        if source_id is None:
            return {
                "security_domain": self.security_domain,
                "source_ids": sorted(self._inventories),
                "source_count": len(self._inventories),
                "tool_scope": "fixed_ids_only_no_paths_or_code",
                "provenance_status": "operator_supplied_unverified",
            }
        key = _opaque(source_id, "source_id")
        inventory = self._inventories.get(key)
        if inventory is None:
            raise SourceVaultError("Source ID is not configured")
        return {"source_id": key, **inventory.summary()}

    def is_ready(self) -> bool:
        return all(inventory.is_ready() for inventory in self._inventories.values())


def plan_isolated_lab_handoff(vault_dir: str | Path, *,
                              lab_domain: str, scope_ref: str,
                              authorization_ref: str, lab_environment_ref: str,
                              operator_id: str,
                              expected_manifest_sha256: str) -> dict[str, Any]:
    """Produce a non-executing handoff record for a separately governed lab.

    This is not an execution token. It never transfers files, starts a process,
    contacts a target, or grants the CyberSentinel model action authority.
    """
    verified = verify_local_vault(
        vault_dir, expected_manifest_sha256=expected_manifest_sha256
    )
    lab = _opaque(lab_domain, "lab_domain")
    if lab == verified["security_domain"]:
        raise SourceVaultError("Lab and operational security domains must differ")
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "isolated_lab_handoff_plan_only",
        "source_domain": verified["security_domain"],
        "lab_domain": lab,
        "scope_ref": _opaque(scope_ref, "scope_ref"),
        "authorization_ref": _opaque(authorization_ref, "authorization_ref"),
        "lab_environment_ref": _opaque(lab_environment_ref, "lab_environment_ref"),
        "operator_id": _opaque(operator_id, "operator_id"),
        "manifest_sha256": verified["manifest_sha256"],
        "inventory_sha256": verified["inventory_sha256"],
        "file_count": verified["file_count"],
        "execution_authority": "none_this_record_is_not_an_approval",
        "network_boundary": "separate_authorized_lab_no_mission_network",
        "model_execution_authority": False,
        "provenance_status": "operator_supplied_unverified",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="operation", required=True)
    intake = sub.add_parser("copy-local", help="Copy a local source directory into a new private inert vault")
    intake.add_argument("--source", required=True)
    intake.add_argument("--vault", required=True)
    intake.add_argument("--security-domain", required=True)
    intake.add_argument("--claimed-family", choices=sorted(CLAIMED_FAMILIES), required=True)
    intake.add_argument("--revision-claim", required=True)
    intake.add_argument("--source-ref", required=True)
    check = sub.add_parser("verify", help="Rehash the inert copied source")
    check.add_argument("--vault", required=True)
    check.add_argument("--manifest-sha256")
    describe = sub.add_parser("summary", help="Print metadata only, never source code")
    describe.add_argument("--vault", required=True)
    describe.add_argument("--manifest-sha256")
    handoff = sub.add_parser("plan-lab-handoff", help="Print an inert isolated-lab handoff record")
    handoff.add_argument("--vault", required=True)
    handoff.add_argument("--lab-domain", required=True)
    handoff.add_argument("--scope-ref", required=True)
    handoff.add_argument("--authorization-ref", required=True)
    handoff.add_argument("--lab-environment-ref", required=True)
    handoff.add_argument("--operator-id", required=True)
    handoff.add_argument("--manifest-sha256", required=True)
    args = parser.parse_args()
    try:
        if args.operation == "copy-local":
            result = copy_local_source(
                args.source, args.vault, security_domain=args.security_domain,
                claimed_family=args.claimed_family, revision_claim=args.revision_claim,
                source_ref=args.source_ref,
            )
        elif args.operation == "verify":
            result = verify_local_vault(args.vault, expected_manifest_sha256=args.manifest_sha256)
        elif args.operation == "summary":
            result = metadata_only_summary(args.vault, expected_manifest_sha256=args.manifest_sha256)
        else:
            result = plan_isolated_lab_handoff(
                args.vault, lab_domain=args.lab_domain, scope_ref=args.scope_ref,
                authorization_ref=args.authorization_ref,
                lab_environment_ref=args.lab_environment_ref,
                operator_id=args.operator_id,
                expected_manifest_sha256=args.manifest_sha256,
            )
    except SourceVaultError as exc:
        parser.error(str(exc))
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
