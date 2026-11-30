"""Offline, authenticated admission of one normalized feed batch.

An approved collector and this service share a per-feed HMAC key through an
offline key channel. The batch MAC binds its manifest and exact JSON event
values. This verifies possession of that key, not the origin of underlying
Splunk/cloud records or the collector's authorization to access them.

This command is an operator/collector interface, never a model-facing tool.
It does not contact a feed, run a query, or open the incident DB until the
entire bounded batch has passed its signature and feed-policy checks.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any

from .core import CounterChain, CounterChainError
from .schema import SchemaError, normalize_batch


SCHEMA_VERSION = "1.0"
MAX_BATCH_FILE_BYTES = 2_000_000
MAX_POLICY_FILE_BYTES = 4096
MAX_KEY_FILE_BYTES = 256
POLICY_FIELDS = frozenset({
    "schema_version", "security_domain", "feed_id", "source", "source_index",
    "source_type", "mapping_version",
})
MANIFEST_FIELDS = frozenset({
    "schema_version", "security_domain", "feed_id", "batch_id",
    "mapping_version", "event_count", "hmac_sha256",
})
SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
LOWER_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


class SignedFeedError(ValueError):
    """A batch or local trust configuration failed admission."""


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            # Keys are untrusted collector input and must not become log text.
            raise SignedFeedError("Duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise SignedFeedError(f"Non-finite JSON number: {value}")


def _decode_json(raw: bytes, name: str) -> Any:
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_object,
                          parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise SignedFeedError(f"{name} is not strict JSON: {exc}") from exc


def _private_read(path: Path, maximum: int, name: str) -> bytes:
    """Read a service-owned private file without following symlinks or FIFOs."""
    if not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        raise SignedFeedError("Feed file admission requires O_DIRECTORY and O_NOFOLLOW")
    try:
        directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        directory_descriptor = os.open(path.parent, directory_flags)
        try:
            directory = os.fstat(directory_descriptor)
            if (not stat.S_ISDIR(directory.st_mode)
                    or stat.S_IMODE(directory.st_mode) & 0o077
                    or directory.st_uid != os.geteuid()):
                raise SignedFeedError(f"{name} directory must be service-owned and mode 0700")
            file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            descriptor = os.open(path.name, file_flags, dir_fd=directory_descriptor)
            try:
                entry = os.fstat(descriptor)
                if (not stat.S_ISREG(entry.st_mode)
                        or stat.S_IMODE(entry.st_mode) & 0o077
                        or entry.st_uid != os.geteuid()):
                    raise SignedFeedError(f"{name} must be a service-owned regular mode-0600 file")
                if entry.st_size > maximum:
                    raise SignedFeedError(f"{name} exceeds {maximum} bytes")
                with os.fdopen(descriptor, "rb", closefd=False) as stream:
                    data = stream.read(maximum + 1)
                if len(data) > maximum:
                    raise SignedFeedError(f"{name} exceeds {maximum} bytes")
                return data
            finally:
                os.close(descriptor)
        finally:
            os.close(directory_descriptor)
    except OSError as exc:
        raise SignedFeedError(f"{name} is unavailable") from exc


def _bounded(value: Any, name: str, maximum: int = 128) -> str:
    if (type(value) is not str or not value.strip() or len(value) > maximum
            or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value)):
        raise SignedFeedError(f"{name} must be bounded plain text")
    return value


def validate_policy(value: Any) -> dict[str, str]:
    if type(value) is not dict or set(value) != POLICY_FIELDS:
        raise SignedFeedError("Feed policy fields do not match the contract")
    if value["schema_version"] != SCHEMA_VERSION:
        raise SignedFeedError("Unsupported feed policy version")
    policy = {field: _bounded(value[field], field) for field in POLICY_FIELDS}
    if not SAFE_ID.fullmatch(policy["security_domain"]):
        raise SignedFeedError("security_domain has unsupported characters")
    if not SAFE_ID.fullmatch(policy["feed_id"]):
        raise SignedFeedError("feed_id has unsupported characters")
    return policy


def _canonical_unsigned(manifest: dict, events: list) -> bytes:
    unsigned = {key: value for key, value in manifest.items() if key != "hmac_sha256"}
    try:
        return json.dumps({"manifest": unsigned, "events": events},
                          sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise SignedFeedError("Batch cannot be canonically encoded") from exc


def verify_batch(value: Any, policy: dict[str, str], key: bytes) -> tuple[str, list[dict]]:
    """Validate MAC, domain, feed mapping, and every normalized event."""
    policy = validate_policy(policy)
    if type(key) is not bytes or not 32 <= len(key) <= 64:
        raise SignedFeedError("Feed key must contain 32 to 64 bytes")
    if type(value) is not dict or set(value) != {"manifest", "events"}:
        raise SignedFeedError("Batch must contain exactly manifest and events")
    manifest = value["manifest"]
    events = value["events"]
    if type(manifest) is not dict or set(manifest) != MANIFEST_FIELDS:
        raise SignedFeedError("Batch manifest fields do not match the contract")
    if manifest["schema_version"] != SCHEMA_VERSION:
        raise SignedFeedError("Unsupported batch manifest version")
    batch_id = _bounded(manifest["batch_id"], "batch_id")
    for field in ("security_domain", "feed_id", "mapping_version"):
        if manifest[field] != policy[field]:
            raise SignedFeedError(f"Batch {field} differs from approved feed policy")
    signature = manifest["hmac_sha256"]
    if type(signature) is not str or not LOWER_SHA256.fullmatch(signature):
        raise SignedFeedError("hmac_sha256 must be lowercase SHA-256 hex")
    if type(events) is not list or not 1 <= len(events) <= 100:
        raise SignedFeedError("Batch must contain 1 to 100 events")
    if type(manifest["event_count"]) is not int or manifest["event_count"] != len(events):
        raise SignedFeedError("event_count differs from events")
    expected = hmac.new(key, _canonical_unsigned(manifest, events), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        raise SignedFeedError("Batch authentication failed")
    try:
        normalized = normalize_batch(events)
    except SchemaError as exc:
        raise SignedFeedError(f"Normalized event contract failed: {exc}") from exc
    for number, event in enumerate(normalized, 1):
        if not event["event_id"].startswith(policy["feed_id"] + ":"):
            raise SignedFeedError(f"Event {number} lacks feed-scoped event_id")
        for field in ("source", "source_index", "source_type"):
            if event[field] != policy[field]:
                raise SignedFeedError(f"Event {number} {field} differs from feed policy")
        if event["query_version"] != policy["mapping_version"]:
            raise SignedFeedError(f"Event {number} query_version differs from mapping version")
        if not event["raw_ref"] or not event["source_record_sha256"]:
            raise SignedFeedError(f"Event {number} needs raw_ref and source_record_sha256")
    return batch_id, normalized


def sign_batch(policy: dict[str, str], batch_id: str,
               events: list[dict], key: bytes) -> dict:
    """Collector-side helper; key distribution and source capture stay external."""
    policy = validate_policy(policy)
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "security_domain": policy["security_domain"],
        "feed_id": policy["feed_id"],
        "batch_id": _bounded(batch_id, "batch_id"),
        "mapping_version": policy["mapping_version"],
        "event_count": len(events),
    }
    signature = hmac.new(key, _canonical_unsigned(manifest, events), hashlib.sha256).hexdigest()
    bundle = {"manifest": {**manifest, "hmac_sha256": signature}, "events": events}
    verify_batch(bundle, policy, key)
    return bundle


def import_signed_batch(db_path: Path, policy_path: Path,
                        key_path: Path, batch_path: Path) -> dict:
    policy = validate_policy(_decode_json(
        _private_read(policy_path, MAX_POLICY_FILE_BYTES, "Feed policy"), "Feed policy"
    ))
    secret = _private_read(key_path, MAX_KEY_FILE_BYTES, "Feed key").strip()
    if not re.fullmatch(rb"[0-9a-f]{64,128}", secret) or len(secret) % 2:
        raise SignedFeedError("Feed key must be 32 to 64 bytes of lowercase hex")
    key = bytes.fromhex(secret.decode("ascii"))
    batch = _decode_json(
        _private_read(batch_path, MAX_BATCH_FILE_BYTES, "Feed batch"), "Feed batch"
    )
    batch_id, events = verify_batch(batch, policy, key)
    result = CounterChain(db_path, security_domain=policy["security_domain"]).ingest_events(events)
    return {
        "schema_version": SCHEMA_VERSION,
        "security_domain": policy["security_domain"],
        "feed_id": policy["feed_id"],
        "batch_id": batch_id,
        "accepted": result["accepted"],
        "duplicates": result["duplicates"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--feed-policy", type=Path, required=True)
    parser.add_argument("--key-file", type=Path, required=True)
    parser.add_argument("--batch", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = import_signed_batch(args.db, args.feed_policy,
                                     args.key_file, args.batch)
    except (OSError, ValueError, CounterChainError) as exc:
        print(f"counterchain_signed_feed: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
