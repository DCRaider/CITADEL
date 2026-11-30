"""Offline admission of operator-supplied, normalized field telemetry.

The independently supplied manifest digest pins bytes; it does not authenticate
the collector, prove that ARTEX ran, or make a self-declared label ground truth.
This module opens only two private regular data files and makes no requests or
changes to a case store. Callers decide whether and where to replay events.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import mmap
import os
from pathlib import Path
import re
import stat
import tempfile
from typing import Any, BinaryIO, Iterator

from .detector import TIMESTAMP_PATTERN
from .rapid_guard import WINDOW_SECONDS
from .schema import SchemaError, normalize_event


SCHEMA_VERSION = "1.0"
MAX_MANIFEST_BYTES = 64 * 1024 * 1024
MAX_TELEMETRY_BYTES = 512 * 1024 * 1024
MAX_NORMALIZED_BYTES = 768 * 1024 * 1024
MAX_EVENT_LINE_BYTES = 16_384
MAX_EVENTS = 500_000
MAX_MATERIALIZED_EVENTS = 10_000
MAX_LABELS = 64
MAX_RULES_PER_LABEL = 32
SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
TELEMETRY_BASENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\.jsonl\Z")
LOWER_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
MANIFEST_FIELDS = frozenset({
    "schema_version", "capture_id", "security_domain", "telemetry_file",
    "telemetry_sha256", "event_count", "collection", "labels",
})
COLLECTION_FIELDS = frozenset({
    "source_system", "collector_id", "mapping_version", "collection_ref",
    "clock_basis",
})
LABEL_FIELDS = frozenset({
    "label_id", "kind", "event_ids", "expected_rule_ids", "basis_ref",
})
LABEL_KINDS = frozenset({"artex_activity", "authorized_control", "unknown"})
CLOCK_BASES = frozenset({"none", "collector_receipt_utc"})

# Current case rules are a reviewable fixed contract. The rapid list comes
# from its rule-window registry so additions are admitted without a stale
# duplicate list. Unknown future rule IDs fail closed until this contract is
# updated or exposed by the case detector itself.
CASE_RULE_IDS = frozenset({
    "WEB_PATH_DIVERSITY", "AUTH_ACCOUNT_SPREAD", "RECON_AUTH_ACTION_SEQUENCE",
    "CLOUD_API_DENIAL_SPREAD", "CLOUD_DENIAL_ACTION_SEQUENCE",
    "CLOUD_API_FAILURE_TO_SUCCESS", "PRIVILEGE_CHANGE_THEN_DISCOVERY",
    "FBI_API_RECORD_SEQUENCE", "FBI_BLOB_TEST_WRITE_DELETE",
    "FBI_CLOUD_CAPABILITY_SPREAD", "MICROSOFT_CLOUD_API_VERSION_RETRY",
    "MSFT_WEB_PATH_4XX_BURST", "CLOUD_CAPABILITY_PRIVILEGE_SECRET_SEQUENCE",
})
RAPID_RULE_IDS = frozenset(WINDOW_SECONDS)
SUPPORTED_RULE_IDS = CASE_RULE_IDS | RAPID_RULE_IDS


class FieldTraceError(ValueError):
    """Capture admission failed without exposing raw telemetry in the error."""


def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise FieldTraceError("Duplicate JSON key")
        value[key] = item
    return value


def _reject_constant(_value: str) -> None:
    raise FieldTraceError("Non-finite JSON value")


def _strict_json(raw: bytes, label: str) -> Any:
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_pairs,
                          parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise FieldTraceError(f"{label} is not strict UTF-8 JSON") from exc


def _plain(value: Any, name: str, maximum: int = 256) -> str:
    if (type(value) is not str or not value.strip() or len(value) > maximum
            or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value)):
        raise FieldTraceError(f"{name} must be bounded plain text")
    return value


def _safe_id(value: Any, name: str) -> str:
    if type(value) is not str or SAFE_ID.fullmatch(value) is None:
        raise FieldTraceError(f"{name} must be a bounded ID")
    return value


def _sha(value: Any, name: str) -> str:
    if type(value) is not str or LOWER_SHA256.fullmatch(value) is None:
        raise FieldTraceError(f"{name} must be lowercase SHA-256")
    return value


def _timestamp(value: Any, name: str) -> tuple[str, datetime]:
    if (type(value) is not str or len(value) > 40
            or TIMESTAMP_PATTERN.fullmatch(value) is None):
        raise FieldTraceError(f"{name} must be an RFC 3339 timestamp")
    try:
        instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise FieldTraceError(f"{name} must be a valid timestamp") from exc
    instant = instant.astimezone(timezone.utc)
    return instant.isoformat(timespec="microseconds").replace("+00:00", "Z"), instant


def _check_path(path: Path) -> None:
    if not path.is_absolute() or ".." in path.parts or path.name in {"", ".", ".."}:
        raise FieldTraceError("Capture path must be absolute without traversal")


def _private_directory(path: Path) -> int:
    _check_path(path)
    if not all(hasattr(os, item) for item in ("O_DIRECTORY", "O_NOFOLLOW")):
        raise FieldTraceError("Private capture admission requires no-follow file support")
    # Pin every directory component by descriptor. Checking is_symlink()
    # followed by opening a path string leaves an ancestor-swap race.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptor = -1
    success = False
    try:
        descriptor = os.open("/", flags)
        for part in path.parts[1:]:
            next_descriptor = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
        info = os.fstat(descriptor)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) & 0o077):
            raise FieldTraceError("Capture directory must be owned and mode 0700")
        success = True
        return descriptor
    except OSError as exc:
        raise FieldTraceError("Private capture directory is unavailable") from exc
    finally:
        # Ownership transfers to the caller only after every check succeeds.
        if descriptor >= 0 and not success:
            os.close(descriptor)


def _private_file(directory_fd: int, basename: str, maximum: int, name: str) -> int:
    try:
        descriptor = os.open(
            basename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory_fd,
        )
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) & 0o077):
            os.close(descriptor)
            raise FieldTraceError(f"{name} must be an owned private regular file")
        if info.st_size > maximum:
            os.close(descriptor)
            raise FieldTraceError(f"{name} exceeds the byte limit")
        return descriptor
    except OSError as exc:
        raise FieldTraceError(f"{name} is unavailable") from exc


def _collection(value: Any) -> dict[str, str]:
    if type(value) is not dict or set(value) != COLLECTION_FIELDS:
        raise FieldTraceError("Collection fields do not match the contract")
    result = {
        key: _plain(value[key], key, 256)
        for key in COLLECTION_FIELDS - {"clock_basis"}
    }
    if type(value["clock_basis"]) is not str or value["clock_basis"] not in CLOCK_BASES:
        raise FieldTraceError("Unsupported collection clock basis")
    result["clock_basis"] = value["clock_basis"]
    return result


def _manifest(value: Any, expected_domain: str) -> dict[str, Any]:
    if type(value) is not dict or set(value) != MANIFEST_FIELDS:
        raise FieldTraceError("Manifest fields do not match the contract")
    if value["schema_version"] != SCHEMA_VERSION:
        raise FieldTraceError("Unsupported field-trace manifest version")
    capture_id = _safe_id(value["capture_id"], "capture_id")
    domain = _safe_id(value["security_domain"], "security_domain")
    if domain != expected_domain:
        raise FieldTraceError("Capture belongs to another security domain")
    basename = value["telemetry_file"]
    if type(basename) is not str or TELEMETRY_BASENAME.fullmatch(basename) is None:
        raise FieldTraceError("telemetry_file must be a safe JSONL basename")
    digest = _sha(value["telemetry_sha256"], "telemetry_sha256")
    count = value["event_count"]
    if type(count) is not int or not 1 <= count <= MAX_EVENTS:
        raise FieldTraceError("event_count exceeds the capture limit")
    collection = _collection(value["collection"])
    labels = value["labels"]
    if type(labels) is not list or not 1 <= len(labels) <= MAX_LABELS:
        raise FieldTraceError("labels must contain 1 to 64 episodes")
    return {
        "capture_id": capture_id, "security_domain": domain,
        "telemetry_file": basename, "telemetry_sha256": digest,
        "event_count": count, "collection": collection, "labels": labels,
    }


def _labels(value: list, event_positions: dict[str, int]) -> tuple[bytes, ...]:
    result: list[bytes] = []
    seen_labels: set[str] = set()
    # One byte per input position avoids duplicating every event ID in a set
    # while still proving exact, non-overlapping label coverage.
    covered_positions = bytearray(len(event_positions))
    covered_count = 0
    for entry in value:
        if type(entry) is not dict or set(entry) != LABEL_FIELDS:
            raise FieldTraceError("Label fields do not match the contract")
        label_id = _safe_id(entry["label_id"], "label_id")
        if label_id in seen_labels:
            raise FieldTraceError("Duplicate label ID")
        seen_labels.add(label_id)
        kind = entry["kind"]
        if type(kind) is not str or kind not in LABEL_KINDS:
            raise FieldTraceError("Unsupported label kind")
        basis_ref = _plain(entry["basis_ref"], "basis_ref", 512)
        event_ids = entry["event_ids"]
        if type(event_ids) is not list or not 1 <= len(event_ids) <= len(event_positions):
            raise FieldTraceError("Label event_ids must be a nonempty bounded list")
        prior_position = -1
        for event_id in event_ids:
            if type(event_id) is not str or event_id not in event_positions:
                raise FieldTraceError("Label cites an unknown event ID")
            position = event_positions[event_id]
            if covered_positions[position] or position <= prior_position:
                raise FieldTraceError("Label events overlap or are out of capture order")
            prior_position = position
            covered_positions[position] = 1
            covered_count += 1
        expected = entry["expected_rule_ids"]
        if (type(expected) is not list or len(expected) > MAX_RULES_PER_LABEL
                or any(type(item) is not str or item not in SUPPORTED_RULE_IDS
                       for item in expected)
                or len(expected) != len(set(expected))):
            raise FieldTraceError("Label expected_rule_ids contain unsupported rules")
        result.append(json.dumps({
            "label_id": label_id, "kind": kind, "basis_ref": basis_ref,
            "event_ids": event_ids, "expected_rule_ids": expected,
            "membership_status": "operator_asserted_complete",
            "provenance_status": "digest_pinned_operator_claim",
        }, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    if covered_count != len(event_positions):
        raise FieldTraceError("Labels must cover every telemetry event exactly once")
    return tuple(result)


@dataclass(frozen=True)
class FieldTrace:
    """Validated, privately spooled events with fresh decoded replay copies."""

    capture_id: str
    security_domain: str
    manifest_sha256: str
    telemetry_sha256: str
    event_count: int
    provenance_status: str
    clock_basis: str
    late_event_count: int
    received_at: tuple[str | None, ...]
    _event_spool: BinaryIO
    _event_positions: dict[str, int]
    _label_json: tuple[bytes, ...]
    _collection_json: bytes

    @property
    def events(self) -> tuple[dict, ...]:
        if self.event_count > MAX_MATERIALIZED_EVENTS:
            raise FieldTraceError("Large captures require streamed replay batches")
        return tuple(row for batch in self.replay_batches() for row in batch)

    @property
    def labels(self) -> tuple[dict, ...]:
        return tuple(json.loads(item) for item in self._label_json)

    @property
    def collection(self) -> dict:
        return json.loads(self._collection_json)

    def replay_batches(self, batch_size: int = 100) -> Iterator[list[dict]]:
        if type(batch_size) is not int or not 1 <= batch_size <= 100:
            raise FieldTraceError("Replay batch_size must be 1 to 100")
        # Separate read-only maps give each iterator its own cursor. The
        # anonymous temporary file cannot be replaced through a pathname.
        with mmap.mmap(self._event_spool.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
            for offset in range(0, self.event_count, batch_size):
                batch = [json.loads(mapped.readline())
                         for _ in range(min(batch_size, self.event_count - offset))]
                yield batch

    def event_position(self, event_id: str) -> int:
        """Return a one-based input position for an admitted event ID."""
        return self._event_positions[event_id] + 1

    def close(self) -> None:
        """Release the unlinked normalized snapshot promptly."""
        self._event_spool.close()

    def __enter__(self) -> "FieldTrace":
        return self

    def __exit__(self, _kind: object, _error: object,
                 _traceback: object) -> None:
        self.close()


def load_field_trace(manifest_path: Path, *, expected_manifest_sha256: str,
                     security_domain: str) -> FieldTrace:
    """Validate a private manifest, pinned telemetry and operator labels.

    Input is strictly read-only. The caller must obtain the manifest digest
    through a separate trusted channel; this loader cannot authenticate that
    channel, the collector, or the claimed ARTEX identity.
    """
    if not isinstance(manifest_path, Path):
        raise FieldTraceError("manifest_path must be a Path")
    _check_path(manifest_path)
    expected_digest = _sha(expected_manifest_sha256, "expected_manifest_sha256")
    domain = _safe_id(security_domain, "security_domain")
    directory_fd = _private_directory(manifest_path.parent)
    try:
        manifest_fd = _private_file(directory_fd, manifest_path.name,
                                    MAX_MANIFEST_BYTES, "Manifest")
        try:
            with os.fdopen(manifest_fd, "rb", closefd=False) as stream:
                raw_manifest = stream.read(MAX_MANIFEST_BYTES + 1)
        finally:
            os.close(manifest_fd)
        if len(raw_manifest) > MAX_MANIFEST_BYTES:
            raise FieldTraceError("Manifest exceeds the byte limit")
        manifest_digest = hashlib.sha256(raw_manifest).hexdigest()
        if not hmac.compare_digest(manifest_digest, expected_digest):
            raise FieldTraceError("Manifest digest does not match independent pin")
        manifest = _manifest(_strict_json(raw_manifest, "Manifest"), domain)
        telemetry_fd = _private_file(directory_fd, manifest["telemetry_file"],
                                      MAX_TELEMETRY_BYTES, "Telemetry")
        # TemporaryFile is owned, mode 0600 and unlinked immediately. Keeping
        # a normalized snapshot makes later replay independent of source-path
        # swaps or writes after the pinned input has been validated.
        try:
            event_spool = tempfile.TemporaryFile(mode="w+b", prefix="counterchain-field-")
        except OSError as exc:
            os.close(telemetry_fd)
            raise FieldTraceError("Private telemetry snapshot is unavailable") from exc
        keep_spool = False
        try:
            digest = hashlib.sha256()
            total_bytes = 0
            normalized_bytes = 0
            event_count = 0
            received_at: list[str | None] = []
            positions: dict[str, int] = {}
            event_watermark: str | None = None
            prior_receipt: datetime | None = None
            late_event_count = 0
            with os.fdopen(telemetry_fd, "rb", closefd=False) as stream:
                for index in range(manifest["event_count"] + 1):
                    line = stream.readline(MAX_EVENT_LINE_BYTES + 1)
                    if not line:
                        break
                    total_bytes += len(line)
                    if (total_bytes > MAX_TELEMETRY_BYTES
                            or len(line) > MAX_EVENT_LINE_BYTES
                            or index >= manifest["event_count"]):
                        raise FieldTraceError("Telemetry exceeds declared bounds")
                    digest.update(line)
                    value = _strict_json(line, "Telemetry line")
                    if manifest["collection"]["clock_basis"] == "collector_receipt_utc":
                        if type(value) is not dict or set(value) != {"event", "received_at"}:
                            raise FieldTraceError("Telemetry receipt envelope is invalid")
                        receipt_text, receipt = _timestamp(value["received_at"], "received_at")
                        if prior_receipt is not None and receipt < prior_receipt:
                            raise FieldTraceError("Capture receipt time moved backwards")
                        prior_receipt = receipt
                        row = value["event"]
                    else:
                        receipt_text = None
                        row = value
                    try:
                        normalized = normalize_event(row)
                    except SchemaError as exc:
                        raise FieldTraceError("Telemetry event does not meet normalized schema") from exc
                    if any(not normalized.get(key) for key in
                           ("source", "raw_ref", "source_record_sha256")):
                        raise FieldTraceError("Telemetry event lacks source evidence references")
                    event_id = normalized["event_id"]
                    if event_id in positions:
                        raise FieldTraceError("Capture contains duplicate event IDs")
                    positions[event_id] = index
                    timestamp = normalized["timestamp"]
                    if event_watermark is not None and timestamp < event_watermark:
                        if receipt_text is None:
                            raise FieldTraceError("Bare telemetry is not in event-time order")
                        late_event_count += 1
                    if event_watermark is None or timestamp > event_watermark:
                        event_watermark = timestamp
                    canonical = json.dumps(normalized, sort_keys=True,
                                           separators=(",", ":"),
                                           ensure_ascii=False,
                                           allow_nan=False).encode("utf-8") + b"\n"
                    normalized_bytes += len(canonical)
                    if normalized_bytes > MAX_NORMALIZED_BYTES:
                        raise FieldTraceError("Normalized telemetry exceeds the spool limit")
                    try:
                        if event_spool.write(canonical) != len(canonical):
                            raise FieldTraceError("Private telemetry snapshot was truncated")
                    except OSError as exc:
                        raise FieldTraceError("Private telemetry snapshot cannot be written") from exc
                    event_count += 1
                    received_at.append(receipt_text)
            if event_count != manifest["event_count"]:
                raise FieldTraceError("Telemetry event count differs from manifest")
            if not hmac.compare_digest(digest.hexdigest(), manifest["telemetry_sha256"]):
                raise FieldTraceError("Telemetry digest differs from manifest")
            try:
                event_spool.flush()
            except OSError as exc:
                raise FieldTraceError("Private telemetry snapshot cannot be flushed") from exc
        except BaseException:
            event_spool.close()
            raise
        finally:
            os.close(telemetry_fd)
        try:
            label_json = _labels(manifest["labels"], positions)
            result = FieldTrace(
                capture_id=manifest["capture_id"],
                security_domain=manifest["security_domain"],
                manifest_sha256=manifest_digest,
                telemetry_sha256=manifest["telemetry_sha256"],
                event_count=event_count,
                provenance_status="digest_pinned_operator_claim",
                clock_basis=manifest["collection"]["clock_basis"],
                late_event_count=late_event_count,
                received_at=tuple(received_at),
                _event_spool=event_spool,
                _event_positions=positions,
                _label_json=label_json,
                _collection_json=json.dumps(manifest["collection"], sort_keys=True,
                                            separators=(",", ":"),
                                            ensure_ascii=False).encode("utf-8"),
            )
            keep_spool = True
            return result
        finally:
            if not keep_spool:
                event_spool.close()
    finally:
        os.close(directory_fd)
