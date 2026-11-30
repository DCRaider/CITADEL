"""Bounded, passive AI infrastructure and connector posture observations.

This reference store accepts operator-supplied offline snapshots. It never
scans an asset, opens a network connection, imports a third-party scanner, or
executes a model-authored action. All source IDs and hashes are supplied and
unverified until checked at their origin.
"""

from __future__ import annotations

from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sqlite3
from threading import RLock
from typing import Callable, Iterator
from urllib.parse import quote

from .private_storage import ensure_private_sqlite_file, PrivateStorageError


SCHEMA_VERSION = "1.0"
RULE_VERSION = "2026-11-28.1"
MAX_RECORDS = 256
MAX_RECORD_BYTES = 4_096
MAX_CAPTURE_BYTES = 700_000
MAX_READ_RESULT_BYTES = 900_000
MAX_SNAPSHOTS = 1_000
MAX_ACTIVE_FINDINGS = 5_000
PROVENANCE = "source_supplied_unverified"
ATTRIBUTION = "not_inferred"

SOURCE_KIND_AUTHORITY = {
    "synthetic_inventory": "demo",
    "synthetic_observed": "demo",
    "approved_inventory": "policy",
    "observed_export": "sensor",
}
LANES = ("operational", "synthetic")
SERVICE_KINDS = frozenset({"ollama", "jupyter", "mcp_server", "ai_gateway", "other_ai"})
TOOL_AUTHORITIES = frozenset({"read", "write", "execute"})
CONNECTOR_AUTHORITIES = frozenset({"read", "write", "execute"})
SEVERITIES = frozenset({"low", "medium", "high", "critical"})
FINDING_STATES = frozenset({"open", "resolved"})
FINDING_KINDS = frozenset({
    "unauthenticated_listener", "unsafe_mcp_tool", "outdated_runtime",
    "exposed_secret", "unapproved_connector", "other",
})
PRIORITY_RANK = {"low": 1, "medium": 2, "high": 3}

MANIFEST_FIELDS = frozenset({
    "snapshot_id", "source_kind", "source_revision", "collector_id",
    "authorization_ref", "observed_at", "scope_assets", "capture_sha256",
    "expected_record_count",
})
COMMON_FIELDS = frozenset({
    "record_id", "record_type", "asset_id", "source_ref", "source_record_sha256",
})
TYPE_FIELDS = {
    "asset": frozenset({"service_kind", "owner_id"}),
    "listener": frozenset({"bind_address", "port", "transport"}),
    "mcp_tool": frozenset({"tool_name", "authority"}),
    "connector": frozenset({"connector_id", "target_domain", "authority"}),
    "external_finding": frozenset({
        "finding_ref", "severity", "state", "finding_kind",
    }),
    "heartbeat": frozenset({"feed_id", "expected_interval_seconds"}),
}
OBSERVED_HEARTBEAT_FIELDS = frozenset({"feed_id", "last_seen_at"})
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]*\Z")
_REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./:#-]*\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_UTC = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)\Z"
)


class BoundaryWatchError(ValueError):
    """A bounded operation failed without exposing local storage details."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _json(value: object) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    )


def _id(value: object, field: str, *, code: str = "invalid_args",
        maximum: int = 128, empty: bool = False) -> str:
    if type(value) is not str or len(value) > maximum:
        raise BoundaryWatchError(code, f"{field} must be an opaque identifier")
    if empty and value == "":
        return value
    if _ID.fullmatch(value) is None:
        raise BoundaryWatchError(code, f"{field} must be an opaque identifier")
    return value


def _ref(value: object, field: str, *, code: str) -> str:
    if type(value) is not str or len(value) > 256 or _REF.fullmatch(value) is None:
        raise BoundaryWatchError(code, f"{field} must be a bounded opaque reference")
    return value


def _digest(value: object, field: str, *, code: str) -> str:
    if type(value) is not str or _SHA256.fullmatch(value) is None:
        raise BoundaryWatchError(code, f"{field} must be lowercase SHA-256")
    return value


def _utc(value: object, field: str, *, code: str
         ) -> tuple[str, datetime]:
    if type(value) is not str or _UTC.fullmatch(value) is None:
        raise BoundaryWatchError(code, f"{field} must be a UTC RFC 3339 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise BoundaryWatchError(code, f"{field} is not a valid UTC timestamp") from exc
    parsed = parsed.astimezone(timezone.utc)
    return parsed.isoformat(timespec="microseconds").replace("+00:00", "Z"), parsed


def _lane(kind: str) -> str:
    return "synthetic" if kind.startswith("synthetic_") else "operational"


def _is_inventory(kind: str) -> bool:
    return kind in {"synthetic_inventory", "approved_inventory"}


def _identity(record: dict) -> tuple:
    kind = record["record_type"]
    asset = record["asset_id"]
    if kind == "asset":
        return (kind, asset)
    if kind == "listener":
        return (kind, asset, str(ipaddress.ip_address(record["bind_address"])), record["port"],
                record["transport"])
    if kind == "mcp_tool":
        return (kind, asset, record["tool_name"], record["authority"])
    if kind == "connector":
        return (kind, asset, record["connector_id"],
                record["target_domain"], record["authority"])
    if kind == "external_finding":
        return (kind, asset, record["finding_ref"])
    return (kind, asset, record["feed_id"])


def _validate_manifest(manifest: object, count: int, authority: str
                       ) -> tuple[str, str, str, str]:
    if type(manifest) is not dict or set(manifest) != MANIFEST_FIELDS:
        raise BoundaryWatchError(
            "invalid_manifest", "Manifest fields do not match the snapshot contract"
        )
    snapshot_id = _id(manifest["snapshot_id"], "snapshot_id", code="invalid_manifest")
    kind = manifest["source_kind"]
    if type(kind) is not str or kind not in SOURCE_KIND_AUTHORITY:
        raise BoundaryWatchError("invalid_manifest", "Unsupported source_kind")
    if authority != SOURCE_KIND_AUTHORITY[kind]:
        raise BoundaryWatchError(
            "forbidden", "Snapshot source kind is not allowed for this ingest identity"
        )
    _id(manifest["source_revision"], "source_revision", code="invalid_manifest")
    _id(manifest["collector_id"], "collector_id", code="invalid_manifest")
    _ref(manifest["authorization_ref"], "authorization_ref", code="invalid_manifest")
    observed_at, _ = _utc(
        manifest["observed_at"], "observed_at", code="invalid_manifest"
    )
    scope = manifest["scope_assets"]
    if type(scope) is not list or not 1 <= len(scope) <= 64:
        raise BoundaryWatchError("invalid_manifest", "scope_assets must contain 1 to 64 IDs")
    checked_scope = [
        _id(item, "scope asset", code="invalid_manifest") for item in scope
    ]
    if len(set(checked_scope)) != len(checked_scope):
        raise BoundaryWatchError("invalid_manifest", "Duplicate scope asset")
    _digest(manifest["capture_sha256"], "capture_sha256", code="invalid_manifest")
    expected = manifest["expected_record_count"]
    if type(expected) is not int or expected != count:
        raise BoundaryWatchError("invalid_manifest", "expected_record_count differs from records")
    encoded = _json(manifest)
    if len(encoded.encode("utf-8")) > 16_384:
        raise BoundaryWatchError("invalid_manifest", "Manifest exceeds size limit")
    return snapshot_id, kind, observed_at, encoded


def _validate_record(record: object, index: int, kind: str,
                     scope: set[str], snapshot_time: datetime
                     ) -> tuple[str, str, str]:
    code = "invalid_record"
    if type(record) is not dict:
        raise BoundaryWatchError(code, f"Record {index} must be an object")
    record_type = record.get("record_type")
    if type(record_type) is not str or record_type not in TYPE_FIELDS:
        raise BoundaryWatchError(code, f"Record {index} has unsupported record_type")
    required = COMMON_FIELDS | (
        OBSERVED_HEARTBEAT_FIELDS if record_type == "heartbeat" and not _is_inventory(kind)
        else TYPE_FIELDS[record_type]
    )
    if set(record) != required:
        raise BoundaryWatchError(code, f"Record {index} fields do not match {record_type}")
    record_id = _id(record["record_id"], "record_id", code=code)
    asset_id = _id(record["asset_id"], "asset_id", code=code)
    if asset_id not in scope:
        raise BoundaryWatchError(code, "Record asset is outside declared snapshot scope")
    _ref(record["source_ref"], "source_ref", code=code)
    _digest(record["source_record_sha256"], "source_record_sha256", code=code)
    if record_type == "asset":
        if type(record["service_kind"]) is not str or record["service_kind"] not in SERVICE_KINDS:
            raise BoundaryWatchError(code, "Unsupported AI service kind")
        _id(record["owner_id"], "owner_id", code=code,
            empty=not _is_inventory(kind))
    elif record_type == "listener":
        if type(record["bind_address"]) is not str:
            raise BoundaryWatchError(code, "bind_address must be an IP address")
        try:
            ipaddress.ip_address(record["bind_address"])
        except (ValueError, TypeError) as exc:
            raise BoundaryWatchError(code, "bind_address must be an IP address") from exc
        if (type(record["port"]) is not int or
                not 1 <= record["port"] <= 65_535):
            raise BoundaryWatchError(code, "port must be 1 to 65535")
        if type(record["transport"]) is not str or record["transport"] not in {"tcp", "udp"}:
            raise BoundaryWatchError(code, "transport must be tcp or udp")
    elif record_type == "mcp_tool":
        _id(record["tool_name"], "tool_name", code=code, maximum=256)
        if type(record["authority"]) is not str or record["authority"] not in TOOL_AUTHORITIES:
            raise BoundaryWatchError(code, "Unsupported MCP tool authority")
    elif record_type == "connector":
        _id(record["connector_id"], "connector_id", code=code)
        _id(record["target_domain"], "target_domain", code=code, maximum=64)
        if type(record["authority"]) is not str or record["authority"] not in CONNECTOR_AUTHORITIES:
            raise BoundaryWatchError(code, "Unsupported connector authority")
    elif record_type == "external_finding":
        if _is_inventory(kind):
            raise BoundaryWatchError(code, "External findings require an observed export")
        _id(record["finding_ref"], "finding_ref", code=code)
        if type(record["severity"]) is not str or record["severity"] not in SEVERITIES:
            raise BoundaryWatchError(code, "Unsupported finding severity")
        if type(record["state"]) is not str or record["state"] not in FINDING_STATES:
            raise BoundaryWatchError(code, "Unsupported finding state")
        if type(record["finding_kind"]) is not str or record["finding_kind"] not in FINDING_KINDS:
            raise BoundaryWatchError(code, "Unsupported finding kind")
    else:
        _id(record["feed_id"], "feed_id", code=code)
        if _is_inventory(kind):
            value = record["expected_interval_seconds"]
            if type(value) is not int or not 60 <= value <= 86_400:
                raise BoundaryWatchError(
                    code, "expected_interval_seconds must be 60 to 86400"
                )
        else:
            _, last_seen = _utc(record["last_seen_at"], "last_seen_at", code=code)
            if last_seen > snapshot_time + timedelta(minutes=5):
                raise BoundaryWatchError(
                    code, "Reported feed time exceeds the snapshot time"
                )
    encoded = _json(record)
    if len(encoded.encode("utf-8")) > MAX_RECORD_BYTES:
        raise BoundaryWatchError(code, "Record exceeds size limit")
    return record_id, asset_id, encoded


def _evidence(snapshot_id: str, record: dict) -> dict:
    return {
        "snapshot_id": snapshot_id,
        "record_id": record["record_id"],
        "asset_id": record["asset_id"],
        "record_type": record["record_type"],
        "source_ref": record["source_ref"],
        "source_record_sha256": record["source_record_sha256"],
        "provenance_status": PROVENANCE,
    }


def _finding(rule_id: str, title: str, priority: str, lane: str,
             asset_id: str, observed_id: str, observed: list[dict],
             inventory_id: str | None, summary: str, caveat: str,
             *, observed_at: str,
             inventory_records: list[dict] | None = None) -> dict:
    evidence = [_evidence(observed_id, row) for row in observed]
    inventory_evidence = (
        [_evidence(inventory_id, row) for row in (inventory_records or [])]
        if inventory_id else []
    )
    basis = (RULE_VERSION + "\0" + rule_id + "\0" + asset_id + "\0" + observed_id + "\0" +
             "\0".join(row["record_id"] for row in observed))
    finding_id = "bw_" + hashlib.sha256(basis.encode("utf-8")).hexdigest()[:20]
    return {
        "finding_id": finding_id,
        "rule_id": rule_id,
        "rule_version": RULE_VERSION,
        "title": title,
        "review_priority": priority,
        "lane": lane,
        "asset_id": asset_id,
        "observed_at": observed_at,
        "observed_snapshot_id": observed_id,
        "inventory_snapshot_id": inventory_id,
        "evidence": evidence,
        "inventory_evidence": inventory_evidence,
        "evidence_record_ids": [row["record_id"] for row in observed],
        "summary": summary,
        "caveat": caveat,
        "ai_or_artifact_attribution": ATTRIBUTION,
        "execution_performed": False,
    }


def _detect(inventory: dict | None, observed: dict | None,
            domain: str, lane: str) -> list[dict]:
    if observed is None:
        return []
    observed_id = observed["manifest"]["snapshot_id"]
    observed_at = observed["manifest"]["observed_at"]
    observed_rows = observed["records"]
    inventory_id = inventory["manifest"]["snapshot_id"] if inventory else None
    inventory_rows = inventory["records"] if inventory else []
    scope = set(inventory["manifest"]["scope_assets"]) if inventory else set()
    owned = {
        row["asset_id"]: row for row in inventory_rows
        if row["record_type"] == "asset"
    }
    approved_listeners = {
        _identity(row) for row in inventory_rows
        if row["record_type"] == "listener"
    }
    approved_tools = {
        _identity(row) for row in inventory_rows
        if row["record_type"] == "mcp_tool"
    }
    approved_connectors = {
        _identity(row) for row in inventory_rows
        if row["record_type"] == "connector"
    }
    findings: list[dict] = []
    for row in observed_rows:
        record_type = row["record_type"]
        asset = row["asset_id"]
        if record_type == "external_finding":
            if row["state"] == "open" and row["severity"] in {"high", "critical"}:
                findings.append(_finding(
                    "BW_OPEN_EXTERNAL_FINDING",
                    "High-priority externally supplied AI-stack finding",
                    "high", lane, asset, observed_id, [row], inventory_id,
                    "An external assessment record reports an open high or critical finding.",
                    "This service has not verified the source assessment or current exploitability.",
                    observed_at=observed_at,
                    inventory_records=[owned[asset]] if asset in owned else [],
                ))
            continue
        if inventory is None:
            continue
        if record_type == "asset":
            if asset not in scope:
                findings.append(_finding(
                    "BW_INVENTORY_SCOPE_GAP", "Observed AI asset outside inventory scope",
                    "medium", lane, asset, observed_id, [row], inventory_id,
                    "An observed AI asset is outside the supplied approved-inventory scope.",
                    "Scope and asset identity are source supplied; confirm both before changing policy.",
                    observed_at=observed_at,
                ))
            elif asset not in owned:
                findings.append(_finding(
                    "BW_UNOWNED_AI_ASSET", "AI asset without approved owner record",
                    "medium", lane, asset, observed_id, [row], inventory_id,
                    "The approved inventory scope includes this asset but has no owner record.",
                    "The inventory may be incomplete or stale; confirm asset ownership at its source.",
                    observed_at=observed_at,
                ))
        elif asset in owned and asset in scope:
            if record_type == "listener" and _identity(row) not in approved_listeners:
                bind = ipaddress.ip_address(row["bind_address"])
                priority = "high" if not bind.is_loopback else "medium"
                findings.append(_finding(
                    "BW_UNAPPROVED_LISTENER", "AI service listener outside approved posture",
                    priority, lane, asset, observed_id, [row], inventory_id,
                    "An observed listener is absent from the supplied approved inventory.",
                    "The listener and inventory are source supplied; exposure and access require independent confirmation.",
                    observed_at=observed_at,
                    inventory_records=[owned[asset]],
                ))
            elif (record_type == "mcp_tool" and row["authority"] in {"write", "execute"}
                  and _identity(row) not in approved_tools):
                findings.append(_finding(
                    "BW_MCP_WRITE_TOOL_DRIFT", "MCP write or execute tool outside approved manifest",
                    "high", lane, asset, observed_id, [row], inventory_id,
                    "An observed MCP tool with write or execute authority is absent from the approved manifest.",
                    "The reported tool authority is source supplied; inspect the actual server policy and identity.",
                    observed_at=observed_at,
                    inventory_records=[owned[asset]],
                ))
            elif (record_type == "connector" and row["target_domain"] != domain
                  and _identity(row) not in approved_connectors):
                findings.append(_finding(
                    "BW_CROSS_DOMAIN_CONNECTOR",
                    "Cross-domain AI connector outside approved bridge list",
                    "high" if row["authority"] in {"write", "execute"} else "medium",
                    lane, asset, observed_id, [row], inventory_id,
                    "An observed cross-domain connector is absent from the approved bridge list.",
                    "Domain and connector claims are supplied by the source; confirm the actual route and authorization.",
                    observed_at=observed_at,
                    inventory_records=[owned[asset]],
                ))
    findings.sort(key=lambda row: (
        -PRIORITY_RANK[row["review_priority"]], row["rule_id"],
        row["asset_id"], row["finding_id"],
    ))
    return findings


class BoundaryWatch:
    """One-security-domain SQLite reference store for offline posture exports."""

    def __init__(self, db_path: str | Path, *, security_domain: str = "local-demo",
                 read_only: bool = False,
                 clock: Callable[[], datetime] | None = None) -> None:
        self.db_path = Path(db_path)
        self.security_domain = _id(security_domain, "security_domain", maximum=64)
        self.read_only = read_only
        self._lock = RLock()
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        if str(self.db_path) == ":memory:" or self.db_path.is_symlink():
            raise BoundaryWatchError("invalid_args", "A non-symlink SQLite file is required")
        try:
            ensure_private_sqlite_file(self.db_path, create=not read_only)
        except PrivateStorageError as exc:
            raise BoundaryWatchError("storage", str(exc)) from exc
        if read_only:
            with self._connect() as connection:
                self._check_domain(connection)
            return
        self._preflight_existing_domain()
        with self._connect(create=True, write=True) as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS metadata (
                    key TEXT PRIMARY KEY, value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS snapshots (
                    snapshot_id TEXT PRIMARY KEY, lane TEXT NOT NULL,
                    source_kind TEXT NOT NULL, observed_at TEXT NOT NULL,
                    manifest_json TEXT NOT NULL, capture_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS snapshots_lane_kind_time
                    ON snapshots(lane, source_kind, observed_at DESC);
                CREATE TABLE IF NOT EXISTS records (
                    snapshot_id TEXT NOT NULL REFERENCES snapshots(snapshot_id),
                    record_id TEXT NOT NULL, position INTEGER NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY(snapshot_id, record_id)
                );
                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT PRIMARY KEY, lane TEXT NOT NULL,
                    asset_id TEXT NOT NULL, rule_id TEXT NOT NULL,
                    priority TEXT NOT NULL, active INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS findings_lane_active
                    ON findings(lane, active, priority, finding_id);
            """)
            existing = connection.execute(
                "SELECT value FROM metadata WHERE key='security_domain'"
            ).fetchone()
            if existing is None:
                connection.execute(
                    "INSERT INTO metadata(key,value) VALUES('security_domain',?)",
                    (self.security_domain,),
                )
            elif existing["value"] != self.security_domain:
                raise BoundaryWatchError(
                    "domain_mismatch", "Database belongs to a different security domain"
                )
            version = connection.execute(
                "SELECT value FROM metadata WHERE key='schema_version'"
            ).fetchone()
            if version is None:
                connection.execute(
                    "INSERT INTO metadata(key,value) VALUES('schema_version',?)",
                    (SCHEMA_VERSION,),
                )
            elif version["value"] != SCHEMA_VERSION:
                raise BoundaryWatchError(
                    "schema_mismatch", "Unsupported BoundaryWatch schema version"
                )
            rule_row = connection.execute(
                "SELECT value FROM metadata WHERE key='rule_version'"
            ).fetchone()
            if rule_row is None or rule_row["value"] != RULE_VERSION:
                connection.execute(
                    "INSERT INTO metadata(key,value) VALUES('rule_version',?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (RULE_VERSION,),
                )
                for lane in LANES:
                    self._reconcile(connection, lane)

    def _preflight_existing_domain(self) -> None:
        """Refuse a foreign or unbound database before any schema write."""
        if not self.db_path.is_file() or self.db_path.stat().st_size == 0:
            return
        try:
            with closing(sqlite3.connect(self._uri("ro"), uri=True, timeout=10)) as connection:
                row = connection.execute(
                    "SELECT value FROM metadata WHERE key='security_domain'"
                ).fetchone()
                version = connection.execute(
                    "SELECT value FROM metadata WHERE key='schema_version'"
                ).fetchone()
        except sqlite3.Error as exc:
            raise BoundaryWatchError(
                "storage", "Existing database cannot be verified"
            ) from exc
        if row is None or row[0] != self.security_domain:
            raise BoundaryWatchError(
                "domain_mismatch", "Database belongs to a different security domain"
            )
        if version is None or version[0] != SCHEMA_VERSION:
            raise BoundaryWatchError(
                "schema_mismatch", "Unsupported BoundaryWatch schema version"
            )

    def _uri(self, mode: str) -> str:
        return "file:" + quote(str(self.db_path.resolve()), safe="/") + f"?mode={mode}"

    @contextmanager
    def _connect(self, *, create: bool = False,
                 write: bool = False) -> Iterator[sqlite3.Connection]:
        with self._lock:
            if write and self.read_only:
                raise BoundaryWatchError("read_only", "Store is read-only")
            if self.db_path.is_symlink():
                raise BoundaryWatchError("storage", "Database path changed")
            try:
                ensure_private_sqlite_file(self.db_path, create=False)
            except PrivateStorageError as exc:
                raise BoundaryWatchError("storage", str(exc)) from exc
            mode = "rwc" if create else ("ro" if self.read_only else "rw")
            try:
                connection = sqlite3.connect(
                    self._uri(mode), uri=True, timeout=10,
                )
            except sqlite3.Error as exc:
                raise BoundaryWatchError("storage", "Database is unavailable") from exc
            connection.row_factory = sqlite3.Row
            try:
                connection.execute("PRAGMA foreign_keys=ON")
                connection.execute("PRAGMA busy_timeout=10000")
                if self.read_only:
                    connection.execute("PRAGMA query_only=ON")
                if write:
                    connection.execute("BEGIN IMMEDIATE")
                if not create:
                    self._check_domain(connection)
                yield connection
                if write:
                    connection.commit()
            except Exception:
                if write:
                    connection.rollback()
                raise
            finally:
                connection.close()

    def _check_domain(self, connection: sqlite3.Connection) -> None:
        row = connection.execute(
            "SELECT value FROM metadata WHERE key='security_domain'"
        ).fetchone()
        if row is None or row["value"] != self.security_domain:
            raise BoundaryWatchError(
                "domain_mismatch", "Database belongs to a different security domain"
            )
        version = connection.execute(
            "SELECT value FROM metadata WHERE key='schema_version'"
        ).fetchone()
        if version is None or version["value"] != SCHEMA_VERSION:
            raise BoundaryWatchError(
                "schema_mismatch", "Unsupported BoundaryWatch schema version"
            )
        rule_row = connection.execute(
            "SELECT value FROM metadata WHERE key='rule_version'"
        ).fetchone()
        if rule_row is None or rule_row["value"] != RULE_VERSION:
            raise BoundaryWatchError(
                "rule_mismatch", "Rule release requires writable reconciliation"
            )

    def ingest_snapshot(self, manifest: dict, records: list[dict], *,
                        authority: str) -> dict:
        if self.read_only:
            raise BoundaryWatchError("read_only", "Store is read-only")
        if type(records) is not list or len(records) > MAX_RECORDS:
            raise BoundaryWatchError("invalid_record", "Expected at most 256 records")
        snapshot_id, kind, observed_at, manifest_json = _validate_manifest(
            manifest, len(records), authority
        )
        lane = _lane(kind)
        scope = set(manifest["scope_assets"])
        _, snapshot_time = _utc(observed_at, "observed_at", code="invalid_manifest")
        now = self._clock()
        if now.tzinfo is None:
            raise BoundaryWatchError("storage", "Clock must provide UTC time")
        if (lane == "operational" and
                snapshot_time > now.astimezone(timezone.utc) + timedelta(minutes=5)):
            raise BoundaryWatchError(
                "invalid_manifest", "Operational snapshot time is in the future"
            )
        record_ids: set[str] = set()
        identities: set[tuple] = set()
        checked: list[tuple[str, str, str]] = []
        for index, record in enumerate(records):
            record_id, asset_id, encoded = _validate_record(
                record, index, kind, scope, snapshot_time
            )
            if record_id in record_ids or _identity(record) in identities:
                raise BoundaryWatchError(
                    "invalid_record", "Duplicate record ID or identity in snapshot"
                )
            record_ids.add(record_id)
            identities.add(_identity(record))
            checked.append((record_id, asset_id, encoded))
        described_assets = {
            row["asset_id"] for row in records if row["record_type"] == "asset"
        }
        if any(row["asset_id"] not in described_assets for row in records):
            raise BoundaryWatchError(
                "invalid_record", "Each record requires an asset record in its snapshot"
            )
        capture_json = _json(records)
        if len(capture_json.encode("utf-8")) > MAX_CAPTURE_BYTES:
            raise BoundaryWatchError("invalid_record", "Capture exceeds size limit")
        capture_sha = hashlib.sha256(capture_json.encode("utf-8")).hexdigest()
        if capture_sha != manifest["capture_sha256"]:
            raise BoundaryWatchError(
                "capture_mismatch", "Capture digest does not match supplied records"
            )
        view = {
            "snapshot_id": snapshot_id, "manifest": manifest,
            "records": [{**row, "provenance_status": PROVENANCE} for row in records],
            "provenance_status": PROVENANCE, "capture_validation": "internal_consistency_only",
            "security_domain": self.security_domain, "lane": lane,
        }
        if len(_json({"result": view}).encode("utf-8")) > MAX_READ_RESULT_BYTES:
            raise BoundaryWatchError(
                "invalid_record", "Snapshot exceeds bounded read result"
            )
        with self._connect(write=True) as connection:
            existing = connection.execute(
                "SELECT manifest_json,capture_json FROM snapshots WHERE snapshot_id=?",
                (snapshot_id,),
            ).fetchone()
            if existing is not None:
                if existing["manifest_json"] != manifest_json or existing["capture_json"] != capture_json:
                    raise BoundaryWatchError(
                        "snapshot_conflict", "Snapshot ID exists with different content"
                    )
                return {
                    "snapshot_id": snapshot_id, "accepted": 0,
                    "record_count": len(records), "idempotent_replay": True,
                    "lane": lane, "provenance_status": PROVENANCE,
                }
            count = connection.execute("SELECT COUNT(*) FROM snapshots").fetchone()[0]
            if count >= MAX_SNAPSHOTS:
                raise BoundaryWatchError(
                    "capacity", "Snapshot store reached local capacity"
                )
            created_at = now.astimezone(timezone.utc).isoformat(
                timespec="microseconds"
            ).replace("+00:00", "Z")
            connection.execute(
                "INSERT INTO snapshots(snapshot_id,lane,source_kind,observed_at,"
                "manifest_json,capture_json,created_at) VALUES(?,?,?,?,?,?,?)",
                (snapshot_id, lane, kind, observed_at,
                 manifest_json, capture_json, created_at),
            )
            for position, (record_id, _, encoded) in enumerate(checked):
                connection.execute(
                    "INSERT INTO records(snapshot_id,record_id,position,payload_json)"
                    " VALUES(?,?,?,?)",
                    (snapshot_id, record_id, position, encoded),
                )
            self._reconcile(connection, lane)
        return {
            "snapshot_id": snapshot_id, "accepted": len(records),
            "record_count": len(records), "idempotent_replay": False,
            "lane": lane, "provenance_status": PROVENANCE,
        }

    @staticmethod
    def _latest(connection: sqlite3.Connection, lane: str,
                kind: str) -> dict | None:
        row = connection.execute(
            "SELECT manifest_json,capture_json FROM snapshots WHERE lane=? "
            "AND source_kind=? ORDER BY observed_at DESC,snapshot_id DESC LIMIT 1",
            (lane, kind),
        ).fetchone()
        if row is None:
            return None
        return {"manifest": json.loads(row["manifest_json"]),
                "records": json.loads(row["capture_json"])}

    def _pair(self, connection: sqlite3.Connection,
              lane: str) -> tuple[dict | None, dict | None]:
        inventory_kind, observed_kind = (
            ("synthetic_inventory", "synthetic_observed")
            if lane == "synthetic" else
            ("approved_inventory", "observed_export")
        )
        return (self._latest(connection, lane, inventory_kind),
                self._latest(connection, lane, observed_kind))

    def _reconcile(self, connection: sqlite3.Connection, lane: str) -> None:
        inventory, observed = self._pair(connection, lane)
        findings = _detect(inventory, observed, self.security_domain, lane)
        if len(findings) > MAX_ACTIVE_FINDINGS:
            raise BoundaryWatchError("capacity", "Too many active findings")
        connection.execute("UPDATE findings SET active=0 WHERE lane=?", (lane,))
        for finding in findings:
            connection.execute(
                "INSERT INTO findings(finding_id,lane,asset_id,rule_id,priority,"
                "active,payload_json) VALUES(?,?,?,?,?,1,?) ON CONFLICT(finding_id)"
                " DO UPDATE SET lane=excluded.lane,asset_id=excluded.asset_id,"
                "rule_id=excluded.rule_id,priority=excluded.priority,active=1,"
                "payload_json=excluded.payload_json",
                (finding["finding_id"], lane, finding["asset_id"],
                 finding["rule_id"], finding["review_priority"], _json(finding)),
            )

    def list_findings(self, *, lane: str = "operational",
                      offset: int = 0, limit: int = 50) -> dict:
        if lane not in LANES:
            raise BoundaryWatchError("invalid_args", "Unsupported lane")
        if type(offset) is not int or not 0 <= offset <= 1_000_000:
            raise BoundaryWatchError("invalid_args", "offset must be 0 to 1000000")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise BoundaryWatchError("invalid_args", "limit must be 1 to 100")
        with self._connect() as connection:
            total = connection.execute(
                "SELECT COUNT(*) FROM findings WHERE lane=? AND active=1", (lane,)
            ).fetchone()[0]
            rows = connection.execute(
                "SELECT payload_json FROM findings WHERE lane=? AND active=1 "
                "ORDER BY CASE priority WHEN 'high' THEN 3 WHEN 'medium' THEN 2 "
                "ELSE 1 END DESC,rule_id,asset_id,finding_id LIMIT ? OFFSET ?",
                (lane, limit, offset),
            ).fetchall()
        return {
            "security_domain": self.security_domain, "lane": lane,
            "total": total, "offset": offset, "limit": limit,
            "next_offset": offset + limit if offset + limit < total else None,
            "findings": [json.loads(row[0]) for row in rows],
            "attribution": ATTRIBUTION,
        }

    def get_finding(self, finding_id: str) -> dict:
        finding_id = _id(finding_id, "finding_id")
        with self._connect() as connection:
            row = connection.execute(
                "SELECT payload_json,active FROM findings WHERE finding_id=?",
                (finding_id,),
            ).fetchone()
        if row is None:
            raise BoundaryWatchError("not_found", "Finding ID was not found")
        return {
            **json.loads(row["payload_json"]), "active": bool(row["active"]),
            "security_domain": self.security_domain,
        }

    def list_snapshots(self, *, lane: str | None = None,
                       offset: int = 0, limit: int = 50) -> dict:
        if lane is not None and lane not in LANES:
            raise BoundaryWatchError("invalid_args", "Unsupported lane")
        if type(offset) is not int or not 0 <= offset <= 1_000_000:
            raise BoundaryWatchError("invalid_args", "offset must be 0 to 1000000")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise BoundaryWatchError("invalid_args", "limit must be 1 to 100")
        where = "WHERE lane=?" if lane else ""
        params = (lane,) if lane else ()
        with self._connect() as connection:
            total = connection.execute(
                f"SELECT COUNT(*) FROM snapshots {where}", params
            ).fetchone()[0]
            rows = connection.execute(
                "SELECT snapshot_id,lane,source_kind,observed_at,manifest_json "
                f"FROM snapshots {where} ORDER BY observed_at DESC,snapshot_id DESC "
                "LIMIT ? OFFSET ?",
                (*params, limit, offset),
            ).fetchall()
        return {
            "security_domain": self.security_domain,
            "total": total, "offset": offset, "limit": limit,
            "next_offset": offset + limit if offset + limit < total else None,
            "snapshots": [{
                "snapshot_id": row["snapshot_id"], "lane": row["lane"],
                "source_kind": row["source_kind"],
                "observed_at": row["observed_at"],
                "record_count": json.loads(row["manifest_json"])["expected_record_count"],
                "provenance_status": PROVENANCE,
            } for row in rows],
        }

    def get_snapshot(self, snapshot_id: str) -> dict:
        snapshot_id = _id(snapshot_id, "snapshot_id")
        with self._connect() as connection:
            row = connection.execute(
                "SELECT manifest_json,capture_json,lane FROM snapshots WHERE snapshot_id=?",
                (snapshot_id,),
            ).fetchone()
            if row is None:
                raise BoundaryWatchError("not_found", "Snapshot ID was not found")
            stored_rows = connection.execute(
                "SELECT payload_json FROM records WHERE snapshot_id=? "
                "ORDER BY position LIMIT ?",
                (snapshot_id, MAX_RECORDS + 1),
            ).fetchall()
        manifest = json.loads(row["manifest_json"])
        records = [json.loads(item[0]) for item in stored_rows]
        if (len(records) != manifest["expected_record_count"] or
                _json(records) != row["capture_json"]):
            raise BoundaryWatchError("storage", "Stored snapshot differs from capture")
        return {
            "snapshot_id": snapshot_id, "manifest": manifest,
            "records": [{**item, "provenance_status": PROVENANCE} for item in records],
            "provenance_status": PROVENANCE,
            "capture_validation": "internal_consistency_only",
            "security_domain": self.security_domain, "lane": row["lane"],
        }

    def get_coverage(self, *, lane: str = "operational") -> dict:
        if lane not in LANES:
            raise BoundaryWatchError("invalid_args", "Unsupported lane")
        with self._connect() as connection:
            inventory, observed = self._pair(connection, lane)
        now = self._clock()
        if now.tzinfo is None:
            raise BoundaryWatchError("storage", "Clock must provide UTC time")
        now = now.astimezone(timezone.utc)
        if inventory is None:
            return {
                "security_domain": self.security_domain, "lane": lane,
                "status": "unknown", "expected_feeds": [],
                "note": "No approved inventory snapshot supplied; coverage is unknown.",
                "provenance_status": PROVENANCE,
            }
        expectations = {
            (row["asset_id"], row["feed_id"]): row
            for row in inventory["records"]
            if row["record_type"] == "heartbeat"
        }
        reports = {
            (row["asset_id"], row["feed_id"]): row
            for row in (observed["records"] if observed else [])
            if row["record_type"] == "heartbeat"
        }
        feeds = []
        for (asset, feed_id), expectation in sorted(expectations.items()):
            report = reports.get((asset, feed_id))
            last_seen = report["last_seen_at"] if report else None
            interval = expectation["expected_interval_seconds"]
            if last_seen is None:
                state = "reported_missing"
                age = None
            else:
                _, parsed = _utc(last_seen, "last_seen_at", code="storage")
                age = (now - parsed).total_seconds()
                if age < -300:
                    state = "reported_future"
                    age = None
                elif age <= interval * 2:
                    state = "reported_current"
                    age = max(0.0, age)
                else:
                    state = "reported_stale"
            feeds.append({
                "asset_id": asset, "feed_id": feed_id,
                "expected_interval_seconds": interval,
                "last_seen_at": last_seen, "age_seconds": age,
                "state": state,
                "expected_record_id": expectation["record_id"],
                "reported_record_id": report["record_id"] if report else None,
                "provenance_status": PROVENANCE,
            })
        states = {feed["state"] for feed in feeds}
        status = (
            "unknown" if not feeds else
            "reported_gap" if states & {
                "reported_missing", "reported_stale", "reported_future"
            } else
            "reported_current_unverified"
        )
        return {
            "security_domain": self.security_domain, "lane": lane,
            "status": status, "expected_feeds": feeds,
            "inventory_snapshot_id": inventory["manifest"]["snapshot_id"],
            "observed_snapshot_id": (
                observed["manifest"]["snapshot_id"] if observed else None
            ),
            "note": "Heartbeats and scope are supplied assertions, not proof of complete collection.",
            "provenance_status": PROVENANCE,
        }

    def get_posture(self, *, lane: str = "operational") -> dict:
        if lane not in LANES:
            raise BoundaryWatchError("invalid_args", "Unsupported lane")
        with self._connect() as connection:
            inventory, observed = self._pair(connection, lane)
            counts = {
                row["priority"]: row["count"] for row in connection.execute(
                    "SELECT priority,COUNT(*) AS count FROM findings "
                    "WHERE lane=? AND active=1 GROUP BY priority", (lane,)
                )
            }
        coverage = self.get_coverage(lane=lane)
        total = sum(counts.values())
        if inventory is None or observed is None:
            state = "insufficient_snapshots"
        elif total:
            state = "review_leads"
        else:
            state = "no_rule_hits_in_supplied_data"
        return {
            "security_domain": self.security_domain, "lane": lane,
            "status": state, "active_findings": total,
            "priority_counts": {name: counts.get(name, 0)
                                for name in ("high", "medium", "low")},
            "inventory_snapshot_id": (
                inventory["manifest"]["snapshot_id"] if inventory else None
            ),
            "observed_snapshot_id": (
                observed["manifest"]["snapshot_id"] if observed else None
            ),
            "coverage": coverage,
            "attribution": ATTRIBUTION,
            "note": "Source-supplied posture leads; no ARTEX, AI adversary, compromise, or safety verdict.",
        }

    def is_ready(self) -> dict:
        with self._connect() as connection:
            connection.execute("SELECT 1").fetchone()
        return {
            "ready": True, "security_domain": self.security_domain,
            "store": "sqlite_reference",
        }
