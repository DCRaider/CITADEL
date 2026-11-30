"""Private, bounded, at-least-once partition journal for offline pilot intake.

One journal and its shard files belong to one security domain on one host.
SQLite is a reference implementation of the routing and recovery contract,
not a shared-filesystem broker or a multi-host availability claim.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
import secrets
import sqlite3
from pathlib import Path
from typing import Iterator, Literal

from counterchain.core import CounterChain, CounterChainError
from counterchain.detector import RULE_VERSION as CASE_RULE_VERSION
from counterchain.private_storage import PrivateStorageError, ensure_private_sqlite_file
from counterchain.rapid_guard import (
    RULE_VERSION as RAPID_RULE_VERSION, RapidGuardError, RapidGuardStore, _key_for,
)
from counterchain.schema import SchemaError, normalize_batch


SCHEMA_VERSION = "enterprise-fanout/1.0"
ROUTING_VERSION = "sha256-domain-target/1.0"
MAX_PARTITIONS = 32
MAX_JOURNAL_EVENTS = 500_000
MAX_PENDING_DELIVERIES = 500_000
MAX_WORK_BATCH = 100
SINKS = ("case", "rapid")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")


class FanoutError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _id(value: object, name: str) -> str:
    if type(value) is not str or _ID.fullmatch(value) is None:
        raise FanoutError("invalid_args", f"{name} must be a bounded opaque identifier")
    return value


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _future(seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat(
        timespec="microseconds"
    ).replace("+00:00", "Z")


def _json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False)


def _stamp_new_sink(path: Path) -> dict:
    """Bind one new store to this journal without changing its core schema."""
    ensure_private_sqlite_file(path, create=False)
    identity = path.lstat()
    store_uuid = secrets.token_hex(24)
    connection = sqlite3.connect(path, timeout=5)
    try:
        connection.execute("BEGIN IMMEDIATE")
        existing = connection.execute(
            "SELECT value FROM metadata WHERE key='enterprise_store_uuid'"
        ).fetchone()
        if existing is not None:
            raise FanoutError("conflict", "Shard store is already bound to a journal")
        connection.execute(
            "INSERT INTO metadata(key,value) VALUES('enterprise_store_uuid',?)",
            (store_uuid,),
        )
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()
    return {"uuid": store_uuid, "device": identity.st_dev, "inode": identity.st_ino}


class FanoutJournal:
    """Durable admission, ordered per-sink claims and explicit replay state.

    Global event-ID identity is checked in this domain-wide journal. Routing
    keeps every target on one partition, matching current case-rule joins.
    A future cross-target rule or changed partition count requires a reviewed
    full migration; the journal refuses a silent version change.
    """

    def __init__(self, db_path: str | Path, *, security_domain: str) -> None:
        self.db_path = Path(db_path)
        self.security_domain = _id(security_domain, "security_domain")
        try:
            ensure_private_sqlite_file(self.db_path, create=False)
            self._file_identity = self._identity()
            with self._connect(check_config=False) as connection:
                metadata = {
                    row["key"]: row["value"] for row in connection.execute(
                        "SELECT key,value FROM metadata"
                    )
                }
        except (PrivateStorageError, sqlite3.Error, OSError) as exc:
            raise FanoutError("storage", "Fanout journal is unavailable") from exc
        required = {
            "schema_version": SCHEMA_VERSION,
            "routing_version": ROUTING_VERSION,
            "security_domain": self.security_domain,
            "rapid_rule_version": RAPID_RULE_VERSION,
            "case_rule_version": CASE_RULE_VERSION,
        }
        for key, expected in required.items():
            if metadata.get(key) != expected:
                raise FanoutError("version_mismatch", f"Journal {key} differs; reviewed migration required")
        try:
            self.partitions = int(metadata["partitions"])
            self.max_pending_deliveries = int(metadata["max_pending_deliveries"])
            self.max_events = int(metadata["max_events"])
            self.case_dir = Path(metadata["case_dir"])
            self.rapid_dir = Path(metadata["rapid_dir"])
        except (KeyError, ValueError, TypeError) as exc:
            raise FanoutError("storage", "Fanout journal metadata is incomplete") from exc
        if (not 1 <= self.partitions <= MAX_PARTITIONS
                or not 1 <= self.max_events <= MAX_JOURNAL_EVENTS
                or not 1 <= self.max_pending_deliveries <= MAX_PENDING_DELIVERIES
                or not self.case_dir.is_absolute() or not self.rapid_dir.is_absolute()
                or self.case_dir == self.rapid_dir):
            raise FanoutError("storage", "Fanout journal metadata is invalid")
        self._sink_fingerprints: dict[tuple[int, str], dict] = {}
        for partition in range(self.partitions):
            for sink in SINKS:
                key = f"sink_fingerprint:{partition}:{sink}"
                try:
                    fingerprint = json.loads(metadata[key])
                except (KeyError, ValueError, TypeError) as exc:
                    raise FanoutError("storage", "Shard identity metadata is missing") from exc
                if (not isinstance(fingerprint, dict)
                        or set(fingerprint) != {"uuid", "device", "inode"}
                        or type(fingerprint["uuid"]) is not str
                        or re.fullmatch(r"[0-9a-f]{48}", fingerprint["uuid"]) is None
                        or type(fingerprint["device"]) is not int
                        or type(fingerprint["inode"]) is not int):
                    raise FanoutError("storage", "Shard identity metadata is invalid")
                self._sink_fingerprints[(partition, sink)] = fingerprint

    @classmethod
    def initialize(cls, db_path: str | Path, *, security_domain: str,
                   case_dir: str | Path, rapid_dir: str | Path,
                   partitions: int = 16, max_pending_deliveries: int = 50_000,
                   max_events: int = MAX_JOURNAL_EVENTS) -> "FanoutJournal":
        """Create new private shard stores, then a pinned domain journal.

        Initialization is deliberately operator-only. A partial failure may
        leave empty shard files; inspect/remove them before retrying.
        """
        domain = _id(security_domain, "security_domain")
        if type(partitions) is not int or not 1 <= partitions <= MAX_PARTITIONS:
            raise FanoutError("invalid_args", f"partitions must be 1 to {MAX_PARTITIONS}")
        if (type(max_pending_deliveries) is not int
                or not 1 <= max_pending_deliveries <= MAX_PENDING_DELIVERIES):
            raise FanoutError("invalid_args", "max_pending_deliveries is out of range")
        if type(max_events) is not int or not 1 <= max_events <= MAX_JOURNAL_EVENTS:
            raise FanoutError("invalid_args", "max_events is out of range")
        path = Path(db_path)
        case_root = Path(case_dir)
        rapid_root = Path(rapid_dir)
        if (not path.is_absolute() or not case_root.is_absolute()
                or not rapid_root.is_absolute() or case_root == rapid_root
                or path.parent in {case_root, rapid_root}):
            raise FanoutError("invalid_args", "Journal and distinct shard directories must be absolute")
        if path.exists() or path.is_symlink():
            raise FanoutError("conflict", "Journal already exists")
        for partition in range(partitions):
            case_path = case_root / f"case-{partition:02d}.sqlite"
            rapid_path = rapid_root / f"rapid-{partition:02d}.sqlite"
            if any(item.exists() or item.is_symlink() for item in (case_path, rapid_path)):
                raise FanoutError("conflict", "A shard store already exists")
        try:
            fingerprints: dict[str, str] = {}
            for partition in range(partitions):
                case_path = case_root / f"case-{partition:02d}.sqlite"
                rapid_path = rapid_root / f"rapid-{partition:02d}.sqlite"
                CounterChain(case_path, security_domain=domain)
                RapidGuardStore(rapid_path, security_domain=domain)
                fingerprints[f"sink_fingerprint:{partition}:case"] = _json(
                    _stamp_new_sink(case_path)
                )
                fingerprints[f"sink_fingerprint:{partition}:rapid"] = _json(
                    _stamp_new_sink(rapid_path)
                )
            ensure_private_sqlite_file(path, create=True)
            connection = sqlite3.connect(path, timeout=5)
            try:
                connection.execute("PRAGMA journal_mode=WAL")
                connection.execute("PRAGMA synchronous=FULL")
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    "CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL)"
                )
                connection.execute(
                    "CREATE TABLE events("
                    "seq INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT NOT NULL UNIQUE,"
                    "partition_id INTEGER NOT NULL,payload TEXT NOT NULL,"
                    "payload_sha256 TEXT NOT NULL,rapid_eligible INTEGER NOT NULL,"
                    "producer_id TEXT NOT NULL,batch_id TEXT NOT NULL,"
                    "inserted_at TEXT NOT NULL)"
                )
                connection.execute(
                    "CREATE INDEX events_partition_seq ON events(partition_id,seq)"
                )
                connection.execute(
                    "CREATE TABLE deliveries("
                    "seq INTEGER NOT NULL,partition_id INTEGER NOT NULL,sink TEXT NOT NULL,"
                    "state TEXT NOT NULL CHECK(state IN ('pending','acked','blocked')),"
                    "attempts INTEGER NOT NULL DEFAULT 0,last_error_code TEXT,"
                    "updated_at TEXT NOT NULL,PRIMARY KEY(seq,sink),"
                    "FOREIGN KEY(seq) REFERENCES events(seq))"
                )
                connection.execute(
                    "CREATE INDEX pending_lane_seq ON "
                    "deliveries(partition_id,sink,seq) WHERE state!='acked'"
                )
                connection.execute(
                    "CREATE INDEX blocked_delivery_exists ON "
                    "deliveries(state) WHERE state='blocked'"
                )
                connection.execute(
                    "CREATE TABLE leases("
                    "partition_id INTEGER NOT NULL,sink TEXT NOT NULL,"
                    "token TEXT NOT NULL,worker_id TEXT NOT NULL,"
                    "seqs_json TEXT NOT NULL,until TEXT NOT NULL,"
                    "PRIMARY KEY(partition_id,sink))"
                )
                connection.execute(
                    "CREATE TABLE cooldowns("
                    "partition_id INTEGER NOT NULL,sink TEXT NOT NULL,"
                    "until TEXT NOT NULL,error_code TEXT NOT NULL,"
                    "PRIMARY KEY(partition_id,sink))"
                )
                connection.execute(
                    "CREATE INDEX cooldown_until ON cooldowns(until)"
                )
                connection.execute(
                    "CREATE TABLE batches("
                    "producer_id TEXT NOT NULL,batch_id TEXT NOT NULL,"
                    "payload_sha256 TEXT NOT NULL,created_at TEXT NOT NULL,"
                    "PRIMARY KEY(producer_id,batch_id))"
                )
                connection.execute(
                    "CREATE TABLE operator_actions("
                    "id INTEGER PRIMARY KEY AUTOINCREMENT,action TEXT NOT NULL,"
                    "partition_id INTEGER NOT NULL,sink TEXT NOT NULL,"
                    "operator_id TEXT NOT NULL,affected INTEGER NOT NULL,"
                    "recorded_at TEXT NOT NULL)"
                )
                metadata = {
                    "schema_version": SCHEMA_VERSION,
                    "routing_version": ROUTING_VERSION,
                    "security_domain": domain,
                    "rapid_rule_version": RAPID_RULE_VERSION,
                    "case_rule_version": CASE_RULE_VERSION,
                    "partitions": str(partitions),
                    "max_pending_deliveries": str(max_pending_deliveries),
                    "max_events": str(max_events),
                    "case_dir": str(case_root),
                    "rapid_dir": str(rapid_root),
                    "events_total": "0",
                    "unfinished_total": "0",
                    "batches_total": "0",
                }
                metadata.update(fingerprints)
                connection.executemany(
                    "INSERT INTO metadata(key,value) VALUES(?,?)", metadata.items()
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
            finally:
                connection.close()
        except (CounterChainError, RapidGuardError, PrivateStorageError,
                sqlite3.Error, OSError) as exc:
            raise FanoutError("storage", "Fanout initialization failed") from exc
        return cls(path, security_domain=domain)

    def _identity(self) -> tuple[int, int]:
        stat_result = self.db_path.lstat()
        return stat_result.st_dev, stat_result.st_ino

    @contextmanager
    def _connect(self, *, write: bool = False,
                 check_config: bool = True) -> Iterator[sqlite3.Connection]:
        try:
            ensure_private_sqlite_file(self.db_path, create=False)
            if self._identity() != self._file_identity:
                raise FanoutError("storage", "Journal path changed")
            mode = "rw" if write else "ro"
            uri = self.db_path.resolve().as_uri() + f"?mode={mode}"
            connection = sqlite3.connect(uri, uri=True, timeout=5)
        except (PrivateStorageError, sqlite3.Error, OSError) as exc:
            raise FanoutError("storage", "Fanout journal is unavailable") from exc
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA busy_timeout=5000")
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            if check_config:
                row = connection.execute(
                    "SELECT value FROM metadata WHERE key='security_domain'"
                ).fetchone()
                if row is None or row["value"] != self.security_domain:
                    raise FanoutError("domain_mismatch", "Journal belongs to another domain")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def partition_for(self, target: str) -> int:
        if type(target) is not str or not target or len(target) > 512:
            raise FanoutError("invalid_args", "target must be a bounded nonblank string")
        digest = hashlib.sha256((self.security_domain + "\0" + target).encode()).digest()
        return int.from_bytes(digest[:8], "big") % self.partitions

    def sink_path(self, partition: int, sink: Literal["case", "rapid"]) -> Path:
        self._validate_partition_sink(partition, sink)
        root = self.case_dir if sink == "case" else self.rapid_dir
        return root / f"{sink}-{partition:02d}.sqlite"

    def _verify_sink_identity(self, partition: int,
                              sink: Literal["case", "rapid"]) -> Path:
        path = self.sink_path(partition, sink)
        pinned = self._sink_fingerprints[(partition, sink)]
        try:
            ensure_private_sqlite_file(path, create=False)
            identity = path.lstat()
            if (identity.st_dev != pinned["device"]
                    or identity.st_ino != pinned["inode"]):
                raise FanoutError("sink_unavailable", "Shard store was replaced; reviewed restore required")
            uri = path.resolve().as_uri() + "?mode=ro"
            with sqlite3.connect(uri, uri=True, timeout=5) as connection:
                row = connection.execute(
                    "SELECT value FROM metadata WHERE key='enterprise_store_uuid'"
                ).fetchone()
            if row is None or row[0] != pinned["uuid"]:
                raise FanoutError("sink_unavailable", "Shard store identity differs")
        except (PrivateStorageError, sqlite3.Error, OSError) as exc:
            raise FanoutError("sink_unavailable", "Pinned shard store is unavailable") from exc
        return path

    def verify_sink(self, partition: int,
                    sink: Literal["case", "rapid"]) -> Path:
        """Return a pinned existing shard path or fail closed after replacement."""
        return self._verify_sink_identity(partition, sink)

    def _validate_partition_sink(self, partition: object, sink: object) -> None:
        if type(partition) is not int or not 0 <= partition < self.partitions:
            raise FanoutError("invalid_args", "partition is outside the pinned range")
        if sink not in SINKS:
            raise FanoutError("invalid_args", "sink must be case or rapid")

    @staticmethod
    def _counter(connection: sqlite3.Connection, key: str) -> int:
        row = connection.execute(
            "SELECT value FROM metadata WHERE key=?", (key,)
        ).fetchone()
        if (row is None or not row["value"].isdigit()
                or len(row["value"]) > 20):
            raise FanoutError("storage", "Journal counter is invalid")
        return int(row["value"])

    @staticmethod
    def _set_counter(connection: sqlite3.Connection, key: str, value: int) -> None:
        if value < 0 or value > 2 * MAX_JOURNAL_EVENTS:
            raise FanoutError("storage", "Journal counter is outside its bound")
        connection.execute(
            "UPDATE metadata SET value=? WHERE key=?", (str(value), key)
        )

    def _backpressure(self, events: int, unfinished: int, batches: int) -> bool:
        return (events >= self.max_events
                or unfinished >= self.max_pending_deliveries
                or batches >= self.max_events)

    def _unavailable_sinks(self) -> list[dict]:
        unavailable: list[dict] = []
        for partition in range(self.partitions):
            for sink in SINKS:
                try:
                    self._verify_sink_identity(partition, sink)
                except FanoutError:
                    unavailable.append({"partition": partition, "sink": sink})
        return unavailable

    def readiness(self) -> dict:
        """Fast readiness probe without scanning delivery history.

        Counters are maintained in the same transaction as admission/ACK.
        Two indexed existence checks detect blocked lanes and active cooldowns.
        Shard identity checks scale with the pinned partition count (<=32).
        This does not establish feed health or end-to-end sink synchronization.
        """
        try:
            with self._connect() as connection:
                events = self._counter(connection, "events_total")
                unfinished = self._counter(connection, "unfinished_total")
                batches = self._counter(connection, "batches_total")
                blocked = connection.execute(
                    "SELECT 1 FROM deliveries WHERE state='blocked' LIMIT 1"
                ).fetchone() is not None
                cooling_down = connection.execute(
                    "SELECT 1 FROM cooldowns WHERE until>? LIMIT 1",
                    (_utc_now(),),
                ).fetchone() is not None
        except sqlite3.Error as exc:
            raise FanoutError("storage", "Journal readiness failed") from exc
        unavailable = self._unavailable_sinks()
        return {
            "security_domain": self.security_domain,
            "backpressure": self._backpressure(events, unfinished, batches),
            "ready_for_delivery": not unavailable and not blocked and not cooling_down,
            "unavailable_sinks": unavailable,
            "blocked": blocked,
            "cooling_down": cooling_down,
            "coverage_status": "unknown",
        }

    def enqueue(self, rows: list[dict], *, producer_id: str, batch_id: str) -> dict:
        producer = _id(producer_id, "producer_id")
        batch = _id(batch_id, "batch_id")
        try:
            normalized = normalize_batch(rows)
        except SchemaError as exc:
            raise FanoutError("invalid_event", str(exc)) from exc
        encoded = [_json(row) for row in normalized]
        batch_digest = hashlib.sha256(_json(encoded).encode()).hexdigest()
        routes = [self.partition_for(row["target"]) for row in normalized]
        rapid = [_key_for(row) is not None for row in normalized]
        rapid_skipped = sum(not eligible for eligible in rapid)
        accepted = duplicates = rapid_enqueued = 0
        partitions_touched: set[int] = set()
        try:
            with self._connect(write=True) as connection:
                prior_batch = connection.execute(
                    "SELECT payload_sha256 FROM batches WHERE producer_id=? AND batch_id=?",
                    (producer, batch),
                ).fetchone()
                if prior_batch is not None:
                    if prior_batch["payload_sha256"] != batch_digest:
                        raise FanoutError("batch_conflict", "Batch ID has different content")
                    return {
                        "security_domain": self.security_domain, "accepted": 0,
                        "duplicates": len(normalized), "rapid_enqueued": 0,
                        "rapid_skipped": rapid_skipped,
                        "partitions_touched": sorted(set(routes)),
                        "idempotent_batch_replay": True,
                    }
                total = self._counter(connection, "events_total")
                pending = self._counter(connection, "unfinished_total")
                batch_total = self._counter(connection, "batches_total")
                if batch_total >= self.max_events:
                    raise FanoutError("capacity", "Batch registry is full; archive/migrate")
                new_rows: list[tuple[dict, str, int, bool]] = []
                staged_by_id: dict[str, str] = {}
                for row, payload, partition, eligible in zip(
                    normalized, encoded, routes, rapid
                ):
                    staged = staged_by_id.get(row["event_id"])
                    if staged is not None:
                        if staged != payload:
                            raise FanoutError("event_conflict", "Event ID has different content")
                        duplicates += 1
                        continue
                    existing = connection.execute(
                        "SELECT payload FROM events WHERE event_id=?", (row["event_id"],)
                    ).fetchone()
                    if existing is not None:
                        if existing["payload"] != payload:
                            raise FanoutError("event_conflict", "Event ID has different content")
                        duplicates += 1
                    else:
                        new_rows.append((row, payload, partition, eligible))
                        staged_by_id[row["event_id"]] = payload
                needed = sum(1 + int(eligible) for _, _, _, eligible in new_rows)
                if (total + len(new_rows) > self.max_events
                        or pending + needed > self.max_pending_deliveries):
                    raise FanoutError("capacity", "Journal or unfinished delivery limit reached")
                now = _utc_now()
                for row, payload, partition, eligible in new_rows:
                    cursor = connection.execute(
                        "INSERT INTO events(event_id,partition_id,payload,payload_sha256,"
                        "rapid_eligible,producer_id,batch_id,inserted_at) "
                        "VALUES(?,?,?,?,?,?,?,?)",
                        (row["event_id"], partition, payload,
                         hashlib.sha256(payload.encode()).hexdigest(), int(eligible),
                         producer, batch, now),
                    )
                    seq = cursor.lastrowid
                    connection.execute(
                        "INSERT INTO deliveries(seq,partition_id,sink,state,updated_at) "
                        "VALUES(?,?,'case','pending',?)", (seq, partition, now),
                    )
                    if eligible:
                        connection.execute(
                            "INSERT INTO deliveries(seq,partition_id,sink,state,updated_at) "
                            "VALUES(?,?,'rapid','pending',?)", (seq, partition, now),
                        )
                        rapid_enqueued += 1
                    partitions_touched.add(partition)
                    accepted += 1
                connection.execute(
                    "INSERT INTO batches(producer_id,batch_id,payload_sha256,created_at) "
                    "VALUES(?,?,?,?)", (producer, batch, batch_digest, now),
                )
                self._set_counter(connection, "events_total", total + accepted)
                self._set_counter(connection, "unfinished_total", pending + needed)
                self._set_counter(connection, "batches_total", batch_total + 1)
        except sqlite3.Error as exc:
            raise FanoutError("storage", "Journal admission failed") from exc
        return {
            "security_domain": self.security_domain,
            "accepted": accepted, "duplicates": duplicates,
            "rapid_enqueued": rapid_enqueued, "rapid_skipped": rapid_skipped,
            "partitions_touched": sorted(partitions_touched),
            "idempotent_batch_replay": False,
        }

    def claim(self, partition: int, sink: Literal["case", "rapid"], *,
              worker_id: str, limit: int = MAX_WORK_BATCH,
              lease_seconds: int = 30) -> dict | None:
        self._validate_partition_sink(partition, sink)
        worker = _id(worker_id, "worker_id")
        if type(limit) is not int or not 1 <= limit <= MAX_WORK_BATCH:
            raise FanoutError("invalid_args", "limit must be 1 to 100")
        if type(lease_seconds) is not int or not 1 <= lease_seconds <= 300:
            raise FanoutError("invalid_args", "lease_seconds must be 1 to 300")
        try:
            with self._connect(write=True) as connection:
                now = _utc_now()
                lease = connection.execute(
                    "SELECT until FROM leases WHERE partition_id=? AND sink=?",
                    (partition, sink),
                ).fetchone()
                if lease is not None and lease["until"] > now:
                    return None
                connection.execute(
                    "DELETE FROM leases WHERE partition_id=? AND sink=?", (partition, sink)
                )
                cooldown = connection.execute(
                    "SELECT until FROM cooldowns WHERE partition_id=? AND sink=?",
                    (partition, sink),
                ).fetchone()
                if cooldown is not None and cooldown["until"] > now:
                    return None
                connection.execute(
                    "DELETE FROM cooldowns WHERE partition_id=? AND sink=?",
                    (partition, sink)
                )
                candidates = connection.execute(
                    "SELECT e.seq,e.payload,d.state FROM events e "
                    "JOIN deliveries d ON d.seq=e.seq AND d.sink=? "
                    "WHERE d.partition_id=? AND d.state!='acked' "
                    "ORDER BY d.seq LIMIT ?",
                    (sink, partition, limit),
                ).fetchall()
                chosen = []
                for row in candidates:
                    if row["state"] == "blocked":
                        break
                    chosen.append(row)
                if not chosen:
                    return None
                seqs = [row["seq"] for row in chosen]
                token = secrets.token_hex(24)
                until = _future(lease_seconds)
                connection.execute(
                    "INSERT INTO leases(partition_id,sink,token,worker_id,seqs_json,until) "
                    "VALUES(?,?,?,?,?,?)",
                    (partition, sink, token, worker, _json(seqs), until),
                )
                connection.executemany(
                    "UPDATE deliveries SET attempts=attempts+1,updated_at=? "
                    "WHERE seq=? AND sink=?",
                    [(now, seq, sink) for seq in seqs],
                )
        except sqlite3.Error as exc:
            raise FanoutError("storage", "Journal claim failed") from exc
        return {
            "partition": partition, "sink": sink, "worker_id": worker,
            "lease_token": token, "lease_until": until, "seqs": seqs,
            "events": [json.loads(row["payload"]) for row in chosen],
        }

    def _lease_seqs(self, connection: sqlite3.Connection, partition: int,
                    sink: str, token: str) -> list[int]:
        row = connection.execute(
            "SELECT token,seqs_json FROM leases WHERE partition_id=? AND sink=?",
            (partition, sink),
        ).fetchone()
        if row is None or row["token"] != token:
            raise FanoutError("stale_lease", "Lease was replaced or expired")
        return json.loads(row["seqs_json"])

    def ack(self, partition: int, sink: Literal["case", "rapid"],
            lease_token: str) -> dict:
        self._validate_partition_sink(partition, sink)
        token = _id(lease_token, "lease_token")
        try:
            with self._connect(write=True) as connection:
                seqs = self._lease_seqs(connection, partition, sink, token)
                now = _utc_now()
                updated = connection.executemany(
                    "UPDATE deliveries SET state='acked',last_error_code=NULL,"
                    "updated_at=? WHERE seq=? AND sink=? AND state='pending'",
                    [(now, seq, sink) for seq in seqs],
                )
                if updated.rowcount != len(seqs):
                    raise FanoutError("storage", "Lease delivery state changed before ACK")
                connection.execute(
                    "DELETE FROM leases WHERE partition_id=? AND sink=?",
                    (partition, sink),
                )
                unfinished = self._counter(connection, "unfinished_total")
                self._set_counter(connection, "unfinished_total", unfinished - len(seqs))
        except sqlite3.Error as exc:
            raise FanoutError("storage", "Journal ACK failed") from exc
        return {"partition": partition, "sink": sink, "acked": len(seqs),
                "security_domain": self.security_domain}

    def fail(self, partition: int, sink: Literal["case", "rapid"],
             lease_token: str, *, code: str, permanent: bool,
             backoff_seconds: int = 5) -> dict:
        self._validate_partition_sink(partition, sink)
        token = _id(lease_token, "lease_token")
        error_code = _id(code, "code")
        if type(permanent) is not bool or type(backoff_seconds) is not int \
                or not 0 <= backoff_seconds <= 3600:
            raise FanoutError("invalid_args", "Failure policy is invalid")
        try:
            with self._connect(write=True) as connection:
                seqs = self._lease_seqs(connection, partition, sink, token)
                state = "blocked" if permanent else "pending"
                now = _utc_now()
                connection.executemany(
                    "UPDATE deliveries SET state=?,last_error_code=?,updated_at=? "
                    "WHERE seq=? AND sink=?",
                    [(state, error_code, now, seq, sink) for seq in seqs],
                )
                connection.execute(
                    "DELETE FROM leases WHERE partition_id=? AND sink=?",
                    (partition, sink),
                )
                if not permanent and backoff_seconds:
                    connection.execute(
                        "INSERT INTO cooldowns(partition_id,sink,until,error_code) "
                        "VALUES(?,?,?,?) ON CONFLICT(partition_id,sink) DO UPDATE SET "
                        "until=excluded.until,error_code=excluded.error_code",
                        (partition, sink, _future(backoff_seconds), error_code),
                    )
        except sqlite3.Error as exc:
            raise FanoutError("storage", "Journal failure record failed") from exc
        return {"partition": partition, "sink": sink, "state": state,
                "count": len(seqs), "error_code": error_code}

    def retry_blocked(self, partition: int, sink: Literal["case", "rapid"], *,
                      operator_id: str) -> dict:
        """Explicit operator replay after fixing a conflicting sink or mapping."""
        self._validate_partition_sink(partition, sink)
        operator = _id(operator_id, "operator_id")
        try:
            with self._connect(write=True) as connection:
                active = connection.execute(
                    "SELECT until FROM leases WHERE partition_id=? AND sink=?",
                    (partition, sink),
                ).fetchone()
                if active is not None and active["until"] > _utc_now():
                    raise FanoutError("busy", "Active lease must finish before replay")
                connection.execute(
                    "DELETE FROM leases WHERE partition_id=? AND sink=?",
                    (partition, sink),
                )
                cursor = connection.execute(
                    "UPDATE deliveries SET state='pending',updated_at=? "
                    "WHERE sink=? AND state='blocked' AND partition_id=?",
                    (_utc_now(), sink, partition),
                )
                connection.execute(
                    "INSERT INTO operator_actions(action,partition_id,sink,"
                    "operator_id,affected,recorded_at) VALUES('retry_blocked',?,?,?,?,?)",
                    (partition, sink, operator, cursor.rowcount, _utc_now()),
                )
        except sqlite3.Error as exc:
            raise FanoutError("storage", "Journal replay request failed") from exc
        return {"partition": partition, "sink": sink, "requeued": cursor.rowcount,
                "operator_id": operator, "security_domain": self.security_domain}

    def open_sink(self, partition: int, sink: Literal["case", "rapid"]):
        path = self._verify_sink_identity(partition, sink)
        try:
            if sink == "case":
                return CounterChain(path, security_domain=self.security_domain)
            return RapidGuardStore(path, security_domain=self.security_domain)
        except (CounterChainError, RapidGuardError) as exc:
            raise FanoutError("sink_unavailable", "Pinned sink store is unavailable") from exc

    def deliver_once(self, partition: int, sink: Literal["case", "rapid"], *,
                     worker_id: str, store=None, limit: int = MAX_WORK_BATCH,
                     lease_seconds: int = 60) -> dict:
        """Claim, deliver, ACK. Crash before ACK replays with stable event IDs."""
        self._validate_partition_sink(partition, sink)
        self._verify_sink_identity(partition, sink)
        destination = store if store is not None else self.open_sink(partition, sink)
        if (getattr(destination, "security_domain", None) != self.security_domain
                or Path(getattr(destination, "db_path", "")).absolute()
                != self.sink_path(partition, sink).absolute()
                or getattr(destination, "read_only", False)):
            raise FanoutError("domain_mismatch", "Worker sink differs from pinned domain/path")
        if sink == "case" and not isinstance(destination, CounterChain):
            raise FanoutError("invalid_args", "Case sink requires CounterChain")
        if sink == "rapid" and not isinstance(destination, RapidGuardStore):
            raise FanoutError("invalid_args", "Rapid sink requires RapidGuardStore")
        lease = self.claim(partition, sink, worker_id=worker_id, limit=limit,
                           lease_seconds=lease_seconds)
        if lease is None:
            return {"partition": partition, "sink": sink, "status": "idle_or_blocked",
                    "security_domain": self.security_domain}
        try:
            result = destination.ingest_events(lease["events"])
        except (CounterChainError, RapidGuardError) as exc:
            permanent = exc.code in {
                "invalid_event", "event_conflict", "domain_mismatch",
                "read_only", "version_mismatch",
            }
            failure = self.fail(partition, sink, lease["lease_token"],
                                code=exc.code, permanent=permanent)
            return {**failure, "status": "blocked" if permanent else "retry_pending",
                    "security_domain": self.security_domain}
        if (type(result) is not dict or type(result.get("accepted")) is not int
                or type(result.get("duplicates")) is not int
                or result["accepted"] + result["duplicates"] != len(lease["events"])):
            failure = self.fail(partition, sink, lease["lease_token"],
                                code="sink_ack_mismatch", permanent=True)
            return {**failure, "status": "blocked",
                    "security_domain": self.security_domain}
        ack = self.ack(partition, sink, lease["lease_token"])
        return {**ack, "status": "delivered", "accepted": result["accepted"],
                "duplicates": result["duplicates"],
                "at_least_once": True}

    def status(self) -> dict:
        try:
            with self._connect() as connection:
                total = self._counter(connection, "events_total")
                unfinished_count = self._counter(connection, "unfinished_total")
                batches_total = self._counter(connection, "batches_total")
                rows = connection.execute(
                    "SELECT e.partition_id,d.sink,d.state,COUNT(*) AS count,"
                    "MIN(e.inserted_at) AS oldest FROM deliveries d "
                    "JOIN events e ON e.seq=d.seq "
                    "GROUP BY e.partition_id,d.sink,d.state"
                ).fetchall()
                leases = connection.execute(
                    "SELECT partition_id,sink,until FROM leases"
                ).fetchall()
                cooldowns = connection.execute(
                    "SELECT partition_id,sink,until,error_code FROM cooldowns"
                ).fetchall()
                blocked_errors = connection.execute(
                    "SELECT partition_id,sink,last_error_code FROM ("
                    "SELECT e.partition_id,d.sink,d.last_error_code,"
                    "ROW_NUMBER() OVER(PARTITION BY e.partition_id,d.sink "
                    "ORDER BY e.seq) AS rank FROM deliveries d "
                    "JOIN events e ON e.seq=d.seq WHERE d.state='blocked') "
                    "WHERE rank=1"
                ).fetchall()
                last_acks = connection.execute(
                    "SELECT e.partition_id,d.sink,MAX(d.updated_at) AS at "
                    "FROM deliveries d JOIN events e ON e.seq=d.seq "
                    "WHERE d.state='acked' GROUP BY e.partition_id,d.sink"
                ).fetchall()
                actions = connection.execute(
                    "SELECT action,partition_id,sink,operator_id,affected,"
                    "recorded_at FROM operator_actions ORDER BY id DESC LIMIT 20"
                ).fetchall()
        except sqlite3.Error as exc:
            raise FanoutError("storage", "Journal status failed") from exc
        by_key = {
            (partition, sink): {
                "partition": partition, "sink": sink,
                "pending": 0, "blocked": 0, "acked": 0,
                "oldest_unfinished_at": None, "lease_until": None,
                "oldest_unfinished_age_seconds": None,
                "retry_after": None, "last_error_code": None,
                "last_acked_at": None,
            }
            for partition in range(self.partitions) for sink in SINKS
        }
        for row in rows:
            item = by_key[(row["partition_id"], row["sink"])]
            item[row["state"]] = row["count"]
            if row["state"] != "acked":
                oldest = item["oldest_unfinished_at"]
                if oldest is None or row["oldest"] < oldest:
                    item["oldest_unfinished_at"] = row["oldest"]
        for row in leases:
            by_key[(row["partition_id"], row["sink"])]["lease_until"] = row["until"]
        for row in cooldowns:
            item = by_key[(row["partition_id"], row["sink"])]
            item["retry_after"] = row["until"]
            item["last_error_code"] = row["error_code"]
        for row in blocked_errors:
            by_key[(row["partition_id"], row["sink"])]["last_error_code"] = row[
                "last_error_code"
            ]
        for row in last_acks:
            by_key[(row["partition_id"], row["sink"])]["last_acked_at"] = row["at"]
        states = list(by_key.values())
        now = datetime.now(timezone.utc)
        for item in states:
            oldest = item["oldest_unfinished_at"]
            if oldest is not None:
                item["oldest_unfinished_age_seconds"] = max(
                    0, int((now - datetime.fromisoformat(oldest.replace("Z", "+00:00"))).total_seconds())
                )
        unfinished = sum(item["pending"] + item["blocked"] for item in states)
        if unfinished != unfinished_count:
            raise FanoutError("storage", "Journal delivery counter disagrees with lane state")
        blocked_total = sum(item["blocked"] for item in states)
        cooling_down = any(
            item["retry_after"] is not None and item["retry_after"] > _utc_now()
            for item in states
        )
        unavailable_sinks = self._unavailable_sinks()
        return {
            "schema_version": SCHEMA_VERSION,
            "routing_version": ROUTING_VERSION,
            "security_domain": self.security_domain,
            "partitions": self.partitions,
            "events_stored": total,
            "max_events": self.max_events,
            "batches_stored": batches_total,
            "max_batches": self.max_events,
            "unfinished_deliveries": unfinished,
            "blocked_deliveries": blocked_total,
            "max_pending_deliveries": self.max_pending_deliveries,
            "backpressure": self._backpressure(total, unfinished, batches_total),
            "ready_for_delivery": not unavailable_sinks and not blocked_total
                                  and not cooling_down,
            "unavailable_sinks": unavailable_sinks,
            "per_partition_sink": states,
            "recent_operator_actions": [dict(row) for row in actions],
            "delivery_guarantee": "at_least_once_idempotent_event_id",
            "case_engine_sync": "explicit_independent_ack",
            "coverage_status": "unknown",
            "multi_host_ha": False,
        }
