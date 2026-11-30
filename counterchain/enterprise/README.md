# Offline partitioned fanout reference

This package adds a **single-host reference** for a durable, at-least-once
CounterChain and Rapid Guard intake. It is a concrete routing and recovery
contract for an airgapped pilot, not a replicated broker, a multi-host SQLite
cluster, or a replacement for the existing single-store HTTPS 8443 service.
The existing single-store MCP and HTTPS transports do not automatically use
these shards. Separate enterprise gateways below expose a narrower sharded
model read surface.

## Operator workflow

Use Python 3.12 or newer from the directory containing `counterchain`.
All paths below are examples and must be service-owned private directories.
Initialization creates one incident and one Rapid Guard database per
partition, then a domain-bound journal. A partial initialization may leave
empty shard files; inspect before retrying.

```sh
python3 -m counterchain.enterprise init \
  --journal /private/journal/fanout.sqlite --security-domain mission-a \
  --case-dir /private/cases --rapid-dir /private/rapid --partitions 4

python3 -m counterchain.enterprise enqueue-jsonl \
  --journal /private/journal/fanout.sqlite --security-domain mission-a \
  --jsonl /private/export/events.jsonl --producer-id splunk-web \
  --batch-prefix export-20261130

python3 -m counterchain.enterprise work \
  --journal /private/journal/fanout.sqlite --security-domain mission-a \
  --partition 0 --sink case --worker-id case-0 --loop

python3 -m counterchain.enterprise work \
  --journal /private/journal/fanout.sqlite --security-domain mission-a \
  --partition 0 --sink rapid --worker-id rapid-0 --loop

python3 -m counterchain.enterprise status \
  --journal /private/journal/fanout.sqlite --security-domain mission-a
```

Run separate case and Rapid workers for every partition. A worker's `work`
command handles one batch and exits unless `--loop` is set. The operator
chooses paths and credentials; no model tool can enqueue, requeue, select a
database, change routing, or start a worker. The CLI JSONL importer admits
private regular files of at most 512 MiB, reads bounded lines, and commits
100-event batches. A later invalid line leaves earlier batches committed;
correct the export and replay it with the same producer and batch prefix.

The journal normalizes 1–100 events per batch using the existing six-type
schema. It pins the security domain, case and Rapid rule versions, partition
count, hash algorithm, shard paths, and each shard's private UUID and local
device/inode. Routing uses `SHA-256(domain + NUL + normalized target)` modulo
the pinned partition count. All events for one target stay on one shard for
the current target-scoped rules. A new cross-target rule, changed routing
version, changed shard count, or rule upgrade needs a reviewed migration and
replay. A lost or replaced shard is **not** silently recreated or ACKed;
`status` reports it unavailable. Restore/rebinding requires an operator to
reconcile protected backups, the journal, and sink checkpoints before a new
release. Copying only one database is not a safe restore.

Every accepted event gets an independent case delivery. Only records eligible
for the pinned Rapid Guard rules get a Rapid delivery; the admission result
reports Rapid enqueued and skipped counts. Unchanged global event IDs and
producer/batch IDs replay as duplicates. A repeated ID with changed payload
or target is a conflict, not a new shard assignment. Batch conflicts and
capacity limits reject the **whole** batch before writing its events.
`max_pending_deliveries` counts unfinished per-sink deliveries; the journal
also has a finite retained event and batch registry. Status shows all three
limits and marks backpressure if any registry fills. It does not silently
drop records when full. Archive/migrate before these bounds are reached.

One worker leases the earliest unfinished batch for each `(partition, sink)`.
Queue transactions end before it calls `CounterChain.ingest_events` or
`RapidGuardStore.ingest_events`. It ACKs only after the sink reports that all
event IDs were accepted or already present. A worker crash after sink commit
and before ACK causes a replay that the destination deduplicates. Lease
expiry may also cause duplicate delivery. This is **at least once**, not
exactly once; stable source event IDs are mandatory. A permanent conflict
blocks the lane visibly. After independent remediation, an operator can run:

```sh
python3 -m counterchain.enterprise retry-blocked \
  --journal /private/journal/fanout.sqlite --security-domain mission-a \
  --partition 0 --sink case --operator-id analyst-1
```

Retrying does not delete or rewrite source events. Transient sink failures
remain pending with a short cooldown. Monitor per-lane pending/blocked counts,
oldest age, retry time, active lease, unavailable stores, accepted/duplicate
counts, recent operator replay records, and each destination's capacity and
coverage. Blocked or cooling-down lanes make `ready_for_delivery` false;
readiness does not establish collection completeness. Rapid late events may
still mark a key `repair_pending`; its separate operator repair remains
necessary. Rapid leads are not automatically promoted to CounterChain cases.
The CLI operator ID is supplied by the local operator and requires external
account/audit binding for mission use. Feed completeness and original record
authenticity remain **unknown**.

## Separate sharded model gateways

The optional enterprise HTTPS gateway is a **distinct** listener on 8443;
do not run it on the same IP and port as the existing combined single-store
service. Configure one startup-bound producer identity per ingest credential.
The request body must supply that exact `producer_id`, a stable `batch_id`,
and 1–100 normalized events. A 200 ingest response means durable **journal
admission**, not delivery to either sink. Independent case and Rapid workers
must run. The LLM credential gets only nine shard-aware case/coverage read
tools, not the full 22 CounterChain or six BoundaryWatch tools. The gateway
checks journal-pinned shard identity around model reads. `/ready` reports
store availability, backpressure, and delivery state while feed coverage
remains unknown. Its bounded probe uses transactionally cached journal counts,
indexed blocked/cooldown existence checks, and pinned shard checks; it does
not scan the delivery history. Use internal PKI and an authenticated front gateway in an
enclave.

```sh
python3 -m counterchain.enterprise.https_gateway \
  --journal /private/journal/fanout.sqlite --security-domain mission-a \
  --producer-id splunk-web \
  --llm-token-file /private/gateway-secrets/llm.token \
  --ingest-token-file /private/gateway-secrets/ingest.token \
  --certfile /private/gateway-tls/cert.pem \
  --keyfile /private/gateway-tls/key.pem \
  --host 127.0.0.1 --port 8443
```

The optional enterprise MCP gateway is read-only stdio for the same nine
case/coverage tools. It requires the operator-pinned journal path and domain;
the model cannot supply shard paths or change the manifest. It verifies the
pinned case shards before serving reads. It cannot enqueue or perform
operator actions.

```sh
python3 -m counterchain.enterprise.mcp_server \
  --journal /private/journal/fanout.sqlite --security-domain mission-a
```

`ShardedReadRouter` is the Python helper behind these reads. It operates over
already-open, read-only CounterChain shard stores. It offers bounded case
lists and case-scoped reads, checks every shard before resolving an incident
ID, marks partial list and coverage results, and never merges feed heartbeats
into a healthy claim. Cross-shard pagination is best effort. It suppresses
shard-local numerical forecast estimates because the reference cohort is
incomplete. It does not merge cases across shards. Rapid Guard,
BoundaryWatch, static research, and approval routes need their own reviewed
read/authority integration.

## Production boundary

This SQLite journal has one domain-wide writer and local shard files. It can
run independent worker processes on one host; do **not** put its databases
on NFS or claim multi-node high availability. Production horizontal scale
needs an approved replicated partition log, global event-ID admission
contract, durable per-sink checkpoints and dead-letter workflow, sharded
case storage, a consistent domain-wide read index, backup/restore and
retention design, authenticated producers, and measured hot-key latency.
Existing case shards each cap at 100,000 events; Rapid shards cap at 500,000.
Target hot spots still replay their full CounterChain history per batch.

Back up the journal and all shard databases as one **quiesced or coordinated
SQLite snapshot** using the SQLite backup API or an approved equivalent.
Do not copy only the main `.sqlite` file while WAL/SHM sidecars or writers are
active. Store journal, shard backups, and external source records under
protected retention; verify restore in isolation before workers resume.
The local UUID/inode pin deliberately fails closed after a file replacement,
so restore requires a reviewed migration rather than a silent restart.

Focused checks:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
  -s counterchain/enterprise/tests -q
```
