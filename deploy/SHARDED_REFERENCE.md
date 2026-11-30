# Single-host partitioned fanout reference

The `counterchain.enterprise` pilot separates a bounded intake journal from independent case and Rapid Guard workers. It routes each `(security_domain, target)` to a pinned partition, records sink-specific delivery state, and retries an unacknowledged delivery with the same event IDs. The model can use separate sharded MCP stdio or HTTPS 8443 gateways for nine bounded case/coverage tools. See [the enterprise module](../counterchain/enterprise/README.md) for exact semantics and limits.

```mermaid
flowchart LR
  E[Private normalized JSONL export] --> J[Domain SQLite journal]
  J --> C0[Case worker p00] --> CDB0[Case shard p00]
  J --> R0[Rapid worker p00] --> RDB0[Rapid shard p00]
  J --> C1[Case worker p01] --> CDB1[Case shard p01]
  J --> R1[Rapid worker p01] --> RDB1[Rapid shard p01]
  CDB0 --> M[Sharded read-only MCP]
  CDB1 --> M
  M --> L[CyberSentinel harness]
```

All journal and shard SQLite files in this reference run on **one host under one service owner**. Do not mount them over NFS, share the journal among hosts as a broker, or assume these workers form an HA cluster. `deploy/render.py` deploys the *separate single-store HTTPS 8443 baseline*; it does not deploy this fanout journal or either sharded gateway. The existing combined HTTPS listener still reads its own one CounterChain store and optional BoundaryWatch store. Both sharded gateways advertise nine case/coverage reads; the sharded HTTPS gateway also has a separately credentialed journal intake route. Neither supplies the combined 22-tool HTTPS inventory, Rapid Guard reads, lab, dossier, BoundaryWatch, or response writes.

## Runnable offline two-partition exercise

Run the following on a trusted Linux host with Python 3.12 or newer, from the CITADEL repository root. Choose an approved private local volume for `pilot_root`. The supplied file is **synthetic**, not captured ARTEX activity. Use a new root for each fresh exercise; `init` refuses an existing journal or shard.

```sh
pilot_root=/approved/private/citadel/mission-a
install -d -m 700 "$pilot_root" "$pilot_root/input"
install -m 600 counterchain/demo_events.jsonl "$pilot_root/input/synthetic.jsonl"

PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.enterprise init \
  --journal "$pilot_root/journal/fanout.sqlite" \
  --security-domain mission-a \
  --case-dir "$pilot_root/cases" \
  --rapid-dir "$pilot_root/rapid" \
  --partitions 2

PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.enterprise enqueue-jsonl \
  --journal "$pilot_root/journal/fanout.sqlite" \
  --security-domain mission-a \
  --jsonl "$pilot_root/input/synthetic.jsonl" \
  --producer-id synthetic-demo \
  --batch-prefix synthetic-001

for partition in 0 1; do
  for sink in case rapid; do
    PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.enterprise work \
      --journal "$pilot_root/journal/fanout.sqlite" \
      --security-domain mission-a \
      --partition "$partition" --sink "$sink" \
      --worker-id "demo-$sink-$partition"
  done
done

PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.enterprise status \
  --journal "$pilot_root/journal/fanout.sqlite" \
  --security-domain mission-a
```

The bundled 23-row synthetic fixture drained in a local two-partition check: `accepted=23`, `unfinished_deliveries=0`, and `ready_for_delivery=true`. This is a functional check, not a throughput, availability, or field-recall result. On a sustained approved feed, supervise **one `work --loop` process per `(partition, sink)`** with stable worker IDs. Workers can run independently on the same host. Do not automatically retry a blocked lane; inspect `status`, source events, case/rapid store health, and the error code, then use the operator-only `retry-blocked` command if the root cause is resolved. Monitor oldest unfinished age, blocked count, sink identity, accepted/duplicate counts, and upstream checkpoint divergence.

## Sharded model read

Configure CyberSentinel's MCP stdio harness with the operator-pinned journal
and security domain. The gateway verifies the journal's case shard identities
before serving reads; the model cannot supply or substitute shard paths. For
the exercise above:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.enterprise.mcp_server \
  --security-domain mission-a \
  --journal "$pilot_root/journal/fanout.sqlite"
```

Read access fails closed when a pinned shard is replaced, unavailable, or
unique case ownership cannot be established. Cross-shard lists are bounded
merges, not a consistent snapshot or a global calibration cohort. The MCP
gateway advertises only nine supported case/coverage reads; its forecast
returns watch hypotheses without cross-shard numerical estimates. Use the
current single-store HTTPS 8443 service only for its own configured store; do
not point it at one partition and present that as complete domain coverage.
For a sharded HTTPS pilot, use the separate
`python3 -m counterchain.enterprise.https_gateway` entry point with a private
TLS certificate/key, distinct `llm` and `ingest` token files, `--journal`,
`--security-domain`, and a startup-bound `--producer-id`. Its `/v1/ingest/events`
response acknowledges **journal admission only**. See the exact command and
credential requirements in [the enterprise module](../counterchain/enterprise/README.md).

## Production promotion boundary

This is an offline **single-host** reference with a SQLite journal, at-least-once per-sink delivery, bounded queue, and explicit source/export intake. It has no live Splunk/cloud collector, durable multi-host broker, source-wide backpressure protocol, coordinated failover, cross-shard atomic read, fleet orchestration, or validated ARTEX field capture. A mission design needs an approved broker with partition ownership and offset fencing, replayable source checkpoints, independently monitored case and rapid delivery, authenticated collector provenance, a read aggregation service, capacity/latency measurements under target skew, coherent backup/restore, and failover tests before claiming enterprise HA or adversary-speed parity.
