# CounterChain local scale review

Reviewed 28 November 2026. These offline probes use synthetic records in one
private temporary SQLite database on one development host. They make no
network, model, ARTEX, or live-source call. Timing is an observation of this
host and workload, not a production service-level objective.

## Offline field evaluator ceiling

The separate field evaluator, updated 30 November 2026, admits at most
500,000 normalized records in 512 MiB of telemetry plus a 64 MiB manifest.
It validates and stores fresh decoded replay batches in an unlinked private
temporary spool bounded to 768 MiB, then runs eligible records through one
Rapid Guard store. Full case replay is explicitly unscored above 10,000
events or a one-million-row worst-case budget. This evaluator does not raise
the 100,000-event production incident-store cap or supply a deployed queue.

A synthetic 496,000-event authentication capture, spaced at 10,000 invented
events per minute, completed offline Rapid evaluation in 40.3 seconds and
produced one lead; peak process resident memory was 392,368 KiB on the
development host. The full case engine was skipped by design. Those figures
exclude collector receipt, transport, concurrent tenants, model reasoning,
analyst review, and recovery, so they are not source-to-lead timing or real
ARTEX detection parity.

## Implemented reconciliation scope

For a batch with new events, `core.ingest_events` recomputes the complete
stored history of each **target affected by that batch**, then reconciles
findings and cases for those targets. Duplicate-only batches do not rerun
detection. The response includes `reconciliation.mode: target_partition`,
`event_rows_loaded`, `partitions_recomputed`, `largest_partition_events`, and
`hot_partition_warning` (at 10,000 target events), and
`hot_partition_threshold_events`. These report detector history fetched during
that batch; they are not a count of all database reads.
Current detection rules join within a target; replaying that target's full
history retains the event context needed for late, out-of-order, first-witness,
and episode-bridging **finding evaluation**. Target-scoped reconciliation can
merge or split affected cases when a late event changes the finding graph;
it invalidates stale approvals while retaining prior decision history.
Focused tests cover a two-case → one-case → two-case late bridge and
case-bound evidence, but do not prove every possible event order.
The one-time policy or schema rebuild still scans the entire store.

This is an **affected-target optimization**, not an incremental streaming
detector. A repeatedly active single target still incurs full target-history
replay after each accepted batch. Normal coverage reads transactionally
maintained event-type and source counters and indexed time bounds; migration
of an older store backfills those counters once. The diagnostic still omits
other SQLite work and must not be presented as total I/O or end-to-end
throughput.

## Measured development workloads

Run from the combined package parent:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.capacity_probe --partition-workload independent_targets --events 2000 --batch-size 100
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.capacity_probe --partition-workload hot_target --events 2000 --batch-size 100
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.capacity_probe --partition-workload independent_targets --events 10000 --batch-size 100
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.capacity_probe --partition-workload hot_target --events 10000 --batch-size 100
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.capacity_probe --cases 200 --batch-size 100
```

The two cloud workloads each ingest 2,000 `cloud_api` records in 20 batches
of 100 with the same synthetic actor, action, and source. Neither creates a
case. The first distributes records across 200 targets, ten per target; the
second uses one target. The web workload creates 200 distinct target cases
from 2,000 synthetic requests. Both cloud shapes passed accepted, stored, and
case-count checks; the web shape passed accepted and case-count checks. A
late-arrival black-box regression also passed for sorted, reverse,
and interleaved order, duplicate replay, and reopening of one 117-event twin
fixture. A separate late bridge regression passed case merge, split, approval
invalidation, preserved decision history, and evidence scoping.

| Workload | Detector event rows loaded | Old full-store counterfactual | Partitions recomputed | Largest target | Elapsed | p95 batch |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Cloud, 200 independent targets | 2,000 | 21,000 | 200 | 10 | 0.1077 s | 0.0046 s |
| Cloud, one hot target | 21,000 | 21,000 | 20 | 2,000 | 0.2280 s | 0.0169 s |
| Web, 200 distinct cases | 2,000 | 21,000 | 200 | 10 | 0.1498 s | host-local only |

A larger synthetic cloud burst used 10,000 events in 100 batches of 100 with
the normal coverage cache active. Both shapes accepted and stored all events
and produced zero cases:

| Workload | Detector event rows loaded | Old full-store counterfactual | Partitions recomputed | Largest target | Elapsed | p95 batch |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Cloud, 1,000 independent targets | 10,000 | 505,000 | 1,000 | 10 | 0.4372 s | 0.0046 s |
| Cloud, one hot target | 505,000 | 505,000 | 100 | 10,000 | 4.1729 s | 0.0727 s |

The hot-target run set `hot_partition_warning` at the 10,000-event threshold.
The larger run makes target skew visible but is still a single-host synthetic
probe without network, concurrent readers, real feeds, or sustained load.
The matched older immutable release took 4.3683 seconds for distributed
targets and 4.0430 seconds for one hot target (p95 batch 0.0783 and 0.0758
seconds). The new distributed sample was about ten times shorter on this
host; the hot-target sample showed no gain. The old 505,000-row count comes
from its full-table query after every accepted batch, not from an old-path
instrumentation field.

The old full-store counterfactual sums retained rows after each accepted
batch (`100 + 200 + ... + 2,000 = 21,000`, or 505,000 at 10,000 events); it
is not a new-path measurement.
An earlier immutable release running the same two cloud shapes took about
0.225 seconds for either shape and loaded 21,000 detector rows. These small
single-host timings show the benefit for distributed targets and the absence
of that benefit for a hot target. They do not establish field latency, queue
stability, or capacity under simultaneous ingest and analyst reads.

For historical context, the previous full-store web probe loaded 1,500,
5,500, and 21,000 rows at 500, 1,000, and 2,000 accepted events in 100-event
batches. Its 2,000-event elapsed time was 0.399 seconds on that run. Those
figures describe the **superseded** replay path; the current 200-case web
probe loads 2,000 detector rows. At the 100,000-event cap, 100-event batches
would have generated 50,050,000 detector row loads under the old full-store
path. The current path's count depends on target distribution and can still
reach that shape for one hot target. With one-event batches, a 100,000-event
hot target could cause 5,000,050,000 cumulative detector row loads. These are
arithmetic bounds, not measurements. Reconciliation runs under the store lock
and write transaction, so a sufficiently hot target can delay case reads and
fill HTTPS worker slots. The hot-partition warning is diagnostic only; it
does not throttle, queue, or evict that target.

## Backpressure and storage boundary

The read-only coverage result reports `storage_capacity` with a fixed
100,000-event limit, remaining slots, and `normal`, `near_limit`, or `full`
state. It warns at 90,000 retained events. At the cap, an ingest batch is
rejected atomically with HTTP `507` `capacity`; the operator needs an approved
archive or migration. `/ready` checks storage/domain liveness, not remaining
capacity or producer health. Monitor coverage, feed freshness, and rejected
ingest independently.

The HTTPS process admits at most 32 active connections. When those slots are
full, at most four short-lived TLS rejection responders can return HTTP `503`
JSON `overloaded` with `Retry-After: 1` for clients that send promptly. The
rejection lane bounds header/body drain to 8 KiB/1 MiB and one second after
handshake. Extra, silent, malformed, or slow clients may be closed without an
HTTP response. The service counts these rejects internally and logs at
powers of two; there is no public counter endpoint or durable queue.
Collectors need bounded retries with backoff, stable event IDs, and
accepted-count verification. `503` is transient transport overload; `507`
is the persistent store limit. Neither is proof that an attempted send was
accepted.

## Separate Rapid Guard early-lead measurement

The optional [Rapid Guard](RAPID_GUARD.md) stores only eligible web/identity/cloud
observations in a separate domain-bound DB and advances five fixed keyed
windows on time. Run `python3 -m counterchain.rapid_capacity_probe --events
100000` from the package parent to reproduce a fixed synthetic single-target
web shape (1,000 batches of 100). On this host, the first lead appeared in
batch one after **7.04 ms** of local ingest; an immediate snapshot took
**0.68 ms**; p95 across the batch calls was **5.31 ms**; total was
**4.63 seconds** with one lead and 100 cited IDs for rapid rule version `.2`. The probe has no network,
collector, model, real ARTEX sample, or concurrent load. It measures neither
source-to-lead latency nor full incident correlation.

A separate 100,001-event one-key late repair took **11.47 seconds** on this
host. Its leads were withheld during `repair_pending`. A held-repair TLS test
found read-only snapshot and `/ready` responsive with the committed pending
state, but repair still limits writes and may briefly contend at SQLite
commit; the shared 32-worker listener is not a hard availability boundary.
Rapid has a separate 500,000-event cap and reports unknown feed coverage and
`case_engine_sync: not_tracked`. The collector must independently fan out to
the full case engine and verify both acceptance streams. The mission design
requires separate prioritized processes, durable queues, feed health,
repair SLOs, and source-to-lead measurements.

## Engineering gate for a mission service

Partition state by trusted domain and entity with bounded event-time windows
and durable checkpoints; queue accepted batches with explicit backpressure;
make late arrivals and replay deterministic; and separate correlation workers
from HTTPS read traffic. Plan for hot keys, aggregate-counter integrity, policy
rebuilds, rule migration, retention, and database failover. A future keyed
engine needs authenticated feed watermarks, indexed spill for busy windows,
and late-event repair/retractions; cases under reconciliation must block
handoff and invalidate stale approvals. It also needs versioned wider
finding IDs and collision checks for a larger persistent ledger. These
mechanisms are **design work**, not implemented in this package.

Test a future engine against full-history golden results for late episode
bridges, first-witness changes, long cloud chains, restarts, and upgrades.
Exercise representative target skew, 100,000+ hot-key bursts, sustained
concurrent load, feed gaps, backup/restore, and domain-specific p95
ingest-to-case budgets. Measure source event to accepted ingest, ingest to
cited lead, lead to human review, authorized handoff to action receipt, and
response to recovery evidence separately. The current service has no
automatic containment, durable queue, high-availability store, or measured
field service-level objective. It remains a bounded pilot and training
implementation.
