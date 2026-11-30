# Rapid Guard early leads

Rapid Guard is an optional, separate, domain-bound SQLite service component
for **early passive leads** on concentrated web, identity, and cloud audit streams. It
runs fixed deterministic rules on an on-time keyed window instead of replaying
a target's complete history after each accepted batch. It does not execute
ARTEX, run scans, contact a target, infer AI use, or approve/perform response.
Its leads are **not CounterChain incident cases**.

## Fixed behavior and intake

| Rule | Early-lead condition | Supplied join and caveat |
| --- | --- | --- |
| `MSFT_WEB_PATH_4XX_BURST` | At least 100 distinct paths and 50 explicit HTTP 4xx responses within 60 seconds. A cited proof is capped at 150 events. | Source IP, target, nonblank source, supplied index and sourcetype. Authorized scanning and shared egress can match. |
| `FBI_CLOUD_CAPABILITY_SPREAD` | At least four distinct check-kind/action pairs across two kinds within 120 seconds. | Actor and target. Approved cloud testing can match. |
| `MICROSOFT_CLOUD_API_VERSION_RETRY` | HTTP 400 failure followed by HTTP 200 success with a changed nonblank API version within 120 seconds. | Actor, target, action, nonblank source. A legitimate integration can correct a version. |
| `RAPID_AUTH_ACCOUNT_SPREAD` | At least five distinct actor accounts with failed authentication within 300 seconds. Five exact event IDs form the cited witness. | Source IP, target, nonblank source, supplied index and sourcetype. Shared gateways and authorized tests can match. This is a local defensive hypothesis, not a Microsoft threshold or ARTEX signature. |
| `RAPID_API_SESSION_IP_SPREAD` | Within 60 seconds, at least eight distinct path-only API routes, three source IPs, and four explicit HTTP 4xx responses for one session. At most 15 exact event IDs form the cited witness. | Opt-in `api_request` from `server_session_audit`, keyed by exact target, feed, and a collector-side HMAC-SHA-256 session surrogate across IPs. The adapter must verify the original session was server-issued and IP came from a trusted edge, never an untrusted client header. Shared sessions and approved testing can match. This is an Eye-informed local hypothesis, not an ARTEX signature. |

The rapid intake accepts only normalized records eligible for one of those
five keys: a `web_request` with explicit HTTP status and nonblank source, a
failed `auth` with nonblank source, a `cloud_capability_check`, or a `cloud_api`
with HTTP 400/200, nonblank `api_version` and source. The fifth rule also
accepts `api_request` with explicit HTTP status, nonblank source/index,
source reference and SHA-256, exact sourcetype `server_session_audit`, and
`session_id` formatted as `hmac-sha256:<64 lowercase hex>`. The collector must
HMAC a verified server-issued session identifier with a domain-specific secret
held outside telemetry, this service, and the LLM. Never send a raw cookie,
bearer token, or client-asserted session ID. The model-facing lead omits even
the surrogate. An unsupported or incomplete record rejects the
**whole batch** as `invalid_event`. Collectors must filter and normalize for
Rapid Guard; the ordinary incident intake accepts a broader six-type schema.
Use stable, source-namespaced event IDs and compare accepted/duplicate counts.
Identical IDs and bytes replay idempotently; a conflicting ID rejects the
transaction. A batch contains 1–100 events over HTTPS.

On-time records update the relevant keyed window transactionally. A record
older than that key's event-time cursor is retained and sets
`status: repair_pending`; leads for pending keys are withheld from the
model read. A distinct `rapid_repair` operator role can call
`POST /v1/operator/rapid-repair` with a `limit_keys` integer from 1 to 10 to replay pending
keys and return new/retracted lead IDs. Repair is bounded by key count per
request, **not by that key's journal size**. Do not interpret a withheld lead
or `coverage_status: unknown` as absence of adversary activity.

## CyberSentinel and transport boundary

The combined HTTPS listener uses port **8443**. When configured with a
separate `--rapid-db` and distinct rapid ingest/repair token files, it adds
`POST /v1/ingest/rapid-events` for `rapid_ingest` and
`POST /v1/operator/rapid-repair` for `rapid_repair`. The model sees only
`counterchain_get_rapid_guard` on the LLM read role, also available over the
CounterChain MCP stdio server when `--rapid-db` names an existing store.
The tool accepts optional `offset` (0–1,000,000) and `limit` (1–50) and
returns a bounded, paged snapshot: early leads with cited event IDs, counts,
repair state, and capacity state. The rapid rule version is
`rapid-2026-11-30.1`. The rule-version change marks existing keys pending
repair; operators must reconcile them before interpreting a quiet snapshot.
Source record references and hashes are supplied and
unverified; `coverage_status` stays `unknown`. AI use, ARTEX use, and intent
remain unproven.

The Rapid Guard DB is separate from incident, lab, dossier, and BoundaryWatch
stores and is bound to the configured security domain. It has a 500,000
eligible-event cap and warns at 450,000. Capacity rejects the entire batch
with HTTP `507` `capacity`; approved archive/migration is required.
The read response is bounded to 900,000 bytes. The standard incident store has
its own, separate 100,000-event cap.

Rapid Guard does **not** forward events to the incident correlator. The HTTPS
rapid ingest and model read results state `case_engine_sync: not_tracked`.
An approved collector must dual-fanout from a durable source/queue to both
stores, track each checkpoint and accepted count independently, and detect
divergence. A rapid lead is not a case ID and cannot be used to approve a
CounterChain response. The model may present it as an early behavior lead and
request independent source and case-engine checks.

The reference combined HTTPS process reserves at most two concurrent
incident-ingest slots. When both are occupied, a further incident-ingest
request gets `503` `ingest_busy` without a commit. In a focused test, rapid
ingest and an LLM rapid read completed while those two slots held a slow
incident replay. This protects the ordinary hot-core scenario only. The
listener still has 32 total workers; slow TLS clients, other tool traffic, or
CPU saturation can delay all routes. A mission deployment needs independent
rapid and full-correlation processes behind a priority gateway, potentially
on distinct IP addresses using 8443, plus durable ingest queues and
authenticated feed health. That topology is **future design**, not this
combined reference process.

## Local measurements and demo

A repeatable synthetic single-target run can be invoked from the package
parent with `python3 -m counterchain.rapid_capacity_probe --events 100000`.
For the earlier `rapid-2026-11-28.2` rule version, it used 1,000 batches of
100 on one development host.
The threshold was met in batch one: that ingest produced the first lead in
**7.04 ms**; an immediate snapshot took **0.68 ms**. The 1,000 batch calls
had **5.31 ms p95**, and the whole run took **4.63 seconds**. It produced one
lead with 100 cited IDs. The earlier `.1` focused run recorded 66.66 MB of
SQLite allocated pages; that is storage allocation, not process memory.
These measure local SQLite calls with
no HTTPS, network, model, collector, real ARTEX sample, or concurrent load.
They do not give source-to-lead latency or a field SLO.

`python3 -m counterchain.reported_tempo_probe --events 2900` exercises the
fourth rule with **invented** failed sign-ins shaped by a [Microsoft incident
aggregate](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/):
2,900 failures per minute and 327 targeted accounts. The local threshold is
five distinct failed accounts in 300 seconds; Microsoft did not publish that
threshold. On this host the default synthetic run produced its first lead in
batch one: first-batch ingest took 4.85 ms, first-lead elapsed time was
7.91 ms, p95 100-event batch time was 4.85 ms, and total elapsed time was
0.135 seconds. A separate `--events 151000` run deliberately sustained the
reported *peak* for 52.07 synthetic minutes, which is **not a reported real
campaign duration**; first lead was 7.61 ms, p95 batch 4.96 ms, total ingest
6.678 seconds. The current rule emits one early lead per continuous key
episode; these results do not provide ongoing campaign-volume metrics, live
source-to-lead latency, or a real ARTEX detection rate. All records are
invented, processed in one local SQLite process without TLS or a model.

A separate exceptional repair replayed one key containing 100,001 events
after a backdated event. Its leads were withheld while pending; operator
repair took **11.47 seconds** on this host and restored one lead. The
reported 0.142 MiB Python `tracemalloc` peak excludes SQLite C allocations
and cache and is **not total service memory**. HTTPS uses a separate read-only
Rapid connection for snapshots and `/ready`; in a held-repair TLS test both
returned the committed `repair_pending` state promptly, then `current` after
repair. A long repair still limits write throughput and can cause brief
SQLite rollback-journal commit or shared-worker contention; it has no
high-availability guarantee. A mission design needs an isolated repair worker
or generation swap behind a queue and measured repair SLO. Measure repair lag and
pending-key age separately from the on-time first-lead path.

In the Desktop demo, click **Run synthetic Rapid Guard** and inspect the
**Rapid Guard** tab. The fixed ARTEX defensive twin and five added synthetic
authentication failures generate 122 records; 112 qualify for rapid intake
and 10 are excluded. The first replay accepts 112 and shows four early leads
with zero pending repair keys; a second identical replay reports 112 duplicates.
The GUI can repair its own bounded synthetic store after the version change;
operational repair remains restricted to the separate operator credential.
No offensive code, live
feed, case-engine synchronization, or response action runs.

## Production acceptance

Before a mission claim, validate approved source mappings and authentication;
separate queues and checkpoints for rapid and full correlation; producer
heartbeats, lag and dropped-batch detection; hot-key/window expiry and
late-event repair under representative skew; independent stores and
backup/restore; per-domain load and failover; and human review of cited source
records. Set budgets separately for source event → rapid accepted ingest,
rapid accepted ingest → early lead, late-event → repaired lead, full case
correlation, analyst review, approved action receipt, and verified recovery.
The observed local first-lead time is not a substitute for those measurements.
The reference emits one lead per continuous rule-key episode. After that
first lead it retains accepted events in the journal but does not update a
model-facing rolling campaign count, rate, or next-stage estimate for that
episode. A mission service needs bounded rolling counters, escalation
summaries, and held-out next-stage evaluation before promising continuous
situational awareness or prediction.

