# BoundaryWatch HTTPS and MCP contract

BoundaryWatch is a passive, local AI-stack posture service. It accepts
operator-approved inventory and observed exports. It never probes an asset,
calls a source API, launches a ScopeSentry task, runs an AI-Infra-Guard scan,
or changes connector permissions. The standalone reference adapter binds to
`127.0.0.1:8443` with TLS and serves one security domain per process and DB.
In the primary combined package, the CounterChain HTTPS process mounts a
separate BoundaryWatch DB on the same external 8443 listener and serves six
namespaced `boundarywatch_*` reads beside CounterChain reads. Run the
combined or standalone listener on one host/address, never both at once.
BoundaryWatch MCP stdio remains a separate process exposing the six reads
and opening an existing DB read-only.

## Identity boundaries

Four distinct bearer tokens are read from private files at startup; token
values are never accepted from a record or model tool argument. Each file
must have mode 600 or 400. The `--db` and `--security-domain` startup
arguments bind storage and tenancy below every route.

In the combined process, the CounterChain LLM read token is used for all
model reads; BoundaryWatch policy, sensor, and optional demo ingest have
separate tokens from CounterChain's incident, lab, dossier, and operator
roles. `--boundarywatch-db` binds its file to the same configured security
domain as the CounterChain incident file.

| Role | Endpoint | Core authority |
| --- | --- | --- |
| `policy_ingest` | `POST /v1/ingest/policy-snapshots` | `policy`, only `approved_inventory` |
| `sensor_ingest` | `POST /v1/ingest/sensor-snapshots` | `sensor`, only `observed_export` |
| `demo_ingest` | `POST /v1/ingest/demo-snapshots` | `demo`, only synthetic kinds |
| `llm` | `GET /v1/tools/list`, `POST /v1/tools/call` | Six bounded reads only |

The route determines authority; the JSON body cannot choose it. Tokens are
pairwise distinct. A production gateway should bind ingest identity to
approved source IDs and domain, enforce connection/rate limits, and audit
access. The standalone Python server handles requests serially; the primary
combined CounterChain listener has a 32-connection worker cap, five-second
TLS handshake timeout, and 15-second socket I/O timeout. A silent raw TCP
client no longer blocks combined `/ready`, though 32 slow clients can exhaust
its slots. Both transport modes and static demo tokens are reference
components, not high availability or full denial-of-service protection.
Binding off loopback requires an explicit
`--allow-nonloopback` flag and an approved internal gateway/PKI boundary.
`GET /health` reports liveness. Standalone `GET /ready` checks its DB; the
combined `/ready` checks every configured incident, lab, dossier, and
BoundaryWatch store. Readiness does not prove feed completeness.

## Snapshot ingestion

All three ingest routes accept exactly
`{"manifest":{...},"records":[...]}` with a 1 MiB body cap and 0–256
records. Core checks strict manifest and record fields, allowed source kind,
the role-to-source-kind mapping, scope, time, IDs, per-record SHA-256 format,
and canonical capture-digest consistency. Ingest is transactional and
idempotent for an identical snapshot. The supplied digests and authorization
reference are metadata, not proof of collector identity or source integrity.
The runtime does not fetch a referenced record.

Operational inventory and sensor exports stay in the `operational` lane.
Synthetic inventory/observations stay in the `synthetic` lane. A synthetic
finding cannot become an operational finding by a model request. See
`README.md` for record types and sample import.

## Model read tools

| Tool | Arguments |
| --- | --- |
| `boundarywatch_list_findings` | optional `lane`, `offset`, `limit` |
| `boundarywatch_get_finding` | required `finding_id` |
| `boundarywatch_get_posture` | optional `lane` |
| `boundarywatch_get_coverage` | optional `lane` |
| `boundarywatch_list_snapshots` | optional `lane`, `offset`, `limit` |
| `boundarywatch_get_snapshot` | required `snapshot_id` |

`lane` is `operational` by default and may be `synthetic` for an
explicit training read. Pages are bounded to 100. The model cannot select a
file path, domain, endpoint to scan, rule, query, or write operation.
`POST /v1/tools/call` takes exactly
`{"name":"boundarywatch_get_posture","arguments":{}}`; all responses use
`{"result":...}`. Requests use strict UTF-8 JSON; unknown and duplicate
JSON keys are rejected. Responses have a 1 MiB cap. The core rejects a
snapshot whose future read response would exceed 900,000 bytes.

The MCP process uses newline-delimited JSON-RPC over stdio, lists the same
six read tools, and has no ingest method. It opens the existing DB with
SQLite read-only/query-only mode. Model input never selects an arbitrary
Python function.

On the combined CounterChain HTTPS listener, the six read names and
arguments are unchanged. The ingest paths are instead
`POST /v1/ingest/boundarywatch-policy-snapshots`,
`POST /v1/ingest/boundarywatch-sensor-snapshots`, and optionally
`POST /v1/ingest/boundarywatch-demo-snapshots`; each requires its own role
token. They accept the same strict `{"manifest":{...},"records":[...]}`
body and keep policy, sensor, and synthetic demo authorities separate.

## Local demo

For the primary combined package, run `counterchain/setup_demo_tls.sh` once
and then `counterchain/run_https_demo.sh`; the 8443 process mounts the sibling
`boundarywatch/data/demo.sqlite` store. For legacy standalone use, run
`boundarywatch/setup_demo_tls.sh` once and then
`boundarywatch/run_https_demo.sh` instead. The standalone setup
script creates four private random demo tokens and a seven-day self-signed localhost certificate
with local OpenSSL. This certificate is for testing only. Run
`boundarywatch/run_mcp_demo.sh` after the GUI has created its local DB.
No public network or package registry is required at runtime.

For mission deployment, use internal PKI, authenticated source adapters,
protected raw-evidence retention, a durable event/snapshot store, per-person
authorization, request limits, and domain-specific credentials. Findings
remain review leads; an observed listener or MCP tool record does not prove
compromise or an AI adversary.
