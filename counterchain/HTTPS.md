# CounterChain HTTPS adapter

This is a local demonstration transport for one security domain. Launch one
process with separate CounterChain incident, optional Rapid Guard, lab, dossier, and
BoundaryWatch SQLite files and one distinct credential set per domain. It makes no outbound
network calls. The service binds to `127.0.0.1:8443` by default and requires a
TLS certificate and key supplied by the owner. Set `--security-domain` when
launching the service; the core binds that value to the DB and refuses a
mismatch on restart. It never comes from a request or model argument.
Run the module from its package parent with
`python -m counterchain.https_server --help`; the local demo launcher supplies
the certificate, DB, token paths, and port arguments.
An optional ARTEX Mirror lab database is selected with `--lab-db` and
`--lab-security-domain` at startup. It is a separate SQLite file with its own
domain binding; neither path nor domain can be chosen by a model request.
An optional attribution dossier is selected with `--dossier-db`; it must use
a third SQLite file and binds to the incident security domain. Its contents
are bounded forensic metadata and reviewer attestations, never raw artifacts.
An optional sibling BoundaryWatch store is selected with `--boundarywatch-db`;
it has its own SQLite file and binds to the same configured security domain.
An optional Rapid Guard store is selected with `--rapid-db`; it must be a
different private SQLite file in the incident security domain, with distinct
rapid ingest and repair token files. This **one HTTPS 8443
process** lists twenty-two `counterchain_*` and, when configured, six
`boundarywatch_*` read tools. `counterchain_get_field_parity` is unavailable
until an operator pins a validated report with paired `--field-report` and
`--field-report-sha256` startup flags. The model cannot select a capture path
or trigger replay. The CounterChain and BoundaryWatch MCP
servers remain separate read-only stdio processes. Standalone BoundaryWatch
HTTPS also defaults to 8443; it and the combined listener are mutually
exclusive on the same host/address.

For an airgapped pilot, [OPERATOR_DEPLOYMENT.md](OPERATOR_DEPLOYMENT.md)
provides a strict private path-only configuration, explicit empty-store
initialization, release-integrity preflight, and read-only TLS/MCP smoke
checks. Its loopback HTTPS smoke bypasses host proxy variables while still
verifying the configured CA. The Desktop launch script remains a synthetic
training path.

## Credentials

The four base bearer tokens, plus rapid-ingest and rapid-repair tokens when a
Rapid Guard DB is configured, a lab-ingest token when a lab DB is
configured, two dossier tokens when a dossier DB is configured, and separate
BoundaryWatch policy/sensor (and optional demo) ingest tokens, are
independent, at least 32 characters long, and read
from private files (mode `600` or `400`). Token parents must be service-owned
mode `0700`; token files must be service-owned regular files with 32–512
printable ASCII characters and at most 1,024 raw bytes. Symlinks and special
files are rejected. The TLS private-key parent must also be service-owned
mode `0700`, with a service-owned mode `0600`/`0400` key; the certificate and
its parent may be root- or service-owned but cannot be group/world writable.
TLS files must be nonempty and at most 1 MiB. OpenSSL still loads them by
path after preflight, so keep the service account and parent directories
trusted. Run `python generate_demo_tokens.py`
to create unique local demo files without printing their values. A deployed
service should use credentials from the internal secret manager and an internal
PKI certificate. All tool responses may contain sensitive event identifiers.
Incident, Rapid Guard, lab, dossier, and BoundaryWatch SQLite files must have a private parent directory
(mode `0700`) and regular DB file (mode `0600`); broader permissions or symlinks
fail startup. Secure any existing demo `data/` directory and DB files before
restarting. The incident store also detects a live DB path swap. For a new
custom path, create its parent privately before launching the service.

| Role | Authorized endpoint |
| --- | --- |
| `ingest` | `POST /v1/ingest/events`, `POST /v1/ingest/heartbeats` |
| `rapid_ingest` | Optional `POST /v1/ingest/rapid-events` only |
| `rapid_repair` | Optional `POST /v1/operator/rapid-repair` only |
| `lab_ingest` | Optional `POST /v1/ingest/lab-runs` only |
| `dossier_ingest` | Optional `POST /v1/ingest/attribution-observations` only |
| `dossier_reviewer` | Optional `POST /v1/operator/attribution-reviews` only |
| `boundarywatch_policy_ingest` | Optional `POST /v1/ingest/boundarywatch-policy-snapshots` only |
| `boundarywatch_sensor_ingest` | Optional `POST /v1/ingest/boundarywatch-sensor-snapshots` only |
| `boundarywatch_demo_ingest` | Optional `POST /v1/ingest/boundarywatch-demo-snapshots` only |
| `llm` | `GET /v1/tools/list`, `POST /v1/tools/call` |
| `approver` | `POST /v1/operator/expected-feeds`, `POST /v1/operator/response-decisions` |
| `verifier` | `POST /v1/operator/recovery-checks` |

`GET /health` reports process liveness. `GET /ready` checks that the incident
store and every configured Rapid Guard, lab, dossier, and BoundaryWatch store
respond; required-store failure returns 503. Its `components` report
`casebook`, `training_pack`, `public_iocs`, `bitrise_v16_indicators`, and
`artex_research_catalog` as `available` or `unavailable`
without changing the core-ready HTTP 200 status. A failed optional asset's
own read tool returns 503 and no asset data. Readiness does not establish feed
health or completeness. All POST requests require
`Content-Type: application/json` and `Authorization: Bearer <role token>`.

## Requests

`POST /v1/ingest/events` accepts `{"events":[<normalized event>,...]}` with
1–100 events and a 1 MiB body limit. Event IDs must be globally unique within
the DB; producers should prefix them with their source. The core validates and
deduplicates events, then updates incidents. No request can choose a file path,
tenant, SPL, SQL, or detection rule.

The optional `POST /v1/ingest/rapid-events` has the same 1–100 event/body
limits but a narrower event contract: web requests need explicit HTTP status
and nonblank source; failed authentication with nonblank source and cloud
capability checks qualify; cloud API records need
HTTP 400/200, nonblank API version, and nonblank source. An unsupported or
incomplete record rejects the whole batch as `invalid_event`. Rapid Guard
stores these in a separate 500,000-event journal and returns accepted,
duplicate, late-event, new-lead, and pending-repair counts plus
`case_engine_sync: not_tracked`. It does **not** forward to the incident DB;
collectors must filter, dual-fanout, and track acceptance separately. A late
record withholds that key's leads until `rapid_repair` calls
`POST /v1/operator/rapid-repair` with `{"limit_keys":1}` through `10`.
Repair may return new and retracted lead IDs. A held-repair TLS test kept the
read-only snapshot and `/ready` responsive with committed `repair_pending`
state; long repair still limits writes and may briefly contend at SQLite
commit. See [RAPID_GUARD.md](RAPID_GUARD.md).

For an offline collector, `python3 -m counterchain.signed_feed_batch` can
authenticate a strict 1–100-event JSON batch against a private per-feed
HMAC key and fixed domain/feed/source/index/sourcetype/mapping policy before
opening the DB. It is an operator CLI, **not** a model or HTTPS endpoint.
The HMAC binds the submitted JSON; it does not authenticate the underlying
Splunk/cloud records or prove collection completeness. Likewise,
`artex_source_vault.py` and its bounded SCA review are offline operator tools,
never HTTPS or MCP source-code access routes.

Optional normalized fields include `user_agent` on web/API requests,
`api_version` on cloud API events, and integer `http_status` (100–599) on
web/API/cloud requests. A supplied HTTP status must agree with a supplied
success/failure outcome. The Microsoft-informed
`MICROSOFT_CLOUD_API_VERSION_RETRY` rule requires explicit cloud HTTP 400 and
200 outcomes, different nonblank versions, and the same actor, target, action,
and source within 120 seconds. It is a medium-priority lead, not proof of AI,
ARTEX, or malicious intent; source adapters must give target/action stable,
specific meanings. `user_agent` and all other log fields are untrusted data.
The Microsoft-informed `MSFT_WEB_PATH_4XX_BURST` hunt requires 100 distinct
paths and 50 explicit HTTP 4xx responses in one inclusive 60-second window
for the same source IP, target, nonblank source, supplied index, and supplied
sourcetype. Query/fragment variation does not increase the distinct-path
count. An authorized scanner can match. The approved adapter must make
`source` identify one feed; index and sourcetype further partition records
but cannot authenticate a source. Reusing the same tuple across independent
feeds can create a false count. These web records need trusted mapping; the rule
does not establish tool identity or compromise.

`POST /v1/tools/call` accepts `{ "name": "counterchain_list_incidents",
"arguments": {"offset":0,"limit":50} }`. Allowed names are
`counterchain_list_incidents`, `counterchain_get_incident`,
`counterchain_get_case_brief`, `counterchain_get_expert_assessment`,
`counterchain_get_evidence`, `counterchain_get_coverage`,
`counterchain_get_rapid_guard`, `counterchain_get_field_parity`,
`counterchain_get_real_incident_casebook`, `counterchain_get_training_pack`,
`counterchain_get_public_iocs`, `counterchain_get_bitrise_v16_indicators`,
`counterchain_get_artex_research_catalog`,
`counterchain_get_behavior_forecast`, `counterchain_get_intent_artifact_trace`,
`counterchain_get_defense_playbook`, `counterchain_get_artex_profile`,
`counterchain_get_artex_source_inventory`,
`counterchain_get_ai_adversary_assessment`,
`counterchain_get_attribution_dossier`, `counterchain_list_lab_runs`, and
`counterchain_get_lab_run`. The playbook is a
local, versioned ARTEX defender kill-chain guide; the profile is a static
defensive behavior reference. Both take no arguments and execute no actions.
The assessment requires `{"incident_id":"..."}` and returns bounded,
case-local cited signals, benign alternatives, coverage gaps, and explicit
unproven AI/ARTEX attribution. It does not query new sources, join separate
cases, or authorize a response. The same assessment is included in
`counterchain_get_incident`.
The expert tool also requires `{"incident_id":"..."}`. It returns a bounded
case-local set of deterministic inference cards linked to cited findings,
source-basis categories, competing authorized explanations, and verification
questions. It does not execute ARTEX, certify source provenance, or infer that
an AI operator caused the activity.
The field-parity tool takes no arguments. Without an operator-pinned report,
it returns `unavailable`. With one, it rechecks the private report's digest
and domain on every call and returns a bounded aggregate: capture provenance
claim, local replay metrics, misses, and `real_artex_parity_status`.
It returns no raw telemetry, label membership, file path, or operator action.
Its report cannot establish real ARTEX parity from an unverified capture.
`counterchain_get_real_incident_casebook` takes an optional fixed `case_id`:
`divd_2026`, `bitrise_2026`, `previdian_monai_2026`, or
`eye_security_2026`. Without an ID it returns the case index. The tool reads
only its packaged, digest-pinned research asset; it accepts no URL or path,
returns no raw event stream, and cannot establish ARTEX field parity.
`counterchain_get_training_pack` takes an optional fixed `exercise_id` and
returns the synthetic CITADEL exercise index or one digest-pinned exercise.
It accepts no path or prompt, writes no training result, and neither
fine-tunes model weights nor supplies real ARTEX ground truth.
`counterchain_get_public_iocs` lists at most 25 rows at a time or reads one
fixed `bitrise-NNN` indicator. It rechecks the packaged Bitrise TLP:CLEAR CSV
digest and schema on each read. These published indicators are research leads,
not raw incident logs, an automatic block list, or ARTEX attribution from a
match. The model cannot supply a URL, file path, SPL query, or new indicator.
`counterchain_get_bitrise_v16_indicators` separately lists at most 25 of the
77 pinned detailed-report rows per page or reads one `bitrise-v16-NNN` ID.
It does not run patterns or expand the preliminary v1.0 automatic overlap.
`counterchain_get_artex_research_catalog` lists at most 14 digest-pinned
source descriptions per page or one fixed `source_id`, with provenance,
evidence plane, and raw-export limits. Neither tool fetches a URL, returns
raw attack traces, or authorizes a response.
`counterchain_get_behavior_forecast` requires `{"incident_id":"..."}` and
returns cited next-observable-stage watches or an explicit abstention.
Numeric conditional shares require 20 prior distinct-entity observed
later-stage transitions; they are not an ARTEX probability, ETA, or a
time-horizon forecast. `counterchain_get_intent_artifact_trace` also requires
one `incident_id`; it reviews contextual `i<N>` markers only in cited case
fields, with source-supplied provenance and ambiguity. It does not establish
framework identity or join cases.
With `--boundarywatch-db`, the same LLM token can also call the six
`boundarywatch_*` read tools and `GET /v1/tools/list` returns **28 tools**.
Their bounded posture, finding, coverage, and snapshot reads use the
BoundaryWatch store; they do not merge cases with CounterChain. The three
BoundaryWatch snapshot ingest routes accept `{"manifest":{...},"records":[...]}`
under their respective policy, sensor, or demo credentials. Policy and sensor
tokens are required when `--boundarywatch-db` is set; the demo token is
optional. Those roles cannot use incident, lab, dossier, or operator routes.
The dossier tool requires `{"incident_id":"..."}` and checks that the case
exists in the same security domain. Without `--dossier-db` it returns
`unavailable`. It returns metadata, review decisions, cited evidence IDs,
and separate AI-use, original-ARTEX, BaaRai-fork, and malicious-intent
statuses. Published headers and names remain context only. Even an accepted
pair yields a **reviewer-attested** claim; the server does not verify raw
records, signatures, or authorization. Original ARTEX and malicious intent
remain `unproven` in this implementation.
The reference HTTPS adapter binds one fixed collector identity and one fixed
reviewer identity to those roles. It cannot represent two independent
reviewers through this transport; mission use needs an organization identity
gateway or separately reviewed multi-identity adapter without weakening
the dossier's independent-evidence checks.
The source-inventory tool requires an optional startup configuration:
repeat `--artex-source-vault SOURCE_ID PATH MANIFEST_SHA256` up to eight
times. The digest must come from an independently retained trusted record;
startup verifies the private vault and domain. Empty arguments list fixed
source IDs, and `{"source_id":"..."}` returns a cached metadata/SCA summary
only, without source bytes, paths, or URLs. The model cannot select a vault
path or trigger rehashing. Operator reverify/restart is required after a
source change; the inventory does not authenticate supplier identity or
certify a release safe. Without configured vaults the tool returns
`unavailable`.
Evidence lookups
require `incident_id` and are limited to IDs cited by an active finding of
that incident. Pagination and evidence IDs are bounded. A large incident view
is trimmed to at most 900,000 serialized bytes; `timeline_truncated` and
`findings_truncated` identify omitted material, which an analyst can retrieve
by cited ID where available. The response is
`{"result": ...}`. This endpoint has no write tool.

With `--lab-db` configured, also supply `--lab-ingest-token-file` containing a
distinct credential. `POST /v1/ingest/lab-runs` accepts exactly
`{"manifest":{...},"observations":[...]}` from this lab-ingest credential. The
body is limited to 1 MiB and 0–256 observation objects. The canonical
observation capture is capped at 900,000 bytes and its stored read result at
950,000 bytes, leaving room under the 1 MiB HTTPS response limit. `LabStore` checks the
manifest, observation schema, capture digest, run identity, and lab domain.
The LLM may list lab runs with `counterchain_list_lab_runs` (`offset` and
`limit`) and fetch one with `counterchain_get_lab_run` (`run_id`). These tools
return `unavailable` if no lab DB is configured. The static ARTEX profile is
available with or without a lab DB. Lab observations are supplied synthetic or
lab-sensor records with unverified collector and authorization claims; they do
not establish a real ARTEX intrusion or production incident.
The incident-ingest credential cannot submit lab runs, and the lab-ingest
credential cannot submit incident events or feed heartbeats. Keep lab
credentials and storage separate from production incident feeds;
ingesting lab runs cannot write to the CounterChain incident DB.

CounterChain MCP exposes its twenty-two read tools. Its optional `--lab-db` must refer to an
existing lab DB and opens it read-only. Its optional `--dossier-db` also
requires an existing file and opens it read-only under the incident domain.
A separate BoundaryWatch MCP process exposes its six reads. Neither MCP
process has an ingest/review method.

With `--dossier-db`, also supply distinct
`--dossier-ingest-token-file` and `--dossier-reviewer-token-file` credentials.
`POST /v1/ingest/attribution-observations` accepts exactly
`{"record":{...}}` under the dossier-ingest role. A record has exactly
`evidence_id`, `case_id`, `observed_at`, `collected_at`, `artifact_kind`,
`claimed_family`, `source_system_id`, `source_record_id`,
`source_record_sha256`, `custody_ref`, `artifact_sha256`, and `run_id`.
The last two are `null` except for endpoint/build digests and agent/model
run IDs respectively. Allowed kinds are `http_header`, `filesystem_marker`,
`account_marker`, `vendor_detection`, `version_tag`, `endpoint_artifact`,
`build_attestation`, `agent_run_log`, and `model_api_audit`; family claims
are `original_artex`, `baarai_fork`, `other_ai_tool`, or `unknown`. No artifact
body, URL, command, or free-form narrative is accepted. The request case
must already exist in the incident DB and have the same security domain.

`POST /v1/operator/attribution-reviews` accepts exactly
`{"incident_id":"...","evidence_id":"...","decision":"accept",
"checks":["record_hash_matched","custody_checked"],"review_ref":"..."}`
under the dossier-reviewer role. Valid decisions are `accept` or `reject`;
the service checks the evidence belongs to the named existing case and
records server time. For an accepted build attestation, reviewer checks also
need `supplier_attestation_verified`. Check names and references are
reviewer attestations; the service does not perform those validations.
`--dossier-collector-id` and `--dossier-reviewer-id` bind separate static
demo identities at startup. A production gateway must bind actual distinct
collector and reviewer identities per request; a single static pair cannot
meet the store's independent two-source/two-reviewer attribution gate.

`POST /v1/operator/expected-feeds` replaces a reviewed manifest of 1–50
expected feeds. Each entry has `feed_id`, `source_name`, `event_type`, and
`expected_interval_seconds`. `POST /v1/ingest/heartbeats` records `feed_id`
and `observed_at`; the ingest identity comes from `--ingest-id` at startup.
The read-only coverage tool distinguishes observed, stale, and unknown feeds;
event counts alone do not establish completeness. A production gateway should
bind each ingest credential to its permitted feed IDs. This demo lets the
approver credential replace the feed manifest; production should assign that
operation to a separate configuration identity with change review.

`POST /v1/operator/response-decisions` accepts `incident_id`, `card_id`,
`decision` (`approve` or `reject`), optional `note`, and the required
`expected_proposal_revision` and `expected_idempotency_key` copied from the
response card returned by `counterchain_get_incident`. A changed or expired
proposal returns HTTP 409; the operator must reload and review the current
card. The service records the decision but never runs the playbook.
`POST /v1/operator/recovery-checks`
accepts `incident_id`, `check_id`, `passed`, `evidence_ref`, and `observed_at`.
The two operator IDs are supplied at server startup, not by the request body,
and must differ. The terminal state is `recovery_attested`: it records
operator-supplied evidence references and does not independently prove full
recovery.

## Deployment boundary

The adapter is one bounded-thread process with at most 32 simultaneous
connections, a five-second TLS handshake timeout, and a 15-second socket I/O
timeout. A silent raw TCP client no longer blocks `/ready`, but 32 slow clients
can still exhaust the worker slots. Incident ingest has two nonblocking
concurrent slots; another incident batch receives `503` `ingest_busy` without
a commit. In a focused test, a Rapid Guard read and ingest completed while
two incident ingests were held by slow core replay. This is not a guarantee
against slow TLS clients, CPU saturation, or a long Rapid repair. When all
worker slots are full, at most four separate TLS
responders have one second after TLS handshake to drain at most 8 KiB of
request headers and 1 MiB of body, then return
HTTP `503` JSON `overloaded` with `Retry-After: 1` to fast GET or POST clients.
Further, silent, malformed, or slow overload clients may be closed without an
HTTP response. The listener keeps an internal saturating rejection count and
logs cumulative counts at powers of two; it exposes no public counter endpoint,
has no durable queue, and does not acknowledge an unaccepted event batch.
Clients need bounded retry/backoff, stable event IDs, and accepted-count checks.
The separate 100,000-event SQLite hard cap returns `507` `capacity` for an
ingest batch, which rolls back and requires approved retention or migration.
Place the listener behind an internal gateway that
enforces connection and rate limits, request timeouts, and audit logging
before binding it to a network interface. This adapter supplies neither high
availability nor full denial-of-service protection. Its static
`--approver-id`, `--verifier-id`, and the dossier collector/reviewer IDs are
suitable only for a demo: an
operational approval trail needs each person's authenticated identity from
SSO or mutual TLS, bound to the request by the gateway. Keep MCP limited to
read-only tools. Use a restricted internal network and internal PKI; do not use
a self-signed demo certificate for deployment. Response execution belongs in a
separate approved SOAR process.

The demo launcher places its SQLite files and TLS material under the package's
`data/` directory. Use only synthetic records there. For mission data, configure
service-owned private storage outside the Desktop/package tree, restrictive
ownership and ACLs, encrypted backups, audited retention, and an internal
secret manager. The package hash manifest excludes mutable databases and
credentials, including optional private source vaults under `data/artex_sources/`;
it cannot prove those files have not been changed. The optionally distributed
inert source archives are separate static research inputs in their own sibling
package; the main program contains none of those files, and
the HTTPS process never imports or executes them.
