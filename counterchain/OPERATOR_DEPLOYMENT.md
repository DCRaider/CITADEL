# CounterChain operator deployment and release gates

This runbook covers the offline combined package: one CounterChain HTTPS
listener on loopback port **8443**, optional BoundaryWatch reads on that port,
and separate read-only MCP stdio processes. The operator CLI checks the exact
tool inventory at runtime. It is never a model tool, imports no ARTEX executor,
and makes no package download.

## Airgapped pilot sequence

1. **Freeze and verify the bundle.** Obtain the release SHA256SUMS digest
   through a trusted channel outside the bundle. Verify the package with an
   independently trusted verifier **before executing its Python**. The shipped
   verifier is a post-install tamper check, because a tampered bundle could
   change its own verifier. The Desktop installer checks staged bytes using
   trusted workspace code. Run the release_inventory module from the combined
   package parent with --manifest-sha256 DIGEST to get exact file, byte, MB,
   and MiB counts. The optional ARTEX static-source archive has a separate
   digest and is not included in this main program inventory. Mutable data is
   excluded and is not scanned by default; an explicit, entry-capped
   --include-mutable scan reports it separately when needed.
2. **Provision the service account.** Use service-owned private (0700)
   configuration, database, and secret directories. Use an internal PKI
   certificate/key, a trusted CA file, and distinct 32–512-character role
   tokens in private regular files. Copy operator_config.example.json to
   a service-owned 0600 JSON file in its private parent, then replace every
   absolute placeholder path and identity. The config contains paths to
   secrets, never token values. The listener must bind an IP loopback address
   on 8443; use an approved gateway for remote CyberSentinel access.
3. **Declare exact scope.** Set one non-demo security domain; use separate
   incident, Rapid Guard, lab, dossier, and BoundaryWatch databases and a distinct lab
   domain when all stores are enabled. Set a store path to null and remove
   its associated optional roles to omit it. Configuring `rapid_db` requires
   distinct `rapid_ingest` and `rapid_repair` token files. Rapid Guard accepts
   only eligible web, identity, or cloud records, has a separate 500,000-event cap, and does
   not forward to the incident store. Provision dual-fanout and independent
   acceptance/checkpoints for both before a live feed. List each intended ARTEX source
   vault by fixed ID, private path, and independently retained manifest digest.
   A listed but absent source vault fails preflight. Vaults remain inert and
   model reads expose cached metadata only.
4. **Initialize new stores once.** After creating private parent directories,
   invoke the operator_deploy module with init-stores, --config PATH, and
   --manifest-sha256 DIGEST. This explicitly creates only absent, empty
   domain-bound SQLite files and refuses to edit existing stores. If it fails
   after creating a subset, inspect and reconcile those files before retrying.
   It does not fetch data or probe targets.
5. **Preflight and start.** Run preflight, then mcp-smoke. Preflight checks the
   package digest, private credentials, TLS key/certificate pair and CA,
   existing domain-bound stores, and every listed source vault without
   network requests. MCP smoke briefly starts the read-only stdio processes,
   checks exact tool names, and verifies CounterChain model-use metadata and
   source-data notice. Start under the service manager; it preflights again
   and execs the existing HTTPS server without a shell.
6. **Smoke and observe.** HTTPS smoke verifies the configured CA, bypasses
   host proxy variables for loopback, and reads /health, /ready, /v1/tools/list,
   the static ARTEX defensive profile, and configured source IDs. It sends
   zero write requests, checks list/result model-use policy, and never prints
   bearer tokens. Then independently check feed freshness, source retrieval,
   change windows, backups, and source evidence. Green readiness proves required
   store reachability, not collector health. Inspect `/ready.components` for
   separately reported casebook, training-pack, preliminary and detailed
   Bitrise-IOC, and research-catalog integrity;
   an unavailable optional asset keeps the core ready but its read tool fails
   closed with 503. When Rapid Guard is configured, smoke
   checks its read-only status and pending-repair count, not just `/ready`.

The reference HTTPS listener admits at most 32 active connections. When its
worker slots are full, up to four short-lived TLS responders can return HTTP
`503` with `Retry-After: 1` to clients that complete a prompt handshake.
Extra or silent overload connections may close without an HTTP response;
there is no durable queue. The service counts rejected connections and logs
the cumulative count at powers of two to bound log volume. Collectors must
use bounded retry/backoff, stable event IDs, and accepted-count checks; an
attempted send is not proof of ingestion. Monitor rejection logs and case
coverage separately from `/ready`.
The independent 100,000-event SQLite cap returns HTTP `507` with `capacity`
on event ingest; that batch rolls back. It requires an approved archive or
migration, not a short retry against the same full store. Coverage warns at
90,000 retained events.
Normal ingestion recomputes full history only for targets touched by a new
batch. On this host, a synthetic 10,000-event cloud burst fetched 10,000
detector rows across 1,000 targets, but 505,000 rows for one hot target.
Normal coverage uses transactionally cached counts; a one-time rebuild still
scans the store. These offline timings and counts do not establish field
throughput or a hot-target latency budget. Keep the ingest `reconciliation`
diagnostic and coverage state in pilot telemetry, and test target skew before
setting a feed rate. See [CAPACITY_SCALE_REVIEW.md](CAPACITY_SCALE_REVIEW.md).
Rapid Guard adds a separate keyed early-lead lane on this same 8443 listener.
Incident ingest is limited to two concurrent slots; an additional batch
receives `503` `ingest_busy` without a commit. A focused test kept Rapid
ingest and a model read responsive during two slow incident ingests. This
does not guarantee availability under 32 slow TLS clients, CPU saturation,
or repair contention. The rapid read reports `coverage_status: unknown`,
`case_engine_sync: not_tracked`, capacity, and `repair_pending` state. A late
key's leads are withheld until an operator uses the separate `rapid_repair`
route. A held-repair TLS test kept committed pending-state reads responsive,
but a 100,001-event key repair took 11.47 seconds on this host and can limit
write throughput or briefly contend at SQLite commit. Monitor pending-key
age and repair backlog separately. A mission tier needs separate prioritized
rapid and full-correlation processes, durable dual-fanout, and tested SLOs;
see [RAPID_GUARD.md](RAPID_GUARD.md).
The new multi-IP session rule requires the collector to verify a server-issued
session and trusted-edge source IP, then emit only a domain-specific HMAC
surrogate. Keep the key out of telemetry, CounterChain, and the LLM; raw
session IDs are rejected by Rapid intake.
Record separate timing for source-to-rapid-ingest, rapid-ingest-to-early-lead,
late-event-to-repaired-lead, source-to-incident-ingest, incident-ingest-to-cited
case, lead-to-human review, approved handoff-to-external action, and
action-to-recovery evidence. The local service records a
human handoff and has no response executor or automatic containment. A
mission service needs measured budgets and independent receipts for each
later stage.

For a real ARTEX parity study, keep the capture outside the Desktop demo
data tree in approved private storage. Require an independently retained
manifest digest, exact normalized JSONL hash/count, source-record pointers,
separate episode labels, authorization/incident collection reference, and a
reviewable basis for the claimed ARTEX lineage. Run the offline field-trace
validator and parity evaluator against temporary stores. The resulting
report may be operator-pinned for a bounded model read; the model must not
choose a capture path, run the evaluator, or see raw records. A digest-pinned
capture is still an operator claim. No verified ARTEX capture is bundled, so
real field parity remains unmeasured. See [FIELD_PARITY.md](FIELD_PARITY.md)
for the intake, clock, controls, and acceptance requirements.
Set `TMPDIR` to approved private encrypted local scratch for a real offline
run. The evaluator's unlinked temporary spool can hold up to 768 MiB of
normalized sensitive telemetry, and Rapid Guard creates a separate SQLite
store during replay. Budget disk for both, restrict local access, and verify
cleanup after the run; an unlinked temporary file is not encryption.

Commands from the combined package parent (use the current external digest):

    PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.operator_deploy init-stores --config /private/operator.json --manifest-sha256 DIGEST
    PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.operator_deploy preflight --config /private/operator.json --manifest-sha256 DIGEST
    PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.operator_deploy mcp-smoke --config /private/operator.json --manifest-sha256 DIGEST
    PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.operator_deploy start --config /private/operator.json --manifest-sha256 DIGEST
    PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.operator_deploy smoke --config /private/operator.json --manifest-sha256 DIGEST
    PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.release_inventory --manifest-sha256 DIGEST

The Desktop demo has a shorter path: run counterchain/setup_demo_tls.sh, then
counterchain/run_https_demo.sh from the combined package. It uses self-signed,
seven-day local credentials and synthetic local-demo stores. Its launcher
mounts each optional source vault only when the directory exists; this is for
training. The operator config makes every intended source ID mandatory.
The GUI and defensive twin remain synthetic and have no ARTEX runtime or
target access.

## Rollback and recovery

Stop HTTPS, MCP, GUI, and ingest writers before a Desktop upgrade or rollback.
The Desktop installer copies SQLite, WAL, and secret files; a live writer could
produce an inconsistent snapshot. Use the approved SQLite backup/restore
process and protected backups for mission stores. A successful Desktop upgrade
keeps a private hidden previous package and prior launcher sidecar. Restore
requires the previous independently retained manifest digest and checks
package and launcher bytes before swapping. It preserves the displaced
current package as another backup. Test the restored DB and source evidence
in isolation before serving it; an older schema may reject newer records.

Run these from the **trusted workspace source**, not from a package being
replaced. Save both the printed hidden backup path and the old external digest:

    PYTHONDONTWRITEBYTECODE=1 python3 install_desktop_release.py --desktop /path/to/Desktop --manifest-sha256 NEW_DIGEST
    PYTHONDONTWRITEBYTECODE=1 python3 restore_desktop_release.py --desktop /path/to/Desktop --backup /path/to/Desktop/.previous-CyberSentinel-CounterChain-BACKUP_ID --manifest-sha256 OLD_DIGEST

The restore helper can also reverse a rollback using its retained
.pre-rollback-CyberSentinel-CounterChain-* backup and that package's
independent digest. Backups created before launcher sidecars existed cannot
be restored by this helper; an operator must reconstruct and verify the
matching launchers separately before any manual recovery.

The demo installer and restore helper are recoverable single-host operations,
not crash-atomic transactions across code, launchers, and databases. A
production fleet needs immutable releases, signed artifacts, an approved
migration and rollback plan, health-gated rollout, and durable data outside
the application bundle.

## SDLC acceptance matrix

| Stage | Current evidence | Airgapped pilot gate | Additional mission production gate |
| --- | --- | --- | --- |
| Requirements and design | Versioned event schema, behavior rules, bounded expert inference, model-use contract, defender playbook, domain boundaries, cited evidence | CyberSentinel owners approve exact feed mappings, expert source-knowledge claims, rule semantics, tool arguments, and operator authority | Threat model and architecture review for every enclave and pipeline |
| Source provenance | Historical and BaaRai source snapshots copied file by file; all 600 and 1,014 pinned Git blobs/tree IDs checked; offline verifier included | Keep source inert; retain expected hashes and internal release record | Supplier identity, complete dependencies, built-output attestation, legal review, independent malware review before offensive source execution in a separate approved lab |
| Security review | Private DB/token admission, bounded I/O, role separation, metadata-only source view, no model write tool, static SCA | Review authorization and prompt-injection boundaries under MODEL_TOOL_CONTRACT.md; resolve high-severity findings | Identity gateway, multi-identity audit, managed secrets, gateway limits, penetration test, offline advisory data, independent approval |
| Unit and behavior tests | Unit/integration suite, expert citation and truncation controls, synthetic adversary and benign controls, GUI twin, HTTPS roles, MCP protocol | All tests, evaluator, preflight, and transport smoke pass on the target image with expected proxy bypass | Calibrated field precision/recall, feed loss/replay tests, load/soak, and failover |
| Reproducible release | SHA-256 allowlist and external digest; exact release inventory; staged Desktop installer | Verify bytes before code execution, exercise restore with prior digest, record size and test evidence | Signed build provenance, SBOM, artifact repository, immutable promotion, fleet rollback |
| Pilot operations | Loopback HTTPS 8443, distinct role tokens including rapid ingest/repair, two incident-ingest slots, 32 bounded workers, four bounded overload responders, five-second TLS handshake and 15-second I/O limits | Approved test feed, internal gateway, retry/backoff and rejection monitoring, separate rapid/incident accepted counts and checkpoints, pending-repair age, source heartbeat and coverage checks, protected backup drill | Prioritized separate rapid/full processes, durable dual-fanout and backpressure, tenant isolation, enterprise telemetry, RTO/RPO and mission acceptance |

Thirty-two slow clients can still exhaust the reference HTTPS worker slots;
the bounded `503` path is visible rejection, not capacity expansion or a
durable backpressure system. SQLite and a single listener are not a
high-availability production design.
The current HTTPS dossier has one fixed collector identity and one fixed
reviewer identity per role; it cannot represent two independent reviewers
through that transport. Use an organization identity gateway or a separately
reviewed multi-identity adapter before making independent two-person
AI/BaaRai attestation a mission workflow. Do not weaken the dossier's
evidence-independence checks.

The LLM reads defensive context, fixed expert cards, and cited source
references. Logs, notebook and KB text, headers, and source metadata remain
untrusted data. Transport
policy metadata guides the model but does not grant authority; the actual
boundary is the read-only tool allowlist and separate operator credentials.
See MODEL_TOOL_CONTRACT.md and PONYTAIL_SDLC.md for the model contract and
the pinned external review method applied to this SDLC.
See ARTEX_FRAMEWORK_IDENTITY.md for the pinned source identity boundary and
CAPACITY_SCALE_REVIEW.md for the measured target-skew cost before sizing an enclave.
