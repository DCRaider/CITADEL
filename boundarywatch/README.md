# CyberSentinel BoundaryWatch

BoundaryWatch is a second, independent defensive capability for the existing
CyberSentinel platform. It compares an approved AI-stack inventory with
operator-supplied observations of listeners, MCP tools, connectors, assessment
findings, and feed health. It produces source-cited posture leads for an
analyst to review. It complements CounterChain: CounterChain follows incident
behavior; BoundaryWatch shows exposed or changed AI infrastructure that could
give an adversary another path.

This build is a **single-security-domain reference prototype**, not a live
scanner. It does not contact Ollama, notebook servers, MCP endpoints, Splunk,
cloud APIs, ScopeSentry, or AI-Infra-Guard. Its detector does not query CounterChain; combined HTTPS only shares a listener. All input arrives
through bounded approved exports or the bundled synthetic fixture. It cannot
launch a scan, change a connector permission, or remediate an asset.

## Try the interactive demo

Requirements: Python 3.12 or later with Tkinter. The primary combined
`CyberSentinel-CounterChain` Desktop package contains both product directories
and both GUI launchers. Double-click **CyberSentinel BoundaryWatch**, or run
`boundarywatch/run_demo.sh` from that package's root. A legacy standalone
BoundaryWatch package can also run by itself. The GUI and CounterChain GUI
keep separate databases. Click **Load synthetic snapshots**, select a finding, and inspect
the inventory, exposure, connector, evidence, and coverage views. The demo
writes only to `boundarywatch/data/`.
The GUI and HTTPS launchers use `umask 077`. The SQLite store creates a
missing parent at mode `0700` and a new DB file at mode `0600`, and refuses
an existing group/world-accessible parent or DB, a symlinked DB or leaf
directory, or a path changed to those forms before a later open. If older
demo files have broader permissions, secure them before relaunching. The
integrity manifest excludes mutable `data/`; its hash does not attest the DB.

The fixture contains a policy baseline and supplied observations in a
synthetic domain. A finding means the provided records differ from the
approved baseline or show an unresolved issue; it does **not** prove that a
live service is exposed, exploitable, or malicious. See
[DEMO_SCRIPT.md](DEMO_SCRIPT.md) for the guided walkthrough.

## CyberSentinel tools

The same six bounded **read-only** BoundaryWatch tools are available through
its MCP stdio server and a custom HTTPS tool API on localhost port 8443. In
the combined package, CounterChain's HTTPS process can serve these six
namespaced tools alongside its own reads on **one external 8443 listener**:

| Tool | Analyst use |
| --- | --- |
| `boundarywatch_list_findings` | Select a page of posture leads. |
| `boundarywatch_get_finding` | Read one finding, its exact source record IDs, caveat, and suggested review. |
| `boundarywatch_get_posture` | See the current supplied policy/observation comparison. |
| `boundarywatch_get_coverage` | Check feed heartbeat and unknown/stale source coverage. |
| `boundarywatch_list_snapshots` | Locate recent bounded snapshots and their provenance. |
| `boundarywatch_get_snapshot` | Inspect one supplied manifest and record set. |

`run_mcp_demo.sh` starts the local read-only BoundaryWatch MCP server after
a demo database exists. The primary `counterchain/run_https_demo.sh` starts
one combined HTTPS 8443 listener with distinct BoundaryWatch policy, sensor,
and demo ingest credentials. The legacy `boundarywatch/setup_demo_tls.sh`
and `boundarywatch/run_https_demo.sh` can instead start a standalone
BoundaryWatch listener on 8443. Do not run both listeners on the same
host/address simultaneously. The model receives only read tools. See
[HTTPS.md](HTTPS.md) for exact routes and limits. Production deployment needs
internal PKI and an authenticated gateway.

## Input and decision boundary

Each import contains an operator-selected authority, a fixed manifest with
snapshot ID, source kind/revision, collector and authorization references,
UTC observation time, scoped assets, expected record count, and a SHA-256 of
the canonical record list. It carries up to 256 strict typed records: asset,
listener, MCP tool, connector, external finding, or feed heartbeat. Every
record has a source ID, asset ID, source reference, and supplied record digest.
The service checks shape, size, count, scope, replay identity, and local
capture consistency. These checks **do not authenticate** the collector,
approve an integration, or verify the original source bytes.

Policy credentials import approved inventory. Sensor credentials import
observed exports. Demo credentials import synthetic snapshots. The payload
cannot choose its own authority, database path, security domain, or query.
Findings are deterministic and cite the supplied records that produced them.
Current examples include unexpected listeners, newly powerful MCP tools,
unapproved cross-domain connectors, unowned AI assets, and unresolved
externally supplied findings. The separate coverage view distinguishes
`reported_current`, `reported_stale`, `reported_missing`, and
`reported_future` heartbeats; its overall state remains
`reported_current_unverified`, `reported_gap`, or `unknown`. A supplied
heartbeat is not independent collection proof. An approved change or healthy
independent telemetry may resolve an apparent drift; operators must check
both before responding.

## How it relates to other repositories

BoundaryWatch's running service uses **concepts, not code**, from
[ScopeSentry's asset inventory and coverage work](https://github.com/Autumn-27/ScopeSentry)
and [Tencent AI-Infra-Guard's AI infrastructure assessment](https://github.com/Tencent/AI-Infra-Guard).
[Autumn-27/AI-Infra-Guard](https://github.com/Autumn-27/AI-Infra-Guard) is a
fork of Tencent's project, not current upstream. No source, rule bundle,
binary, container, or dependency from these repositories is loaded by
BoundaryWatch. See
[SOURCE_REGISTER.md](SOURCE_REGISTER.md) for version and license caveats, and
[VALIDATION.md](VALIDATION.md) for local checks and limits.

## Mission deployment

One process, incident-independent database, and credential set belong to one
security domain. Normalize approved CMDB/asset, MCP manifest, notebook/Ollama
listener, connector-policy, and assessment exports before importing them.
Protect the raw records in their source systems and pass only bounded source
pointers to CyberSentinel. Tableau may consume sanitized trends; it is not a
source of truth for a listener or permission. Optional CounterChain enrichment
may join by an approved, stable asset identifier **inside one security
domain**; the demo does not make that join automatically.

For mission scale, replace local SQLite with durable queues and protected
storage. The primary combined HTTPS service has a 32-connection worker cap,
five-second TLS handshake timeout, and 15-second socket I/O timeout; the
standalone BoundaryWatch adapter remains serial. Neither supplies high
availability or full denial-of-service protection. Add a front gateway with
connection and rate limits, authenticated producers, freshness monitoring,
and audited analyst access. The local model can explain
leads even without public network access; host policy, not this Python code,
enforces the airgap. [DESIGN.md](DESIGN.md) specifies the target topology and
promotion gates.

The Desktop `data/` directory is a synthetic training location, even with
private local file modes. Store real mission snapshots and credentials in
approved service-owned private paths outside the Desktop package, with
enclave encryption, backup, retention, and integrity controls. Local mode
checks do not authenticate a producer or make the snapshot ledger tamper
evident.
