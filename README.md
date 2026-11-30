# CITADEL

> Offline defensive evidence lab for CyberSentinel: cited detections, next-stage watches, and read-only MCP/HTTPS tools.

**CITADEL** is the **CyberSentinel Incident Training and ARTEX Defense Evidence Lab**. It is a first-party defensive research and tool service for an existing CyberSentinel model harness. CounterChain turns authorized web, identity, API, and cloud telemetry into cited cases, next-observable-stage watches, and bounded model briefs. BoundaryWatch adds a separate policy and sensor evidence surface. The model remains the reasoning layer; CITADEL does not call Ollama or run ARTEX.

## Start the interactive console

On **tested Linux** with Python 3.12 or newer, run `./START_CITADEL.sh` from this directory. The script starts a loopback browser console backed by the real CounterChain engine. Import an authorized local JSONL, JSON, or CSV export with one of the explicit `normalized`, `splunk_web`, `splunk_auth`, or `aws_cloudtrail` profiles. The console shows mapped sources and events, coverage gaps, findings, evidence IDs, expert alternatives, and a model brief preview. Use **Load synthetic dataset** for a clearly labeled demonstration without a field export. See [console instructions](counterchain/CONSOLE.md).

`START_CITADEL.command` is supplied for macOS but has not been tested here. The live Python/SQLite service has not been ported to Windows private-storage ACLs. `OPEN_DEMO.html` is a static, click-only presentation that opens on Windows, macOS, or Linux and does not analyze data. The `.desktop` shortcuts contain `/path/to` placeholders; set their installed location before using them.

The console's default temporary case store is **not** connected to CyberSentinel automatically. An operator can open a private persistent case database in read-only console mode and separately configure the model tool service for the same database and security domain. See [operator deployment](counterchain/OPERATOR_DEPLOYMENT.md) and the [model tool contract](counterchain/MODEL_TOOL_CONTRACT.md).

## CyberSentinel integration

CounterChain exposes 22 read-only model tools over MCP stdio or a custom HTTPS API on **8443**. The combined HTTPS process can expose six additional namespaced BoundaryWatch read tools when its separate database is configured. HTTPS requires distinct credentials for model reads and operator writes, plus an internal PKI certificate for a deployed enclave. The model tools do not accept arbitrary file paths, SQL, SPL, or rules and do not approve or execute containment. See [HTTPS](counterchain/HTTPS.md), [MCP/tool contract](counterchain/MODEL_TOOL_CONTRACT.md), and [BoundaryWatch](boundarywatch/README.md).

The runtime uses the Python standard library. It has no public network dependency. Export collection, durable pipelines, feed health monitoring, identity mappings, access control, HA, capacity, and release validation still require mission integration. This repository is a single-security-domain reference implementation, not a production-certified enterprise deployment. See the [design](counterchain/DESIGN.md) and [security SDLC review](counterchain/SECURITY_SDLC_REVIEW.md).

## Enterprise deployment references

The [offline deployment bundle](deploy/README.md) renders a per-domain Kubernetes or OpenShift baseline with HTTPS on **8443**, distinct model and ingest credentials, private stores, a one-pod SQLite claim, restricted network access, and a digest-pinned image build path. Its manifest is intentionally a **single-store service**. The image and cluster admission must be verified inside the target airgap.

The separate [partitioned fanout reference](counterchain/enterprise/README.md) adds a bounded, durable journal with stable target routing, independent CounterChain and Rapid Guard deliveries, replay after worker failure, explicit backpressure, and blocked-lane review. A [two-partition exercise](deploy/SHARDED_REFERENCE.md) demonstrates its operator CLI. CyberSentinel can use **nine** bounded sharded case/coverage reads through either MCP stdio or the separate enterprise HTTPS gateway on **8443**; a distinct producer credential admits normalized events to the journal. An HTTP admission receipt means the journal accepted a batch, not that both analysis sinks finished. The existing 22-tool single-store interface remains separate.

This fanout is a **single-host airgapped pilot reference**, not multi-host high availability. Sharded reads label partial results, and cross-shard numerical next-stage estimates are disabled. The [security and mission acceptance record](deploy/SECURITY_ACCEPTANCE.md) names the remaining field gates: authenticated collectors and source reconciliation, a replicated broker and failover fencing, coordinated restore, hot-target latency and capacity, identity and audit integration, and independently labeled ARTEX field evidence. Local synthetic results do not establish adversary-speed parity or ARTEX attribution.

Run `python3 devtools/enterprise_benchmark.py --sizes 100,1000,5000 --skews distributed,hot --batch-size 100` to measure the two actual engines and the journal backpressure path on the target host. The report includes p50/p95/p99 batch timing, throughput, database size, memory, accepted counts, and a cited synthetic witness. Record its host and workload parameters; it is not a field throughput guarantee.

## ARTEX evidence boundary

The defensive ARTEX Mirror profile and research desk use cited public reporting, first-party rules, and TLP:CLEAR published indicators. They identify suspicious observed behavior and what evidence to seek next. Public reports and indicator lists are **not** a verified raw ARTEX event corpus. No verified field capture is bundled, and the system cannot prove ARTEX or AI authorship from telemetry alone. Its next-stage conditional shares, where available, are not calibrated probabilities of ARTEX attribution. See [public data review](counterchain/PUBLIC_ARTEX_DATA_REVIEW.md), [framework identity](counterchain/ARTEX_FRAMEWORK_IDENTITY.md), and [forecast validation](counterchain/FORECAST_VALIDATION.md).

Two pinned, **inert ARTEX source tar snapshots** are included in [reference_artifacts](reference_artifacts/) as optional, separate research material: historical `e6ec569` and the BaaRai `v0.7.0` community fork. Their original AGPL-3.0 licenses, per-file hashes, Git-tree checks, static composition reports, and [historical](reference_artifacts/SOURCE_COPY_REPORT.md) and [BaaRai](reference_artifacts/BAARAI_SOURCE_COPY_REPORT.md) provenance records travel with them. Run `python3 reference_artifacts/verify_copies_offline.py` to check the pinned archive bytes without extracting or executing them. These public Git histories are unsigned; the review does **not** establish author identity, release authenticity, malware clearance, dependency safety, or an airgap-ready build. The defender never loads these snapshots, and CyberSentinel has no tool to execute their source. Review redistribution and modified network use under the archived licenses before using that material elsewhere.

The full first-party program, tests, docs, launchers, fixtures, [static presentation](OPEN_DEMO.html), [screenshots](docs/screenshots/), and supporting development scripts are included. The earlier Signal Gate prototype is preserved under [legacy/signal_gate](legacy/signal_gate/) for provenance; CITADEL's current entry point is `START_CITADEL.sh`.

## Tests and local packaging

From the repository root with Python 3.12 or newer:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s counterchain/tests -q
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s boundarywatch/tests -q
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s counterchain/enterprise/tests -q
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s deploy -p 'test_*.py' -q
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -q
```

The browser console test runs fully when Chromium and Python Playwright are installed; otherwise it skips the browser interaction while the other tests run. GitHub Actions installs both for the public CI test job. Runtime operation requires neither package. `package_local.py` generates a local release under `release/`, which is excluded from source control.

Excluded from this public source tree are live credentials and generated demo TLS files (`demo_tls/`), case and migration SQLite databases, Python caches, private source-vault duplicates, generated `release/` bundles, duplicate downloaded/compressed program archives and zip parts, local acceptance output, and the third-party DIVD report PDF/text. First-party screenshots are retained. The pinned ARTEX research tars above are the **only** third-party source snapshots included. The sample operator configuration contains placeholders only. Do not commit private telemetry or secrets.
