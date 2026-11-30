# CITADEL

**CITADEL** means **CyberSentinel Incident Training and ARTEX Defense Evidence
Lab**. CounterChain is the defensive tool service; ARTEX Mirror is its
analysis workflow and presentation exercise.

The primary combined `CyberSentinel-CounterChain` package contains the
CounterChain defensive engine, BoundaryWatch, a **data-driven local operator
console**, the separate MCP/HTTPS model tool service, and an optional static
presentation. Extract the downloaded archive and open its
`CyberSentinel-CounterChain` folder. On **tested Linux**, run
`START_CITADEL.sh` (your file manager may offer **Run as Program**). It starts
a loopback browser console backed by the actual CounterChain case engine.

For an airgapped service pilot, start with [the deployment runbook](deploy/README.md)
and [security acceptance gates](deploy/SECURITY_ACCEPTANCE.md). The single-pod
8443 manifest and the [partitioned fanout exercise](deploy/SHARDED_REFERENCE.md)
are separate reference paths. The fanout path gives CyberSentinel nine
sharded read-only tools over MCP or a dedicated HTTPS gateway; its local
SQLite journal is not a replicated production broker.
Choose a local, authorized telemetry export and its explicit mapping profile;
the console shows event and source counts, feed-coverage unknowns, behavioral
cases, cited evidence, competing explanations, and the bounded case brief
format used by CyberSentinel's read tools. [CONSOLE.md](counterchain/CONSOLE.md) gives the
import contract and security limits. It runs offline and does not contact
Splunk or a cloud service by itself.

`START_CITADEL.command` is provided for macOS, where the POSIX runtime is
plausible but has not been tested here. The live Python/SQLite console is
**not supported on Windows** until its private-storage checks are ported to
Windows ACLs and tested. `OPEN_DEMO.html` still opens as a self-contained
presentation on Windows, macOS, or Linux; it uses fixed examples and does not
analyze imported data.

Use the static presentation's **Training mode** for fixed analyst and CyberSentinel reasoning
exercises: inspect cited synthetic observations, consider an authorized
lookalike, choose a defensive step, and compare it with the rubric. The
separate, digest-pinned [CITADEL training pack](counterchain/TRAINING.md)
provides five read-only exercises across Observe, Protect, Detect, Respond,
and Recover through `counterchain_get_training_pack`. These exercises do not
fine-tune model weights, prove analyst proficiency, or measure real ARTEX
detection parity.

The separate, older Python GUI and microservice are the Linux-tested path. On the
original shared Linux Desktop, double-click **CITADEL** to
open the local GUI. The `.desktop` launchers copied into a downloaded archive
contain that shared machine's absolute paths; use `START_CITADEL.sh` for the
data console on another Linux computer. The older Python GUI uses bundled
synthetic records, does not connect to live CyberSentinel, Splunk, Tableau,
cloud APIs, SOAR, Ollama, or an offensive framework, and writes only under
`counterchain/data/`.

## Data console walkthrough

1. Launch `START_CITADEL.sh` from the extracted package. Keep its process
   running while the browser console is open. Click **Choose export**, select
   a local JSONL, JSON, or CSV file, and set its `normalized`,
   `splunk_web`, `splunk_auth`, or `aws_cloudtrail` mapping profile. The
   bounded importer maps at most 10,000 rows or 8 MiB per file after you click
   **Import and analyze**. It reports
   unmapped or invalid rows without treating their content as instructions.
2. Inspect the corpus totals, source and event-type distribution, time
   window, coverage gaps, and case list. Open a case to compare the exact
   detector findings, event IDs, evidence records, authorized alternatives,
   expert assessment, and the **Next-action forecast** tab. The forecast
   cites the current observed stage and gives public-source watch hypotheses
   with required feeds. The synthetic dataset has no numeric next-stage
   estimate. On imported cases, numeric conditional shares need at least 20
   observed later-stage transitions from distinct prior entities in the same
   domain; they do not estimate ARTEX identity or time to an action. The
   **AI/ARTEX assessment** tab includes a cited **Intent artifact trace**
   for contextual `i<N>` names and sequence gaps. These are spoofable markers,
   not a framework identity check. The
   **CyberSentinel case brief** view shows the
   bounded read result shape that the existing MCP/HTTPS tool can provide;
   the temporary console store is not automatically registered with the
   CyberSentinel harness. The console does not run an LLM or approve
   response actions.
   For an approved persistent case DB, an operator can run
   `python3 -m counterchain.console_server --db /approved/private/cases.sqlite --security-domain YOUR_DOMAIN`
   to view the **same DB and domain** as a separately configured MCP/HTTPS
   read service. This console mode is read-only; authenticated ingest stays
   in the separate operator pipeline.
3. Open **ARTEX research desk** for the cited Bitrise incident report and
   its preliminary 48 published TLP:CLEAR indicators. The later Bitrise
   v1.6 JSON adds a separate 77-indicator research set, and the expandable
   14-source ledger records provenance, evidence plane, and raw-export limits.
   Neither indicator version is raw incident events. The latest imported batch gets a
   bounded exact/time-window IOC overlap review, separate from behavioral
   cases. These are research and hunt leads, not a raw victim log export,
   automatic block list, or proof that any imported case used ARTEX.
   [PUBLIC_ARTEX_DATA_REVIEW.md](counterchain/PUBLIC_ARTEX_DATA_REVIEW.md)
   also distinguishes Check Point's selected operator DB excerpts, Amazon
   MadPot's submitted inference context, Unit 42's published request
   patterns, and Wiz's unpublished paired logs from a raw defender replay.
   The public GitHub test PCAP is synthetic.
   **Load synthetic dataset** is a separate invented scenario for showing the
   detector when no export is available; never present it as observed data.

## Browser presentation walkthrough

1. Open **Presentation** and switch between **Suspicious activity** and
   **Authorized lookalike**. Step through Observe, Protect, Detect, Respond,
   and Recover to discuss evidence, alternatives, and decision authority.
2. Open **Training mode** for five multiple-choice defender exercises. Feedback
   and a score appear immediately; **Reset** starts over. Answers and scores
   remain in browser memory for this session and are not saved or sent.
3. Open **Rapid Guard** for fixed early-lead examples, **Real incidents** for
   cited public reporting, and **Deployment limits** before presenting the
   product as a mission service. None of these views queries the Python DB.

## Linux Python GUI walkthrough

1. Click **Start guided mission** for a one-click, five-phase synthetic
   walkthrough. It loads the fixed defensive twin, selects a cited cloud
   case, and shows a compact LLM case brief. Use **Previous phase** and
   **Next phase** to walk Observe, Protect, Detect, Respond, and Recover.
   Open **Expert System** for cited hypotheses, authorized alternatives,
   source-basis limits, and verification questions. You can also load the
   baseline and attack-chain fixtures separately.
2. Click **Load FBI telemetry scenario**, **Load adaptive retry**, and
   **Load web path hunt** to add separate API, cloud capability, version-retry,
   and one-minute web path/error cases. All are synthetic.
3. Click **Run ARTEX defensive twin**, then open **ARTEX Mirror Lab**. The
   fixed scenario generates 117 synthetic incident events and seven passive
   lab observations. It executes no ARTEX code or target action. The smaller
   **Load synthetic ARTEX Mirror run** fixture remains available.
4. Click **Run synthetic Rapid Guard**, then open **Rapid Guard**. The GUI
   adds five invented failed-auth observations to the 117-event twin. Of 122
   generated records, 112 qualify for Rapid Guard and 10 are excluded. It
   shows four early leads; replay yields 112 duplicates. These are separate
   from cases, and no automatic case sync occurs.
5. Open **Field Parity** to inspect the no-capture status. To evaluate an
   authorized capture, use the button to select a private normalized JSONL
   manifest, enter its independently retained SHA-256 and security domain,
   and inspect the offline misses and limits. No verified ARTEX victim
   capture is bundled; a passing synthetic demo is never called real parity.
6. Open **Real Incidents** to select one of four cited public case studies.
   Compare its observed facts, attribution basis, and missing records with
   the synthetic exercise. The casebook cannot replay the incident or prove
   that a current case used ARTEX.
7. On a selected case, open **ARTEX Identity** and load the synthetic dossier.
   Compare spoofable markers with reviewed claims. Original ARTEX and
   malicious intent stay unproven; simulated reviewers are not field evidence.
8. Launch **CyberSentinel BoundaryWatch** separately from its Desktop icon to
   inspect the synthetic AI-stack posture findings. Follow
   `counterchain/DEMO_SCRIPT.md` for the CounterChain walkthrough.

The combined HTTPS listener on localhost port 8443 offers twenty-two CounterChain
read-only tools and, when its sibling DB is configured, six namespaced
BoundaryWatch reads (**28 total**). Their MCP stdio servers remain separate.
Standalone BoundaryWatch HTTPS also uses 8443 and cannot bind the same
address while the combined service runs. Rapid ingest and repair, lab, and operational dossier uploads have
separate credentials and storage; dossier review has another credential.
The GUI synthetic dossier uses a separate `synthetic-lab` database and is not
served as an operational model dossier. Operator decisions are only local
records; no containment runs.

Rapid Guard uses its own private SQLite store and five fixed defensive
behavior windows, including a local failed-auth spread rule. Its read tool
returns paged early leads
with unknown feed coverage and `case_engine_sync: not_tracked`. The model
cannot ingest or repair. Read [RAPID_GUARD.md](counterchain/RAPID_GUARD.md) for
the narrow intake, late-event repair, synthetic 100,000-event first-lead
measurement, and production gates.

The `counterchain_get_field_parity` read tool returns a bounded projection of
an optional operator-pinned offline report. An external digest protects the
report bytes, but neither a digest nor an operator label proves ARTEX identity.
`counterchain_get_real_incident_casebook` supplies fixed, cited public
incident research for the model and interactive Desktop casebook view.
It contains derived facts, not raw incident telemetry or a field replay.
No complete, authenticated public ARTEX victim trace with collector timestamps
was found, so **real adversary parity is not established**. Read
[FIELD_PARITY.md](counterchain/FIELD_PARITY.md) for the capture contract and
source review. The 21-row public local-lab excerpt is educational and is not
admissible field-parity evidence.
The offline importer admits up to 500,000 normalized events in a 512 MiB
telemetry file with a 64 MiB manifest, and streams Rapid Guard replay from
a bounded private spool. Full case scoring is unscored above 10,000 events
or its replay budget; this is not an enterprise throughput claim. Set
`TMPDIR` to approved private encrypted scratch for real offline evaluation
and budget disk for the spool plus Rapid SQLite.

The Desktop `counterchain/data/` directory holds mutable training records and
demo TLS material. Keep real mission records and credentials in approved
private service storage outside the Desktop package. The app requires its
database parent to be private (`0700`) and each SQLite file to be a regular
private file (`0600`); secure any older demo files before relaunching.

To measure a bounded local multi-case exercise from the package parent, run
`PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.capacity_probe --cases 20 --batch-size 100`.
It uses 200 synthetic web events and reports host-local batch latency and
case-count correctness, not enterprise capacity. It also reports affected
target-history rows fetched; use `--partition-workload independent_targets`
and `--partition-workload hot_target` to compare target skew.
Read [CAPACITY_SCALE_REVIEW.md](counterchain/CAPACITY_SCALE_REVIEW.md) for the
measured 2,000- and 10,000-event comparisons, hot-target limit, and the
90,000-event capacity warning.
To stress the fast failed-auth lane using invented records at the peak rate
published for one ARTEX campaign, run
`PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.reported_tempo_probe`.
It models 2,900 failed sign-ins per minute across 327 accounts locally; it
does not replay Microsoft records or measure field detection latency.

The operator-side `counterchain.signed_feed_batch` CLI authenticates bounded
offline batches against a private per-feed HMAC key and fixed source policy;
it does not prove the original log source. The optional
`counterchain.artex_source_vault` CLI preserves locally supplied source as
inert private data and generates a bounded SCA review inventory. Neither
CLI gives the model a write or execution tool. See `counterchain/README.md`
for their contracts and limits.

## Enclave deployment checklist

Follow [OPERATOR_DEPLOYMENT.md](counterchain/OPERATOR_DEPLOYMENT.md) for the
strict offline configuration, first-use store initialization, preflight,
read-only HTTPS/MCP smoke checks, release inventory, rollback, and SDLC gates.
The model-facing contract is [MODEL_TOOL_CONTRACT.md](counterchain/MODEL_TOOL_CONTRACT.md);
[PONYTAIL_SDLC.md](counterchain/PONYTAIL_SDLC.md) records the external
review method used during development, with no Ponytail runtime dependency.

1. Verify the main program package's `SHA256SUMS` against a digest held outside
   the package. Its `counterchain/` and `boundarywatch/` directories have
   separate DBs; both Desktop launchers use this one package. The two inert
   historical and BaaRai source tars, reports, and offline verifier are in a
   **separate optional `CITADEL-ARTEX-static-sources/` archive**, outside the
   runtime package and import paths. If source review is authorized, verify
   its separate `SHA256SUMS` digest and extract it as a sibling of the main
   package. Do not copy its files into the verified program tree. The optional
   archive's `INDEPENDENT_TREE_VERIFICATION.json` checked all 600 and 1,014 paths and
   Git blob hashes against fresh public tree APIs; it did not check Git
   history, dependencies, images, author identity, or malware safety. Both
   inner source tars have root-relative members: extract those only into a new
   empty isolated directory, never over CounterChain or mission host files.
2. Run one combined HTTPS process per authenticated security domain with
   separate incident, Rapid Guard, lab, dossier, and BoundaryWatch databases and distinct
   role tokens. Put real stores and secrets in approved private service-owned
   paths. Use internal PKI and an 8443 gateway with connection limits,
   timeouts, audit, and role binding. Standalone BoundaryWatch also uses 8443;
   it cannot share the same address. MCP remains two separate read-only
   stdio processes.
3. For offline feed intake, provision a private per-feed HMAC key and fixed
   source policy, then run `python3 -m counterchain.signed_feed_batch --help`.
   Verify protected original records and monitor rejected or missing batches;
   the HMAC only authenticates submitted JSON to the feed key.
4. If source review is authorized, configure at most eight private vaults
   with repeated `--artex-source-vault SOURCE_ID PATH MANIFEST_SHA256` flags
   on MCP or HTTPS. Keep the expected digest independently. The model sees
   cached verified **metadata only**; vault content under
   `counterchain/data/artex_sources/` is excluded from package integrity
   checks. A source change needs operator reverify/restart.
5. Check `GET /health` and `GET /ready`, then independently check feed
   freshness, data-plane coverage, source retrieval, and restore from backups.
   A copied offensive source build requires a separate isolated lab,
   complete pinned offline dependency closure, source and built-output
   review, AGPL review, approved scope, and security-owner approval. The
   local HTTPS server permits 32 simultaneous connections with a five-second
   TLS handshake timeout and 15-second socket I/O timeout. A silent raw TCP
   client cannot block `/ready`, but 32 slow clients can fill the worker slots.
   Four bounded TLS responders can return `503` with `Retry-After: 1` to
   prompt overloaded clients; extra or silent clients may close without a
   response. Use stable event IDs, bounded retry/backoff, and accepted-count
   checks. The separate 100,000-event SQLite cap returns `507` and rolls back
   the batch; it needs approved archive/migration. Normal batches recompute
   only affected target histories, while a hot target still replays its full
   history. Rapid Guard has a separate 500,000-event cap and a repair path;
   incident ingest is limited to two concurrent slots to reserve room for
   rapid calls under ordinary hot-core work. These paths have no durable queue
   or response executor.
   The single-process HTTPS and SQLite reference is not high-availability
   mission infrastructure; use a bounded front gateway and an approved
   availability architecture for live deployment.
6. To test real capture claims, obtain an authorized, private, complete
   sensor export with independent manifest digest, source-record references,
   collector receipt times, and reviewed ARTEX ground truth. Run the offline
   field-parity evaluator before pinning a bounded report for the model. The
   current evaluator cannot prove ARTEX identity or deployed source-to-lead
   latency from an operator claim alone.

## Files

- `START_CITADEL.sh`: tested Linux entry point for the data console.
- `START_CITADEL.command`: macOS entry point; POSIX runtime, not tested on
  macOS in this build.
- `counterchain/CONSOLE.md`: live import, case analysis, public IOC context,
  platform support, and CyberSentinel integration boundaries.
- `counterchain/PUBLIC_ARTEX_DATA_REVIEW.md`: first-party ARTEX data search,
  published Bitrise indicators, and raw-replay eligibility limits.
- `OPEN_DEMO.html`: click-only offline browser presentation and training
  simulator for Windows, macOS, and Linux.
- `counterchain/README.md`: capability, setup, and event contract.
- `counterchain/TRAINING.md`: fixed synthetic CITADEL exercises and their
  read-only model-tool contract.
- `counterchain/DEVELOPMENT_WORKFLOW.md`: development-only REA review and
  independently written CITADEL engineering loop.
- `counterchain/DESIGN.md`: mission architecture and deployment gates.
- `counterchain/CYBERSENTINEL_PLAYBOOK.md`: defender process and tool sequence.
- `counterchain/HTTPS.md`: TLS demo transport, roles, and endpoints.
- `counterchain/OPERATOR_DEPLOYMENT.md`: airgapped pilot lifecycle,
  release inventory, rollback, and mission production gates.
- `counterchain/MODEL_TOOL_CONTRACT.md`: LLM read scope and data trust.
- `counterchain/PONYTAIL_SDLC.md`: source-pinned review trail used during
  development, not bundled third-party runtime code.
- `counterchain/SOURCE_REGISTER.md`: FBI and remotely inspected public-source provenance.
- `counterchain/SECURITY_VALIDATION.md`: local review and integrity limits.
- `counterchain/ARTEX_VALIDATION_REPORT.md`: what was tested and why this
  defensive mirror is not an ARTEX executable.
- `counterchain/ARTEX_SOURCE_TRACE.md`: pinned ARTEX source paths, variant
  differences, and what defender sensors could actually observe.
- `counterchain/ARTEX_FRAMEWORK_IDENTITY.md`: what the retained source trees
  prove and why this defensive runtime does not execute ARTEX.
- `counterchain/CAPACITY_SCALE_REVIEW.md`: measured target-partition and
  hot-target cost, overload behavior, and production scaling gate.
- `counterchain/RAPID_GUARD.md`: early-lead intake, repair, local timing, and
  mission architecture boundary.
- `counterchain/FIELD_PARITY.md`: private capture admission, offline replay,
  public source review, scoring limits, and required field validation.
- `counterchain/real_incidents/README.md`: fixed, cited public casebook and
  its read-only interface.

To verify the installed package, see the command and independently retained
manifest digest in `counterchain/SECURITY_VALIDATION.md`.
