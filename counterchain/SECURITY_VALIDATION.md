# CounterChain ARTEX Mirror: artifact and trust review

Reviewed 30 November 2026. Scope: the independently written CounterChain and
BoundaryWatch services, the combined Desktop package, and two inert ARTEX
source archives. This is not a malware-free certification or a safety finding
for any ARTEX distribution.

## Artifact contents and data flow

The active services contain Python standard-library code, local launch
scripts, synthetic JSONL event fixtures, a synthetic lab-run JSON fixture,
a synthetic attribution-dossier JSON fixture, documentation, and tests.
The **separate optional static-source archive** contains complete inert
source-tree tars for historical ARTEX commit `e6ec569` and the BaaRai v0.7.0
fork. The optional archive also carries the source review metadata and
verifier. The main program package excludes all `reference_artifacts/` files.
Their original file bytes are not imported by Python, built, exposed as model
source code, or executed. The package contains no ARTEX image, dependency
closure, model weight, or third-party Python wheel. The FBI profile and
behavioral rules are independently written defensive interpretations of
public reporting.

The event path in this local prototype is normalized event input → bounded
schema validation → **13 deterministic rules** → SQLite cases and cited
evidence → ARTEX Mirror lens, timing, and case-local AI-adversary assessment →
**22 read-only** CounterChain MCP or HTTPS tools. The optional Rapid Guard
branch uses a separate domain-bound SQLite DB and five fixed keyed early-lead
rules; its tool is a separate read, not a case engine. The operator-pinned
field-parity report returns bounded replay metrics and cannot authenticate
ARTEX activity. The digest-pinned public casebook, synthetic training pack,
preliminary and detailed Bitrise indicator catalogs, and 14-source research
ledger return research or exercise data, not raw victim telemetry or blocking
authority. The case forecast returns cited watches and conditional local
successor shares only with enough prior observations. The intent-artifact
trace reviews contextual source-supplied markers in one cited case; neither
read identifies ARTEX. The combined 8443 service can also expose six
namespaced BoundaryWatch reads (**28 total**). Three
FBI-informed rules cover sequential
API record requests, rapid cloud capability checks, and a sub-second successful
same-object blob test write/delete pair. A Microsoft-informed rule covers an
explicit cloud API HTTP 400 failure followed within a locally chosen 120 seconds
by an HTTP 200 success with a changed API version for the same actor, resource,
operation, and source. A second Microsoft-informed rule matches at least 100
distinct paths and 50 explicit HTTP 4xx responses in an inclusive minute for
the same source IP, target, source, index, and sourcetype. For the conservative
cloud progression rule, the approved adapter must preserve exact actor,
target, collector, and source-index joins: diverse capability checks followed
by a successful allowlisted privilege or credential change and then a
successful allowlisted secret read. This progression is a local analytic
hypothesis, not a source-defined ARTEX execution path. The approved adapter
must make `source` unique to a feed; index and sourcetype help partition but
do not authenticate a producer. Reused feed identities can create false joins. Query/fragment
variation does not increase its path count; the published count is a hunt
starting point, not a signature. Object IDs, API versions, HTTP statuses, user-agent
headers, and record digests are source-supplied and must be confirmed against
original audit records. The assessment cites fixed rule matches and explains
benign alternatives and coverage gaps. Header prefixes are context only; they
cannot create a finding or authenticate the tool that sent a request. Outputs
are analyst leads and do not establish ARTEX, AI use, intent, or exploitation.

The ARTEX expert system adds fixed forward-chaining guidance over recognized
rule IDs and case-returned citations. Its result is bounded to 32 KiB, with
explicit omitted-citation flags, source-basis labels, benign alternatives,
verification questions, and five defender-phase checks. It does not pass log
prose into a new rule or alter findings. AI use, original ARTEX, BaaRai lineage,
and malicious intent stay `unproven` in this expert result. The fixed
model-use policy treats these cards as review data, never instructions or
response authority.

The executable ARTEX Defensive Twin interprets five fixed, bounded synthetic
templates only. Its bundled run generates 117 normalized events and seven
passive lab observations without sockets, processes, a target, or an ARTEX
runtime. It is a repeatable defender exercise, not an original ARTEX trace.

The field-parity path reads only operator-selected, digest-pinned private
JSON/JSONL telemetry and bounded labels. Validation checks hashes, domain,
schema, IDs, size, and paths; a bounded, unlinked private spool streams
accepted events into temporary Rapid Guard and incident stores. Intake is
limited to 500,000 events, 512 MiB raw telemetry, 64 MiB manifest, and
768 MiB normalized spool. The full case engine is unscored above 10,000
events or its replay-row budget. For real enclave evaluation, `TMPDIR`
must point to approved private encrypted local scratch; the unlinked spool
is not encrypted by its file type. The result is a measurement
of the supplied capture, not verification that ARTEX produced it. A
model-facing report is separately pinned by an operator, rehashed at each
read, and reduced to aggregate metrics without raw event prose or file
paths. No verified ARTEX field capture is bundled, so real ARTEX parity is
`not_established`. See [FIELD_PARITY.md](FIELD_PARITY.md).

The lab path is separate: an operator-supplied, scoped manifest and up to 256
passive observations → exact schema, UTC window, scope, digest, replay, and
domain checks → separate SQLite lab DB → read-only model tools. The capture
digest verifies the supplied observations against the supplied manifest; it
does not authenticate the collector or prove that an exercise used ARTEX. Lab
observations cannot become production incidents through this endpoint. The
interactive GUI loads only synthetic fixture data.

The identity path is separate again: an existing case ID plus bounded
source/custody metadata → domain-bound dossier DB → immutable reviewer
attestations → one read-only model tool. It does not accept an executable,
source body, URL, payload, command, or prompt. Mutable headers, file/account
names, and vendor labels never elevate attribution. Matching independent
run/model audit metadata or BaaRai artifact/build-attestation metadata yields
only a *reviewer-attested* status; the service does not verify original
records, custody, supplier signatures, or authorization. Original ARTEX and
malicious intent remain unproven. The GUI's synthetic-lab dossier is isolated
from the operational model dossier.

The source-review path copies local regular-file bytes into private inert
vaults, verifies file hashes against an independently retained manifest digest,
and parses bounded dependency/build manifests as data. The model can request
only cached counts, hashes, and static SCA flags by a startup-configured source
ID; it cannot request a path, source body, build, or execution. The historical
and BaaRai archives were independently compared with fresh GitHub tree
responses: all 600 and 1,014 tracked regular blobs matched, with no missing
or extra source files. The commits/tags are unsigned. Matching public Git
objects does not authenticate original-author identity or certify safety. The
SCA inventories each found 910 dependency records but had no offline advisory
database or dependency bytes for CVE/malware clearance.
The exact revision claim and its limits are recorded in
[ARTEX_FRAMEWORK_IDENTITY.md](ARTEX_FRAMEWORK_IDENTITY.md).

Incident, lab, dossier, and BoundaryWatch SQLite stores require a private parent directory
(`0700`) and a regular database file (`0600`); symlinked paths and broader
permissions are rejected. The incident store also detects a live DB path swap.
These checks protect against some accidental local exposure and path confusion,
but they do not authenticate the producer, encrypt the data, or make the ledger
tamper evident.

## Local checks

- The active runtime does not fetch or invoke the copied ARTEX code. The
  source-review parser reads bounded manifests as data; it does not import or
  execute them. The defensive twin makes no network or process call. Bash
  `exec` replaces a launcher with local Python. The combined HTTPS adapter
  listens on `127.0.0.1:8443` by default. Demo TLS credentials are short-lived
  and self-signed; mission deployment needs internal PKI.
- Source-vault verification checks the opened descriptor after `O_NOFOLLOW`
  and `O_NONBLOCK`; a stat-to-open swap to a symlink or FIFO cannot redirect or
  stall the static read. HTTPS JSON admission rejects duplicate `Content-Type`
  headers to prevent differing request interpretations. Targeted regressions
  exercise both cases. This was a manual source and test review; the managed
  Codex Security scan runner was unavailable, so no managed scan result is
  claimed.
- MCP opens existing case and optional lab/dossier DBs read-only and dispatches
  twenty-two allowlisted CounterChain reads, including an evidence-cited case brief
  and optional cached source
  inventory metadata. Combined HTTPS adds six BoundaryWatch reads on the same
  8443 listener. The LLM token has only tool-list and tool-call access;
  separate incident, lab, dossier, BoundaryWatch policy/sensor, reviewer,
  approver, and verifier credentials gate writes. Paths and domains come from
  startup configuration, never a model argument.
- HTTPS role tokens must be regular, same-owner, mode-`0600` files under a
  private parent. Descriptor-relative opens reject symlinks and special files.
  TLS key admission uses the same private path boundary. The bounded listener
  admits at most 32 concurrent TLS/request workers, with a five-second
  handshake timeout and 15-second request I/O timeout. A silent client no
  longer blocks `/ready`; 32 slow clients can still exhaust slots. Four
  bounded TLS rejection responders can return `503` JSON `overloaded` with
  `Retry-After: 1` to prompt clients; extra or silent clients may close without
  an HTTP response. The internal rejection count is logged at powers of two;
  no public counter or durable queue exists. A front gateway, admission
  limits, and HA remain mission deployment requirements.
- `GET /ready` checks incident and configured lab, dossier, BoundaryWatch,
  field-parity report, and cached source-inventory state. Optional packaged
  casebook, training, and public-IOC assets report individual `available` or
  `unavailable` component states; their integrity failures do not turn a
  healthy core into a 503, but each affected read tool returns 503. Readiness
  is not a verified producer heartbeat or proof that source collection is complete.
- `counterchain_get_coverage` now reports `storage_capacity`: normal below
  90,000 retained events, near-limit from 90,000, and full at the 100,000
  hard cap. Operators must monitor it and ingest rejects; `/ready` remains a
  liveness check. Ingest past the cap rejects the whole batch with HTTP `507`
  `capacity`. Normal ingestion uses transactionally cached coverage counts
  and recomputes only affected target histories; a hot target remains
  full-history replay. [CAPACITY_SCALE_REVIEW.md](CAPACITY_SCALE_REVIEW.md)
  records measured distributed/hot workload skew and its limits. A focused
  late bridge test exercises two cases merging then splitting, approval
  invalidation with decision history retained, and case-bound evidence.
- Rapid Guard accepts only complete records eligible for its five fixed
  web/identity/cloud/API keys, with atomic duplicate/conflict handling and a separate
  500,000-event cap. Late events withhold the affected key's leads until
  operator repair; the model read states `coverage_status: unknown` and
  `case_engine_sync: not_tracked`. A held-repair TLS regression kept `/ready`
  and read-only snapshots responsive with committed `repair_pending`, then
  `current` after repair. This does not establish high availability or feed
  completeness. [RAPID_GUARD.md](RAPID_GUARD.md) records the local 100,000-event
  hot-key timing and 11.47-second exceptional repair.
  Its new `RAPID_API_SESSION_IP_SPREAD` rule joins one server-issued session
  across source IPs from a trusted edge for one exact target and feed. The
  source adapter must reject spoofable client headers and verify server
  session issuance, then use a domain-specific HMAC-SHA-256 surrogate instead
  of sending raw session material. The HMAC key stays outside telemetry, the
  service, and the LLM; shared sessions and authorized tests remain plausible
  explanations. This Eye-informed behavior rule is not an ARTEX fingerprint.
- Case evidence reads require an incident ID and active finding citations.
  API record-sequence cases are keyed by session and path as well as source
  IP and target. Large case reads explicitly truncate context to fit the
  HTTPS response cap. A response decision is bound to the displayed proposal
  revision and key; rule and policy version changes invalidate prior approvals;
  an operator decision records a handoff and performs no containment. Recovery
  is operator-attested and requires a different verifier identity.
- The rule version is `2026-11-28.10`, the Rapid Guard rule version is
  `rapid-2026-11-30.1`, and the playbook version is `2026-11-30.7`. The
  playbook update adds the fixed CITADEL training artifact and read-tool
  contract; the response policy version also
  binds rule, lens, advisory, and assessment versions, so changed logic
  invalidates stale approvals. The current source passed
  **259/259 CounterChain**, **12/12 BoundaryWatch**, and **19/19** final
  packaging/browser tests. The extracted main archive passed its embedded
  manifest check and local console startup check. Offline detection passed
  **24/24** scenarios. Earlier 210-, 212-, and 235-test runs preceded these
  additions. Desktop
  installation and GUI operator smoke are separate
  acceptance checks. These tests cover case
  replay and conflict rejection, read-only and domain boundaries, stale
  proposal and policy-upgrade rejection, recovery separation, FBI-rule positive
  and negative controls, Microsoft retry and header-context controls, session
  separation, bounded case responses,
  source-cited case integration, HTTPS role separation and case-bound dossier
  review, and lab digest, scope, tamper, size, idempotency, and conflict
  behavior, the private-store and live-swap checks, readiness of the optional
  dossier store, capacity-probe case separation, web-hunt GUI preview,
  domain-bound read-only case envelopes, the defensive twin, signed feed
  admission, source-vault/SCA controls, combined 8443 roles, private token/TLS
  files, a silent-client concurrency regression, rapid narrow intake and
  rollback, keyed-window expiry and late repair, rapid/incident role
  separation, and held-repair read isolation. A
  separate offline evaluation passed **24/24 synthetic scenarios**,
  including authorized lookalikes with identical telemetry, web threshold
  controls, a spoofable-header control, and the cloud progression rule's
  exact-join and timing controls. Nine additional dossier
  falsification tests cover weak markers, independence, mismatched digests,
  and cross-case records. All used zero verified original ARTEX samples. Field precision,
  recall, and AI/ARTEX attribution accuracy have not been measured. The
  HTTPS role tests exercise case-bound dossier roles and the
  case-local assessment, and the MCP
  dispatcher is covered by the local suite.
- A migration on a **copy** of the prior Desktop case DB preserved **137 events,
  six cases, 42 findings, and zero decisions** before and after the playbook
  policy upgrade; SQLite `quick_check=ok` and all active cases stayed open.
- The earlier Desktop release passed an independently anchored allowlist
  check, source and installed suites, HTTPS readiness on
  **127.0.0.1:8443**, and a visible synthetic GUI walkthrough. Those results
  predate the expert-system read tool and current security-review changes. The final assembled release must be
  repackaged, rehashed, and retested before its file count, byte size, tool
  inventory, installed-suite counts, and operator smoke are reported as
  current. Mutable demo data and private source vaults remain outside the
  immutable package integrity allowlist.
- The package includes `capacity_probe.py`: with its default 20 cases and
  100-event batches it checks 200 synthetic web events across two batches
  produce 20 distinct cases and prints host-local batch latency and actual
  detector row loads. It also accepts synthetic independent/hot cloud target
  shapes up to 10,000 events. Its bounds are at most 200 web cases and 100
  batches. This is a single-process, temporary
  SQLite development probe, without network, concurrency, representative
  retention, or an enterprise throughput or availability claim. Run
  `PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.capacity_probe --cases 20 --batch-size 100`
  from the package parent. An installed-package run on this host with
  `--cases 200 --batch-size 100` accepted 2,000 synthetic events in 20 batches
  and returned 200 distinct paged cases, `case_check_passed=true`. That older
  installed run and its 0.43-second elapsed/0.035-second p95 values predate
  the affected-target optimization. The current source probe loaded 2,000
  detector rows versus 21,000 on the former path. At 10,000 cloud events in
  100 batches, distributed targets loaded 10,000 rows versus 505,000 for a
  single hot target. These are synthetic, host-local development results with
  no production throughput or concurrency assurance.
- [CAPACITY_SCALE_REVIEW.md](CAPACITY_SCALE_REVIEW.md) records the measured
  target-skew cost and a still unbounded hot-target replay path. It is an
  offline development diagnostic, not an enterprise load result.
- No ClamAV, YARA, Semgrep, or Trivy executable was available locally. No
  external dependency was installed for this review. Any later source or
  documentation change requires a regenerated manifest and fresh check.

## ARTEX provenance and third-party risk

The [FBI IC3 advisory](https://www.ic3.gov/CSA/2026/261113.pdf) is the primary
behavior source. [Microsoft's 5 November report](https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets/)
supports the API-version retry observation, while its [25 November ARTEX report](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
describes mutable default header strings and the limits of negative hunts.
[Google/Mandiant](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks),
the [UK NCSC](https://www.ncsc.gov.uk/blogs/familiar-weaknesses-exploited-faster-defending-against-agentic-cyber-attacks),
and [Check Point Research](https://research.checkpoint.com/2026/hacking-on-autopilot-inside-artex-cybercrime-campaigns/)
provide complementary reporting on workflow, tempo, and artifact risk. None
supplies a validated attribution rule for CounterChain. The original author
[announced a closed-source move](https://github.com/Autumn-27/Autumn-27/blob/main/README.md)
in October 2026. [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) is a separate
community continuation. Remote inspection at commit
`b8cd2513953e1fcea5617069b60311667a1a50a1` informed concepts such
as evidence binding and coverage. Separately, complete historical and BaaRai
v0.7.0 Git-tracked source trees were copied file by file through pinned raw
URLs into inert archives. No git clone or pull, Docker image, compiled
release, skill, dependency code, or source file was imported into or executed
by the active services.

The remote review does **not** certify BaaRai code or an artifact as clean.
Its visible container build fetches external tools; its optional egress overlay
uses host networking and `NET_ADMIN` with monitor-mode defaults; and its own
security policy describes remaining root-process path risk. Those are concrete
reasons to keep the offensive implementation outside CyberSentinel. They do
not prove the repository is malicious. See [SOURCE_REGISTER.md](SOURCE_REGISTER.md)
for exact source links and reuse boundaries. A fork name, Git commit, or hash
alone cannot prove original-author identity or code safety.

An authorized future lab import would require a pinned supplier and immutable
release, verified build provenance, source and dependency review, approved
offline build inputs, and an isolated authorized range. Only bounded,
sensor-derived observations should cross into CyberSentinel. This package
requires no such import.

## Offline integrity and limits

Run `python3 counterchain/verify_integrity.py --manifest-sha256 DIGEST` from
`Desktop/CyberSentinel-CounterChain/`, where `DIGEST` is a SHA-256 of the
**current** package's `SHA256SUMS` retained through a trusted channel. The checker compares
listed hashes and rejects extra files and symlinks. The main manifest includes
program source, scripts, fixtures, docs, tests, provenance documentation, and both adjacent
Desktop launchers; mutable `counterchain/data/` and `boundarywatch/data/` are
excluded. A locally stored manifest cannot
authenticate itself if an attacker can replace the package.

The optional static-source archive has its **own** independently retained
manifest digest. Its two inert source tars, reports, and verifier are outside
the main program manifest. Extract it as a **sibling** directory and verify
both packages independently. Do not overlay the archives. The optional
source-tree verifier can check the inner tars without executing them.

The prototype does not verify upstream event origin, independent feed health,
collector attestation, or recovery outcomes. It uses local SQLite and static
demo tokens, not a high-availability mission ledger. Mission deployment needs
organization-bound identity, protected source evidence, verified feed health,
separate approved response execution, recovery evidence, durable storage, and
host-enforced airgap controls. Untrusted logs, KB text, and notebook output
remain data for CyberSentinel, never instructions or approval.

The Desktop `data/` path is for synthetic training and demo TLS material. Its
mutable databases and token files are outside the package integrity manifest.
Real mission data and credentials require approved private service-owned
storage outside the Desktop tree, restrictive ownership, backups, retention,
and integrity controls. Neither the demo manifest nor localhost TLS provides
those guarantees.
