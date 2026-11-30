# ARTEX Mirror validation record

Updated 30 November 2026 against the current CounterChain source and public
source material. The purpose was to answer whether this capability is ARTEX
software and to exercise its local defensive paths. Final installed-package
integrity and GUI checks follow the last source rebuild.

## Answer

**The CounterChain defensive runtime does not execute the ARTEX framework.**
It is an independently written Python defensive mirror of behaviors reported
for ARTEX. A separate **optional static-source archive** contains complete
inert Git-tracked source snapshots for historical commit `e6ec569` and
BaaRai v0.7.0 with their review reports and verifier. The main program
package contains none of those `reference_artifacts/` files.
There is also an optional metadata-only source vault. No ARTEX Go source,
offensive agent runner, binary, container, skill bundle, or third-party ARTEX
dependency is imported into the running defender. The historical snapshot is
not proof of an authenticated original release. Complete source copying and
static manifest inventory are not a dependency review, safe build, or malware
clearance.

The concise [ARTEX framework identity decision](ARTEX_FRAMEWORK_IDENTITY.md)
separates verified source snapshots, executable runtime, and field attribution.
The new ARTEX Expert System encodes fixed defender knowledge from the source
trace and public reports into bounded, cited case-local inference cards. It
does not make the offensive Go framework an active component, inherit its
planner or tools, or assert that a field case came from ARTEX. Its source
claims distinguish implemented capability, reported behavior, and local
CounterChain correlation.

The [FBI IC3 FLASH-20261113-001](https://www.ic3.gov/CSA/2026/261113.pdf)
describes ARTEX as an LLM-driven offensive framework and reports rapid cloud
capability checks, blob tests, and sequential API activity.
[Microsoft's 5 November report](https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets/)
reports HTTP 400 cloud API attempts followed by HTTP 200 after an API-version
change; its [25 November report](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
describes changing infrastructure and mutable default header strings.
[Google/Mandiant](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks),
the [UK NCSC](https://www.ncsc.gov.uk/blogs/familiar-weaknesses-exploited-faster-defending-against-agentic-cyber-attacks),
and [Check Point Research](https://research.checkpoint.com/2026/hacking-on-autopilot-inside-artex-cybercrime-campaigns/)
corroborate the broader agentic-threat context and response concerns. The
[original author's notice](https://github.com/Autumn-27/Autumn-27/blob/main/README.md)
states that ARTEX moved closed source in October 2026. The
[BaaRai repository](https://github.com/BaaRai/ARTEX) describes itself as a
divergent community continuation, while
[jiwoochris/artex-global](https://github.com/jiwoochris/artex-global) is a
separate localized continuation. Neither authenticates the withdrawn
original. Neither public continuation has been imported into or executed by
the CounterChain runtime; a pinned BaaRai source tree is retained as inert
reference data. CounterChain's FBI-derived and Microsoft
retry thresholds are local analytic choices, not vendor-issued signatures.
The [Microsoft 25 November Sentinel web hunt](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
groups by `ClientIP`, `LogSource`, and fixed one-minute bins, seeking at least
100 distinct URL paths and 50 HTTP client errors; its query separately flags
reported default user agents. CounterChain's adapted rule uses an inclusive
sliding 60-second window for one source IP, target, feed, and supplied source
index/type, requires explicit HTTP 4xx status, and cites a bounded witness.
Those joins and window semantics are local design choices, not an exact copy
of the Microsoft query. Authorized crawlers, scanners, and shared egress can
match. No rule proves ARTEX or AI use.

## Attribution and variant limits

The public reporting supports a hierarchy of **evidence types**, not a public
test that names the exact ARTEX build behind a victim-side event. This review
found **no clean release digest or signed release for the withdrawn original ARTEX**
and no published victim-side marker that separates original ARTEX from the
BaaRai continuation. The [original author's dated notice](https://github.com/Autumn-27/Autumn-27/blob/main/README.md)
says public updates stopped on 8 October; [Google/Mandiant](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)
reports that the original repository was removed in October and that forks and
other variants proliferated. The [BaaRai README](https://github.com/BaaRai/ARTEX#about-this-project)
calls its project a divergent community continuation. Its pinned
[Go module](https://github.com/BaaRai/ARTEX/blob/b8cd2513953e1fcea5617069b60311667a1a50a1/go.mod)
retains `module github.com/Autumn-27/artex` while replacing the original Norma
dependency with `github.com/BaaRai/Norma v0.4.12`. **That module name does not
establish original-author lineage.** The substantive BaaRai remote review was
pinned to [`b8cd2513953e1fcea5617069b60311667a1a50a1`](https://github.com/BaaRai/ARTEX/commit/b8cd2513953e1fcea5617069b60311667a1a50a1);
later main metadata was viewed at [`256e16ac1646f98366b35896c445ebee44e166d5`](https://github.com/BaaRai/ARTEX/commit/256e16ac1646f98366b35896c445ebee44e166d5),
without a full new code audit. The [v0.7.0 release](https://github.com/BaaRai/ARTEX/releases/tag/v0.7.0)
points at `22ae88a`; its advertised assets and attestations were not obtained
or independently checked.

The pinned v0.7.0 [Go module](https://github.com/BaaRai/ARTEX/blob/22ae88afabf66e47e73644a0528d8b427c4c80b8/go.mod)
declares 72 `require` records and replaces `Autumn-27/norma` with
`BaaRai/Norma v0.4.11`; the later reviewed main uses v0.4.12. The
[web package manifest](https://github.com/BaaRai/ARTEX/blob/22ae88afabf66e47e73644a0528d8b427c4c80b8/web/package.json)
declares 23 runtime and 14 development packages, and the
[API-recon manifest](https://github.com/BaaRai/ARTEX/blob/22ae88afabf66e47e73644a0528d8b427c4c80b8/skills/api-recon/scripts/package.json)
declares one package. These are declaration counts from remote read-only
inspection, **not unique resolved dependency counts**. The pinned
[Dockerfile](https://github.com/BaaRai/ARTEX/blob/22ae88afabf66e47e73644a0528d8b427c4c80b8/Dockerfile)
pins digests for selected downloaded CLI/Node artifacts and uses
`npm ci --ignore-scripts`, but still has mutable base-image tags and build-time
network resolution for Go/npm, apt, pip/BBOT, browser components, and other
tools. No BaaRai v0.7.0 release SBOM, lockfile resolution, downloaded package,
container layer, build attestation, or offline advisory snapshot was verified
in this review. Dependency closure and a reproducible airgapped build remain
unproven; a manifest inventory alone cannot clear vulnerabilities or implants.

| Evidence available to an investigator | Supported interpretation | Limit |
| --- | --- | --- |
| Protected binary, image, archive, or console export with exact digest and custody, compared with an independently verified build/release | May support a specific build or fork claim. [BaaRai v0.7.0](https://github.com/BaaRai/ARTEX/releases/tag/v0.7.0) advertises checksums, an SBOM, and build attestations for its own release workflow. | No BaaRai asset or attestation was verified in this review. A GitHub-verified release commit is not proof that the tag or every asset was signed; a valid BaaRai build attestation would not establish original-author provenance or safety. |
| Operator console tasks, prompts, model configuration, and agent traces tied to protected victim records | Stronger ARTEX-family evidence than timing alone. [Check Point](https://research.checkpoint.com/2026/hacking-on-autopilot-inside-artex-cybercrime-campaigns/) analyzed exposed console databases; the [FBI Flash, p. 8](https://www.ic3.gov/CSA/2026/261113.pdf) requests console/configuration/source and LLM egress evidence. | A console label or export without collection provenance may be altered; the records still need a verified build mapping to name a variant. |
| `artex-enrich/*` short title-enrichment GET, `norma/*` built-in WebFetch, `artex-probe-*` filenames, or `ArtexProbe` account naming | Published ARTEX-family hints for an analyst to correlate with other evidence. Sources: [Microsoft, *Identifying ARTEX network activity*](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) and [Google/Mandiant, *ARTEX Framework*](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks). | Header behavior depends on build and request path: [ThreatDefence's secondary source review](https://threatdefence.com/article/artex-source-code-signals-deep-hunting) reports a Go default enrichment header in the build it studied and `artex-enrich/1.0` in a renamed-build lab. Strings are mutable or spoofable and may be copied by forks. `norma/*` is a shared harness clue; none identifies original versus BaaRai. CounterChain records headers and reported names only as cited context; a URL basename does not prove a file exists and an actor string does not prove account creation. None creates an attribution verdict. |
| Panel version tags such as `dev`, `sco-fix2`, `dev-db-resilience-20261031`, or `0.3.15-pro.*` | [Check Point's *Version Statistics*](https://research.checkpoint.com/2026/hacking-on-autopilot-inside-artex-cybercrime-campaigns/) uses unusual tags plus hosting evidence to cluster deployments. | Check Point explicitly says a shared tag alone is not unique identification; the common `dev` tag is particularly weak. A displayed tag is not a verified binary digest. |
| Rapid probes, cloud API retries, identity pivots, or historical ARTEX-server IPs | Leads for evidence preservation and ordinary intrusion review. [Microsoft's 6 November IOC table](https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/) and [FBI Flash, pp. 6 and 13](https://www.ic3.gov/CSA/2026/261113.pdf) give time-bound campaign context. | Other agents and approved automation can reproduce the behavior; IPs rotate or are reassigned. These observations cannot establish AI use, ARTEX use, or a build variant. |

The pinned historical source **implements** an HTTP title probe that would set
`artex-enrich/1.0`, but a whole-tree Go call-site trace found no production
call to `ProbeSite` or `ResolveDomain` in either packaged revision. BaaRai
v0.7.0 implements the GET/title path without an explicit user-agent assignment.
These facts do not negate Microsoft's observations of other builds; they mean
the header cannot be asserted as emitted by the two pinned trees. See the
[source trace](ARTEX_SOURCE_TRACE.md) for exact paths and the control-flow
boundary. The cloud capability → privilege → secret-read correlation is an
**intelligence-informed defensive hypothesis**, not a fixed program in the
inspected ARTEX source or a method of attributing AI use.

Microsoft also lists the antivirus label `Behavior:Win64/ArtexAI` in its
[25 November report](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/).
It is a vendor detection label, not a published clean original executable hash
or variant-specific release marker. Check Point's infrastructure section gives
an 8 September deletion date that conflicts with its own earlier 8 October
statement and the original author's notice; this report uses the supported
October withdrawal without claiming an exact repository deletion day.

### Historical source snapshot and provenance limit

GitHub commit metadata resolves
[`e6ec56999175509551a1e43a3ee3b053d0941bd9`](https://github.com/Hinln/ARTEX/commit/e6ec56999175509551a1e43a3ee3b053d0941bd9)
in four retained histories:
[Hinln/ARTEX](https://github.com/Hinln/ARTEX/commit/e6ec56999175509551a1e43a3ee3b053d0941bd9),
[acheong08/artex](https://github.com/acheong08/artex/commit/e6ec56999175509551a1e43a3ee3b053d0941bd9),
[RuoJi6/ARTEX](https://github.com/RuoJi6/ARTEX/commit/e6ec56999175509551a1e43a3ee3b053d0941bd9), and
[failsafe-security/artex](https://github.com/failsafe-security/artex/commit/e6ec56999175509551a1e43a3ee3b053d0941bd9).
Each resolves to tree SHA `bcee5171ddb6ce4d8daacbd13b6b36d5f7601b2b`;
GitHub marks the commit **unsigned** in all four. This establishes identical
Git source bytes **at that pinned historical revision**. It does not show that
any later branch, release binary, container image, dependency set, or deployed
system has those bytes. The commit's `Autumn-27` author/committer fields are
unauthenticated Git metadata, and the identity behind the RuoJi6 account has
not been confirmed. The [RuoJi6 `v0.3.15` tag object](https://api.github.com/repos/RuoJi6/ARTEX/git/tags/2c46a035892c77a1125bccf4c7dd7032230dffd6)
is also unsigned and points to a later commit, not `e6ec569`. Therefore, this
snapshot is a historical comparison anchor rather than an authenticated
original-author release or a clean-code certificate.

The [Core-RCE/ARTEX-original-version README](https://github.com/Core-RCE/ARTEX-original-version/blob/main/README.md)
calls its own baseline **0.3.7**, at `v0.3.7-10-gdc46457`; it does **not**
establish a 0.3.15 baseline. The cited
[`dc4645753c17e7b1044676959eaa46bc84e8bbb2`](https://github.com/Core-RCE/ARTEX-original-version/commit/dc4645753c17e7b1044676959eaa46bc84e8bbb2)
commit also appears in [Hinln's retained history](https://github.com/Hinln/ARTEX/commit/dc4645753c17e7b1044676959eaa46bc84e8bbb2)
with the same tree SHA `1fdc19cca19645b52c08d18820dc09aa2157ac5e`;
the commit is unsigned. Core-RCE's claim of an unmodified original is
self-asserted. [BadByte's copycat investigation](https://badbyte.io/artex-backdoor-docker-image/)
found a backdoor in a modified Docker image/binary reached through a lookalike
Compose file. That report is evidence about that **separate image**, not a
finding that any of the four matching source mirrors contains the implant.
Likewise, source-tree equality cannot clear an independently built binary or
image. There is no signed original release or trusted build relation here to
bridge that gap.

### Other public copies and code-reuse boundary

At pinned main [`06b36d7219244c5e2b6467394f60eca160c785cf`](https://github.com/jiwoochris/artex-global/commit/06b36d7219244c5e2b6467394f60eca160c785cf),
the separate `jiwoochris/artex-global` edition has upstream Git history, but
no demonstrated current original-author endorsement. Its visible
[v0.3.15-global.1 release](https://github.com/jiwoochris/artex-global/releases/tag/v0.3.15-global.1)
points at `d6964594a0221cd921b85056d604bce9d8ce54df` and is
[17 commits behind reviewed main](https://github.com/jiwoochris/artex-global/compare/v0.3.15-global.1...06b36d7219244c5e2b6467394f60eca160c785cf).
Main therefore cannot establish what that release image contains. The
[Dockerfile](https://github.com/jiwoochris/artex-global/blob/06b36d7219244c5e2b6467394f60eca160c785cf/Dockerfile)
uses a NodeSource `curl | bash` installer, mutable `@latest` Playwright
packages, and Chromium download. The
[installer](https://github.com/jiwoochris/artex-global/blob/06b36d7219244c5e2b6467394f60eca160c785cf/install.sh)
offers Docker's `curl | sh` installer and a Docker-group grant. The
[Compose file](https://github.com/jiwoochris/artex-global/blob/06b36d7219244c5e2b6467394f60eca160c785cf/docker-compose.yml)
defaults to a mutable `latest` image with writable data/skills mounts and
service secrets; it binds the service to loopback by default but does not set
a non-root user or read-only filesystem. Its authenticated, admin-initiated
[self-update path](https://github.com/jiwoochris/artex-global/blob/06b36d7219244c5e2b6467394f60eca160c785cf/selfupdate/stage.go)
checks a ZIP against a checksum from the same release and then
[executes the candidate binary for a smoke test](https://github.com/jiwoochris/artex-global/blob/06b36d7219244c5e2b6467394f60eca160c785cf/selfupdate/bootstrap.go#L168-L204).
These are concrete supply-chain and privilege concerns, **not evidence of a
Trojan**. No jiwoochris archive, image, or executable was obtained or run.

The same pinned fork's [guard](https://github.com/jiwoochris/artex-global/blob/06b36d7219244c5e2b6467394f60eca160c785cf/guard/guard.go#L1-L98)
says its RoE authorization scope was removed and destructive/exfil gates now
depend on operator-editable database rules. Its
[interceptor](https://github.com/jiwoochris/artex-global/blob/06b36d7219244c5e2b6467394f60eca160c785cf/intercept/intercept.go#L157-L265)
defaults to a subset of tools, skips invalid regex rules, and can skip
interception on a cold-cache `IsToolEnabled` DB read failure; `Match` separately
asks on a read failure **if reached**. The optional fallback judge defaults
off with `allow` as its failure action, and a [seeded exfil rule](https://github.com/jiwoochris/artex-global/blob/06b36d7219244c5e2b6467394f60eca160c785cf/db/db.go#L535-L543)
is disabled by default. These are policy-boundary limitations in a publicly
visible offensive framework, not evidence of a hidden implant or a tested
exploit. They are reasons to keep CyberSentinel's authority controls separate.

The [ThreatDefence hunting guide](https://threatdefence.com/article/artex-agentic-attack-framework-detection-hunting),
by Anton Guzhevskiy, was published 16 November and updated 21 November. It
aggregates FBI, Microsoft, Google, and other reports and offers example hunts
for fixed-rhythm sprays, Graph volume, role changes, and multiple client
families. Its query thresholds are secondary tuning candidates, not proven
ARTEX signatures or CounterChain field benchmarks. The guide says many
branded user agents were chosen at runtime and can change. Its reference to a
BadByte backdoored Docker image concerns a **different copycat**, not evidence
that the historical source mirrors, public continuations, or CounterChain are infected.

[BaaRai's AGPL-3.0 license](https://github.com/BaaRai/ARTEX/blob/256e16ac1646f98366b35896c445ebee44e166d5/LICENSE)
permits copying and modification under conditions, including corresponding
source duties for covered modified network software. Wholesale reuse of the
runtime would bring offensive execution and dependencies into CyberSentinel.
Selective reuse of an inert document or data file would not automatically
import that executor, but still needs file-specific provenance, license, and
combined-use review. CounterChain's defensive runtime implements public
behavior ideas independently; a separately retained source snapshot is not
loaded or exposed through its model tools.

## Tests performed

| Check | Result |
| --- | --- |
| Python unit and integration suite | Current source passed **259/259 CounterChain**, **12/12 BoundaryWatch**, and **19/19** final packaging/browser tests, including the data console, bounded SIEM export adapter, two pinned Bitrise indicator catalogs, the research ledger, cited forecast and intent trace, model read tools, training-pack integrity, field-trace validation, offline parity evaluation, Rapid Guard, and held-repair read isolation. The extracted main archive passed its embedded manifest and local console startup checks. Desktop installation and GUI operator smoke are separate acceptance checks. |
| Offline behavior evaluation | Pass: **24/24 synthetic scenarios**. Controls include the Microsoft one-minute web path/4xx hunt, exact threshold misses, source and actor splitting, API enumeration, cloud checks, same-object blob tests, API-version retry, a reported-header-only control, and the new capability-check → privilege-change → secret-read correlation. Five identical authorized lookalikes produced the same behavior findings as their suspicious labels. The evaluation reports **zero verified original ARTEX samples** and does not estimate field precision, recall, or AI/ARTEX attribution accuracy. |
| Detector and model interface inventory | Current source declares **13 deterministic case rules**, five separate Rapid Guard early-lead rules, and **22 read-only CounterChain MCP/HTTPS tools**. These include bounded case/expert assessments, optional rapid and field-parity reads, fixed public incident and training data, separate pinned Bitrise v1.0 and v1.6 indicator catalogs, a 14-source provenance ledger, a cited next-observable-stage forecast, and a case-local intent-artifact trace. The combined HTTPS service adds six namespaced BoundaryWatch reads on **8443** (**28 total**). Source inventory exposes cached metadata only. Public research, rapid leads, a conditional forecast, contextual markers, and an unverified capture report do not prove ARTEX. |
| Fixture inventory | Current source includes **five synthetic JSONL event fixtures**, one synthetic lab-run JSON fixture, and one synthetic attribution-dossier JSON fixture. None is an authentic ARTEX trace. |
| Earlier existing-data migration on a copy | A prior `.6` copy migration preserved 137 events, six cases, 42 findings, and zero decisions with SQLite `quick_check=ok`. This is historical evidence; the current `.8` response-policy upgrade requires a fresh copy migration before claiming record preservation. |
| Independent source-copy check | Fresh GitHub commit/tree responses had no truncated tree and exactly **600** historical and **1,014** BaaRai regular blobs. All copied paths and recomputed Git blob hashes matched; no missing or extra source files. See `INDEPENDENT_TREE_VERIFICATION.json`. The optional source archive’s `verify_copies_offline.py` independently rebuilds both root Git tree IDs from archive bytes and original file modes without extraction or execution. This does not authenticate author identity or prove code safety. |
| Static source intake | Both inert source trees were inventoried, with **910 dependency records each** and build/dependency risk flags. No dependency closure, offline advisory database, original release signature, or malicious-code clearance was established. |
| Prior installed `.7` package and Desktop GUI | Pass: **125 allowlisted files plus SHA256SUMS** (126 immutable files, 32.243 MB) matched the independently retained manifest digest. The installed suites passed **125 CounterChain**, **12 BoundaryWatch**, and **15 packaging** tests; evaluator **24/24**. Verified TLS HTTPS on **8443** listed **18** read tools, and the visible GUI completed its five-phase guided synthetic mission. These are historical `.7` results, not acceptance of the new `.8` release. |

Run the local tests from the source or final package root with
`PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s counterchain/tests -v`.
Run `PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.evaluation` for the
reproducible offline scenario matrix.
For the final installed package, run
`python3 counterchain/verify_integrity.py --manifest-sha256 DIGEST` with an
independently retained SHA-256 of its new `SHA256SUMS`. The mutable SQLite data
directory is intentionally excluded from the package manifest.

## Security and interpretation boundaries

The model-facing MCP and HTTPS interfaces expose reads only. HTTPS uses
separate incident-ingest, lab-ingest, LLM, approver, and verifier credentials.
The lab, dossier, and incident DBs have separate domain bindings. A finding cites
supplied event IDs and source references, but does not authenticate the source
record. Lab manifest hashes prove internal consistency of the supplied
capture, not collector identity or exercise authorization. The dossier's
separate collector and reviewer identities and paired source/custody IDs
support review discipline, but its checks are **reviewer attestations**, not
service-side verification of raw hashes, signatures, or a source record's
relationship to the case. The LLM
and GUI cannot execute ARTEX or containment.

This review tested local code and synthetic evidence. It did not test an
authentic original ARTEX release, BaaRai or jiwoochris binaries, live Splunk/cloud feeds,
or production deployment under load. A source-supplied `user_agent` string,
event ID, object ID, API version, or record digest does not authenticate its
origin. The case assessment explicitly leaves AI and ARTEX use unproven. This
review cannot certify a third-party
distribution as free of malicious code. Native feed mapping, organization
identity, protected source evidence, HA storage, response execution, and
independent recovery verification remain deployment work.

See `SOURCE_REGISTER.md` for exact third-party provenance and
`SECURITY_VALIDATION.md` for the package trust review.
