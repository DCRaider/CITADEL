# ARTEX source trace for CounterChain detection

Read-only static review, 28 November 2026. This note traces two **inert**
Git-tracked source snapshots carried with the offline package. The
[framework identity decision](ARTEX_FRAMEWORK_IDENTITY.md) summarizes what
their verification can and cannot establish:

| Snapshot | Retained revision | Git tree | Scope |
| --- | --- | --- | --- |
| Historical mirror | [`e6ec56999175509551a1e43a3ee3b053d0941bd9`](https://github.com/Hinln/ARTEX/commit/e6ec56999175509551a1e43a3ee3b053d0941bd9) | `bcee5171ddb6ce4d8daacbd13b6b36d5f7601b2b` | 600 Git-tracked files; historical comparison anchor, **not** an authenticated original release. |
| BaaRai v0.7.0 | [`22ae88afabf66e47e73644a0528d8b427c4c80b8`](https://github.com/BaaRai/ARTEX/commit/22ae88afabf66e47e73644a0528d8b427c4c80b8) | `031da25bbe4cfff3e371e20a31f066269c78eaa2` | 1,014 Git-tracked files; a divergent continuation, not proof of original-author provenance. |

The counts and tree values are source-inventory metadata; see
[ARTEX_VALIDATION_REPORT.md](ARTEX_VALIDATION_REPORT.md) for the copy check and
provenance analysis. Both commits are unsigned. Neither tree, its dependencies,
nor a release artifact was executed, built, imported, or declared safe by this
trace. A matching Git tree proves bytes at a revision; it does not authenticate
the original author or any independently built image. Source paths below refer
to the pinned revisions, so later branches may differ.

## Runtime and evidence path shown by source

```mermaid
flowchart LR
    T[Task and LLM profile] --> P[Planner: graph context to intents]
    P --> W[Workers: bound and optional tools]
    W --> X[Target request, if a tool sends one]
    W --> C[Local console activity and traffic capture, if enabled]
    X --> V[Victim web, API, or cloud audit telemetry]
    C -. custody and build mapping needed .-> A[Variant investigation]
    V --> D[CounterChain behavior correlation]
```

Only the target request's **on-wire** form can appear in victim telemetry.
Neither an intent nor a locally recorded finding proves that such a request
occurred.

1. **A task does not necessarily emit traffic.** In the historical tree,
   `Engine.Run` starts one planner loop and configurable worker loops; the loops
   idle until an LLM is configured. A seeded task can skip its first planner
   round. Pause, delete, terminal state, and no-goal conditions also stop work
   ([`server/engine.go:745-776`](https://github.com/Hinln/ARTEX/blob/e6ec56999175509551a1e43a3ee3b053d0941bd9/server/engine.go#L745-L776),
   [`server/engine.go:800-960`](https://github.com/Hinln/ARTEX/blob/e6ec56999175509551a1e43a3ee3b053d0941bd9/server/engine.go#L800-L960)).
2. **The planner chooses work; it does not impose a fixed request recipe.** It
   reads graph and asset context, emits zero or more intents, and wakes on
   changes or a heartbeat. The minimum heartbeat is 600 seconds, but event
   wakes and debouncing can occur between heartbeats
   ([`agent/planner.go:19-22`](https://github.com/Hinln/ARTEX/blob/e6ec56999175509551a1e43a3ee3b053d0941bd9/agent/planner.go#L19-L22),
   [`server/engine.go:779-913`](https://github.com/Hinln/ARTEX/blob/e6ec56999175509551a1e43a3ee3b053d0941bd9/server/engine.go#L779-L913)).
   BaaRai's planner prompt explicitly distinguishes parallel independent
   directions from serial dependent steps and limits one dispatch batch to four
   intents; this is an instruction to a model, not a guarantee of victim-side
   cadence ([`agent/planner.go:446-454`](https://github.com/BaaRai/ARTEX/blob/22ae88afabf66e47e73644a0528d8b427c4c80b8/agent/planner.go#L446-L454)).
3. **Workers can issue a range of tools.** The historical worker is given graph
   write-back tools, host-provided tools, and default file/Bash tools. Extra
   skills or MCP tools are added only when made visible/configured, and the
   database tool registry can filter built-ins
   ([`agent/worker.go:361-381`](https://github.com/Hinln/ARTEX/blob/e6ec56999175509551a1e43a3ee3b053d0941bd9/agent/worker.go#L361-L381),
   [`agent/assembly.go:26-67`](https://github.com/Hinln/ARTEX/blob/e6ec56999175509551a1e43a3ee3b053d0941bd9/agent/assembly.go#L26-L67)).
   `runIntent` passes each claimed intent to a worker and can retry model
   errors. Thus actions depend on goal, model, tool bindings, network, and
   operator, and cannot be inferred from the repository alone
   ([`server/engine.go:982-1043`](https://github.com/Hinln/ARTEX/blob/e6ec56999175509551a1e43a3ee3b053d0941bd9/server/engine.go#L982-L1043)).
   A generic HTTP path **is** registered: historical worker sessions enable
   `WebFetch` ([`agent/worker.go:429-441`](https://github.com/Hinln/ARTEX/blob/e6ec56999175509551a1e43a3ee3b053d0941bd9/agent/worker.go#L429-L441));
   BaaRai explicitly appends a scoped `WebFetch` tool to worker sessions
   ([`agent/webfetch.go:13-30`](https://github.com/BaaRai/ARTEX/blob/22ae88afabf66e47e73644a0528d8b427c4c80b8/agent/webfetch.go#L13-L30),
   [`agent/worker.go:616-627`](https://github.com/BaaRai/ARTEX/blob/22ae88afabf66e47e73644a0528d8b427c4c80b8/agent/worker.go#L616-L627)).
   A model still has to call it. Capture and global-proxy settings change its
   route ([BaaRai `server/manager.go:863-877`](https://github.com/BaaRai/ARTEX/blob/22ae88afabf66e47e73644a0528d8b427c4c80b8/server/manager.go#L863-L877));
   the external Norma dependency owns the underlying HTTP client.
4. **Internal records are useful only with custody.** A worker can register
   assets and endpoints with URL/method in its own store
   ([`agent/tools_insert.go:121-195`](https://github.com/Hinln/ARTEX/blob/e6ec56999175509551a1e43a3ee3b053d0941bd9/agent/tools_insert.go#L121-L195),
   [`agent/tools_insert.go:322-329`](https://github.com/Hinln/ARTEX/blob/e6ec56999175509551a1e43a3ee3b053d0941bd9/agent/tools_insert.go#L322-L329)).
   It can also record a finding and optionally bind independently verified
   traffic references; missing capture is explicitly permitted
   ([`agent/tools.go:1219-1264`](https://github.com/Hinln/ARTEX/blob/e6ec56999175509551a1e43a3ee3b053d0941bd9/agent/tools.go#L1219-L1264)).
   The harness emits tool-use/result activity in its console and audit trace
   ([`agent/capture.go:91-112`](https://github.com/Hinln/ARTEX/blob/e6ec56999175509551a1e43a3ee3b053d0941bd9/agent/capture.go#L91-L112)).
   None of these local records appears automatically in a victim's cloud audit
   or web logs. A preserved console/export can support a variant investigation
   only when linked to target-side events and a verified build artifact.

## What can appear at a defender sensor

| Source fact | Possible observation | Detection limit |
| --- | --- | --- |
| The bundled `api-recon` skill describes static extraction of routes from JavaScript and optional dynamic UI/request capture using local mocks ([historical `skills/api-recon/SKILL.md:6-31,50-76`](https://github.com/Hinln/ARTEX/blob/e6ec56999175509551a1e43a3ee3b053d0941bd9/skills/api-recon/SKILL.md#L6-L76)). | Web/API logs may contain navigation, JS fetches, route probes, status feedback, or subsequent record requests if an operator actually uses that path. | The skill is optional; local mocked requests may never reach the real backend. It explicitly separates route discovery from real-data access. The source **does not establish** a route-discovery → record-enumeration sequence on any victim. |
| The historical `enrich` engine implements asynchronous DNS A/AAAA/CNAME lookup and an HTTP GET/title probe with `User-Agent: artex-enrich/1.0` ([`enrich/enrich.go:63-86`](https://github.com/Hinln/ARTEX/blob/e6ec56999175509551a1e43a3ee3b053d0941bd9/enrich/enrich.go#L63-L86), [`enrich/enrich.go:224-248`](https://github.com/Hinln/ARTEX/blob/e6ec56999175509551a1e43a3ee3b053d0941bd9/enrich/enrich.go#L224-L248)). The BaaRai GET/title implementation has **no explicit UA assignment** ([`enrich/enrich.go:242-265`](https://github.com/BaaRai/ARTEX/blob/22ae88afabf66e47e73644a0528d8b427c4c80b8/enrich/enrich.go#L242-L265)). | A direct invocation could create DNS queries and a short GET to a discovered service. | **Reachability correction:** whole-tree Go call-site search found wiring ([BaaRai `agent/worker.go:527-539`](https://github.com/BaaRai/ARTEX/blob/22ae88afabf66e47e73644a0528d8b427c4c80b8/agent/worker.go#L527-L539), [`server/manager.go:536`](https://github.com/BaaRai/ARTEX/blob/22ae88afabf66e47e73644a0528d8b427c4c80b8/server/manager.go#L536)) but no production call to `ProbeSite` or `ResolveDomain` in either pinned tree; only a BaaRai test directly calls `ProbeSite`. The header is an implemented capability, not demonstrated production traffic at these revisions. It must not trigger an alert or be a required stage. Other releases may differ. |
| BaaRai's recording proxy can forward directly or through a configurable upstream, can pace only marked proxy connections, and can rewrite method, path/query, headers, and body ([`traffic/traffic.go:342-357,498-500`](https://github.com/BaaRai/ARTEX/blob/22ae88afabf66e47e73644a0528d8b427c4c80b8/traffic/traffic.go#L342-L357), [`traffic/pace.go:13-65`](https://github.com/BaaRai/ARTEX/blob/22ae88afabf66e47e73644a0528d8b427c4c80b8/traffic/pace.go#L13-L65), [`traffic/rewrite_hooks.go:375-428`](https://github.com/BaaRai/ARTEX/blob/22ae88afabf66e47e73644a0528d8b427c4c80b8/traffic/rewrite_hooks.go#L375-L428)). | Target-side logs see the on-wire request and exit IP, possibly after proxy transforms. | A default header, source IP, URL string, or fixed timing is mutable. Some traffic can bypass capture. Capture records are actor-side evidence, not proof available to the defender. |

The inspected source has **no hard-coded cloud capability-check → privilege
change → secret-read program** and no guaranteed web-record enumeration
program. Those are valuable *reported behaviors* in the
[FBI Flash](https://www.ic3.gov/CSA/2026/261113.pdf) and
[Microsoft's ARTEX reporting](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/),
not properties the two source trees force every run to exhibit. The external
Norma agent harness is a dependency rather than bundled source, another limit
on proving its exact network defaults from these trees alone.

### Fork and configuration differences that affect signatures

| Behavior | Historical `e6ec569` | BaaRai `22ae88a` | Defensive implication |
| --- | --- | --- | --- |
| Enrichment header | Explicit `artex-enrich/1.0` in the implemented GET path. | No explicit header in the same path. | Header is revision dependent; direct call reachability was not found in either production tree. |
| Request timing | Planner/worker event loops and model/tool delays; no fixed victim request rate in the traced path. | Adds an optional egress governor and proxy pacing for marked connections, with an upper wait bound ([`traffic/pace.go:13-65`](https://github.com/BaaRai/ARTEX/blob/22ae88afabf66e47e73644a0528d8b427c4c80b8/traffic/pace.go#L13-L65)). | Fixed-rate or inter-request-gap tests are fragile. |
| On-wire request fields | Depends on the selected tool and proxy path. | Recording proxy hooks can rewrite method, path/query, headers, and body ([`traffic/rewrite_hooks.go:375-428`](https://github.com/BaaRai/ARTEX/blob/22ae88afabf66e47e73644a0528d8b427c4c80b8/traffic/rewrite_hooks.go#L375-L428)). | Match defender-observed behavior; do not infer the original model instruction from one packet. |
| Skills | Bundles `api-recon`, `scopesentry`, and `playwright-cli` skill files. | Adds `api-security`, `bbot-recon`, `codeaudit`, and other skills. Skill/MCP visibility is configurable. | Skill names describe available capability, not what any specific task executed. |

## CounterChain implementation consequence

Use the existing normalized `web_request`/`api_request` fields (source IP,
target, path, session, HTTP status, user agent) and `cloud_api`/
`cloud_capability_check`/`sensitive_action` fields (actor, action, resource or
object ID, outcome, HTTP status, API version) to ask whether a **bounded,
same-entity progression** occurred. The defensive rule should state the
observed actions and affected resources; its verdict should remain a behavior
lead. The current schema has no DNS event type, so the source's implemented DNS
path is not directly testable with today's CounterChain input. An authorized
crawler, administrator, integration test, or shared egress can generate similar
sequences.

Practical priorities are: preserve precise method/path/status and cloud
operation/resource IDs; join on a stable principal or session when available;
retain raw references and a bounded witness; compare with approved automation;
and distinguish a denied request from a successful data read or state change.
The existing FBI/Microsoft behavior rules fit this approach. A rule should
never elevate a UA/header or internal asset name into an ARTEX attribution
claim. The case-local assessment can present the source evidence, variant
limits, benign alternatives, and missing feeds to the CyberSentinel LLM. The
LLM can recommend protect, detect, respond, and recover steps; any containment
action needs normal operator approval and separate trusted execution.

A cloud capability-check → privilege-change → secret-read correlation is an
**intelligence-informed hypothesis**, not a source-defined ARTEX sequence.
Label it as such in rule metadata and demos, and require the same actor and
target with ordered, successful downstream actions before calling it a
progression. Its detection cannot establish that an LLM or ARTEX caused the
activity.

## Static-review verification and limits

This review used bounded file reads and whole-tree text searches on the two
inert copies. It checked planner/worker dispatch, tool registration, enrichment
call sites, API-recon guidance, capture, BaaRai proxy pacing, and request
rewrite. It did **not** run ARTEX, a task, a probe, a script or skill, a model,
or a target test. Negative call-site findings concern these exact Git trees;
reflection, external integrations, historical releases, and later forks are
outside this static trace. This note is a behavior-to-sensor analysis, not an
SCA report or malware clearance.

To reproduce the enrichment reachability check on each unpacked inert tree,
search Go source for `ProbeSite(` and `ResolveDomain(` and inspect every hit.
At the retained revisions, production hits are the method definitions and
interface declarations; `intercept/enrich_probe_test.go` in BaaRai calls the
probe only in a test. This is stronger than spotting a header string, and
weaker than a runtime test of an authenticated release.
