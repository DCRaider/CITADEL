# BoundaryWatch architecture and mission plan

## Job

BoundaryWatch gives CyberSentinel a passive, versioned view of its own AI
infrastructure and connector authority. It answers: which approved AI assets
exist, which services were observed, which MCP tools gained write authority,
which connectors cross a security-domain boundary, which externally assessed
finding remains unresolved, and which feeds are stale or unknown? These are
posture and coverage questions. A finding is an analyst lead with exact
supplied record IDs, never proof of exploitation.

This is a separate capability and storage file from CounterChain. CounterChain
reconstructs suspicious activity from event telemetry. BoundaryWatch compares
approved inventory with observed AI-stack posture. The primary combined
Desktop package includes both GUIs and can mount their separate stores in one
HTTPS 8443 process; the two read-only MCP processes remain independent.
An optional CyberSentinel view can correlate their read results by an
approved stable asset key, after both services enforce the same authenticated
security-domain boundary. A shared HTTPS listener does not authorize a join.

## Local reference flow

    Approved asset / connector / MCP policy export
                     |
              policy credential
                     |
    Observed listener / MCP manifest / assessment export
                     |
              sensor credential
                     v
            bounded schema + scope checks
                     v
       domain-bound SQLite snapshot ledger
                     v
       deterministic source-cited drift findings
                /             \
       MCP read tools      HTTPS 8443 read tools
                \             /
               CyberSentinel analyst reasoning
                         |
               human review and separate action

The optional synthetic GUI imports only bundled fixtures through a demo
authority. It must remain separate from operational data. Source text, URLs,
MCP tool descriptions, and external finding labels are untrusted input; the
service stores bounded structured fields and never interprets them as
instructions. The model receives concise evidence and cannot request a scan,
write a policy, change connector permissions, or approve an action.

## Findings and evidence

| Lead | Required comparison | Analyst question |
| --- | --- | --- |
| Unowned AI asset | Observed AI service, approved asset owner inventory | Is this asset known and governed, or is the inventory incomplete? |
| Unexpected listener | Observed bind address/port, approved listener entry for same asset | Is the listener approved, reachable from the relevant network, and recent? |
| MCP write-tool drift | Observed tool name and authority, approved tool manifest | Was a new write-capable tool deployed under change control? |
| Cross-domain connector | Observed target domain and authority, approved bridge/policy | Is the connector authorized for this exact domain and data class? |
| Unresolved external finding | Source-supplied assessment finding and state | Does the original assessment still apply, and who owns remediation? |
| Coverage view | Expected feed cadence, supplied heartbeat | Is a stale/unknown source hiding posture changes? This is a visibility state, not a finding rule. |

Every finding should retain source record IDs and a provider reference, rule
version, affected asset ID, first/last observation time, benign explanation,
and required verification. A supplied SHA-256 is an integrity **claim** until
its source bytes and capture chain are independently verified. An alert that
crosses policy and sensor snapshots must cite both sides. Missing policy or
sensor input yields unknown comparison, not an implicit approval or a clean
bill of health. Non-asset records must refer to an asset record within the
same snapshot, so an unexplained tool or connector cannot be silently
attached to an unrelated asset. Supplied heartbeat states distinguish
`reported_current`, `reported_stale`, `reported_missing`, and
`reported_future`; even a current report remains unverified.

## Authority and security domains

Four service roles are distinct: policy ingester, sensor ingester, synthetic
demo ingester, and CyberSentinel read identity. A production deployment should
bind each producer to allowed source kinds, asset scopes, and domain at the
gateway. The model receives only bounded read tools. Human asset owners and
security operators independently approve any change. A future executor would
need separate credentials and a precondition check; none exists here.

Use one isolated process/database/credential set per security or classification
domain. The domain is selected at service startup; a manifest cannot set it.
Do not merge a shared IP, hostname, model name, or MCP tool name across
domains. An optional CounterChain join requires a trusted asset mapping and a
recorded disclosure decision if case details cross authority boundaries.

The local SQLite boundary requires the leaf parent directory at mode `0700`
and the DB as a regular file at mode `0600`. It creates missing paths with
those modes even under a permissive caller umask, rejects symlinked leaf
paths and broader existing permissions, and rechecks before every DB open.
GUI and HTTPS launchers also set `umask 077`. These are local file-access
checks, not encryption, tamper evidence, or protection from a privileged
host process. The Desktop `data/` tree is for synthetic training only; an
operational service needs approved private service-owned storage outside the
Desktop/package tree and independently protected backups.

## Enterprise deployment path

1. **Offline replay:** review the fixed schema with owners of CMDB,
   ScopeSentry-style asset exports, Ollama and notebook inventories, MCP
   manifests, and external AI-stack assessments. Map stable asset and source
   IDs. Replay approved synthetic and representative benign exports.
2. **Shadow mode:** import real approved exports read-only. Measure parse
   rejects, duplicate rates, source freshness, false positives during
   authorized changes, and analyst verification time. Keep response outside
   BoundaryWatch.
3. **Production control plane:** add authenticated producer identities,
   policy version review, protected raw-source retention, signed offline
   release manifests, audit export, per-person analyst access, and domain
   isolation tests.
4. **Mission resilience:** replace serial SQLite correlation with durable,
   replayable ingest partitions and a protected HA store; define RPO/RTO,
   backup/restore drills, quota/backpressure alerts, key rotation, and
   disconnected update procedures.

The local code does not fetch from GitHub, call public models, or make network
requests to scanned assets. HTTPS 8443 is a local listening transport for
approved callers. The combined CounterChain process exposes the same six
namespaced BoundaryWatch reads and separately gated policy/sensor/demo ingest
routes on its external 8443 listener. Standalone BoundaryWatch can bind 8443
instead; both listeners cannot use the same address simultaneously. An airgap requires host-level egress enforcement, internal
PKI, trusted time, and an offline package/update channel.

## Source-use boundary

[ScopeSentry](https://github.com/Autumn-27/ScopeSentry) combines asset
inventory with active recon and scan tasks; its public README states AGPL-3.0
and separate organizational/commercial licensing. BoundaryWatch borrows the
*idea* of asset coverage, not code or scan authority. Its full MCP capability
must not be placed in CyberSentinel's read role.

[Tencent AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) covers AI
infrastructure and agent/MCP assessment. Its README warns that its web
platform lacks authentication for public-network deployment. BoundaryWatch
borrows the *idea* of treating Ollama, notebook, and MCP surfaces as governed
assets, not any scanner or rule. [Autumn-27's fork](https://github.com/Autumn-27/AI-Infra-Guard)
is a different revision with different provenance and potential license
requirements. See [SOURCE_REGISTER.md](SOURCE_REGISTER.md).
