# What “ARTEX is in CounterChain” means

This is a static source and runtime identity decision, reviewed 28 November
2026. It separates three questions that require different evidence.

| Question | Verified result | Boundary |
| --- | --- | --- |
| Are ARTEX-family framework sources retained? | **Yes, separately.** An optional static-source archive carries inert, complete Git-tracked snapshots for the historical mirror at `e6ec56999175509551a1e43a3ee3b053d0941bd9` (600 files; root tree `bcee5171ddb6ce4d8daacbd13b6b36d5f7601b2b`) and the divergent BaaRai v0.7.0 continuation at `22ae88afabf66e47e73644a0528d8b427c4c80b8` (1,014 files; root tree `031da25bbe4cfff3e371e20a31f066269c78eaa2`). Every copied regular Git blob and its original mode reconstruct the pinned tree. The main program package contains none of the source archive files. | Both commits and the BaaRai tag are unsigned. Matching public mirror/fork Git objects establishes snapshot bytes at those revisions; it does not authenticate the withdrawn original author, a release binary, a container image, or a deployment. The archives omit Git history, untracked files, and downloaded dependencies. |
| Does CyberSentinel execute ARTEX? | **No.** CounterChain is independently written Python defensive code. Its model tools read cases, coverage, playbook, profile, dossier, and cached metadata. The optional source archives are inert data at the separate package root; their executable-mode Git blobs were stored non-executable. The defensive twin generates fixed synthetic records. | A separate, authorized lab would need provenance, complete offline dependency closure, built-output review, isolation, and approved scope before running any offensive source. This package supplies no ARTEX runner to the CyberSentinel LLM. |
| Does a case identify an ARTEX or AI operator? | **No.** CounterChain correlates defender-observed behavior and cites supplied event IDs. Original ARTEX use, AI use, and intent remain unproven from victim telemetry here. | Headers, filenames, panel labels, tempo, and cloud action sequences are mutable or shared by legitimate automation. A specific framework/build claim needs protected agent-side or endpoint artifacts with custody and an independently authenticated build comparison. |

Both pinned `go.mod` files declare `module github.com/Autumn-27/artex`;
BaaRai's README explicitly identifies its project as a continuation. These
self-descriptions help identify the *source family* but do not supply a
cryptographic link to the withdrawn original author. A shared Go module path
is not evidence that the BaaRai fork is an original release.

## Reproducible source check

After independently verifying and extracting the optional source archive as
a sibling of the main program, run this read-only verifier from the optional
archive's `CITADEL-ARTEX-static-sources/` root:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 verify_copies_offline.py
```

It reads each tar without extracting or executing members, checks the pinned
archive SHA-256, verifies all per-file SHA-256 and Git blob IDs, and rebuilds
the root Git tree. The independent public-tree comparison record is
`INDEPENDENT_TREE_VERIFICATION.json`; it records
nontruncated commit/tree responses and zero missing or extra tracked source
files. The two copy reports document exact byte and file counts. An
independently retained package-manifest digest is still needed to authenticate
the *distribution* being checked, since a modified package could alter its
own verifier and expected values.

## What the inspected source supports defensively

The planner dispatches work to configurable workers and tool bindings. A
registered generic WebFetch path can produce traffic if a worker calls it;
its on-wire behavior depends on the selected tool, model, configuration, and
proxy path. The source does not force a fixed victim-side attack sequence.
The historical `enrich` implementation defines a GET/title probe with
`User-Agent: artex-enrich/1.0`, but a whole-tree Go call-site search found no
production call to `ProbeSite` or `ResolveDomain` in either pinned tree.
BaaRai does not explicitly assign that header in its equivalent method and
can pace or rewrite requests through its proxy. The implemented probe is not
evidence that either pinned program emitted that header in normal operation.
See [ARTEX_SOURCE_TRACE.md](ARTEX_SOURCE_TRACE.md) for paths and call sites.

The cloud capability-check → privilege-change → secret-read CounterChain
rule is an **intelligence-informed hunt hypothesis**, not a hard-coded ARTEX
program or a framework fingerprint. Its cited witness supports an analyst
review of the observed account and resource, followed by source-record and
authorization checks. Authorized deployment activity can match the same
telemetry. The expert system and LLM must retain these claim levels:

| Claim level | Permitted interpretation |
| --- | --- |
| `source_implemented` | Code for a capability exists in a pinned tree; execution or traffic is not established. |
| `production_call_site_not_found` | A bounded static search found no production caller at these revisions; other releases and dynamic integration remain possible. |
| `reported_behavior` | A cited public advisory or investigation describes activity; this is not proof for a local case. |
| `local_rule` | A fixed CounterChain correlation matched supplied records; only its cited behavior is observed. |
| `reviewer_attested` | A separately recorded reviewer claim exists; the service has not authenticated the raw records or supplier. |

## Source security limits

Static SCA parsed seven selected dependency/build manifests in each tree and
reported 910 declaration records per tree: 53 Go and 857 npm entries in the
historical snapshot, 72 Go and 838 npm entries in BaaRai. These are records,
not unique installed transitive packages. It flagged mutable container
bases, build-time network resolution, an unparsed dependency record, and a Go
module replacement in BaaRai. There was **no offline advisory snapshot, full
transitive dependency closure, executable build, release-asset attestation, or
malware scan**. The `jiwoochris/artex-global` edition was remotely reviewed
as a separate continuation but is not bundled; its build/update and guard
paths have documented security gaps in [SOURCE_REGISTER.md](SOURCE_REGISTER.md).
These observations do not prove a planted Trojan, and they cannot clear any
of the repositories as safe to execute. The defensive runtime keeps all
offensive source outside its imports and model-callable tools.
