# BoundaryWatch local validation record

Reviewed 28 November 2026. BoundaryWatch is independently written defensive
code. The running BoundaryWatch service does not import or execute ARTEX,
ScopeSentry, or AI-Infra-Guard source, scanner, container, binary, or
dependency. The public projects in
`SOURCE_REGISTER.md` informed only the selected posture questions.
The private-storage changes described below passed both the source and final
installed package checks.

## Checks performed

| Check | Result |
| --- | --- |
| Unit and integration suite | **11 tests passed** in the source and final installed package for manifest/record bounds, authority and domain separation, replay/conflict/tamper, rule reconciliation, heartbeat labels, MCP/HTTPS roles, private-path creation, and permissive-path denial. |
| Synthetic exercise | Two bundled snapshots with 10 approved and 14 observed records yielded **six source-cited leads** and a reported coverage gap. The inputs are synthetic and source claims are unverified. |
| Transport contract | Six read-only MCP tools and the same six custom HTTPS reads passed local tests. Standalone HTTPS defaults to `127.0.0.1:8443`; the primary combined CounterChain service can expose the six namespaced reads on its own 8443 listener with separate BoundaryWatch policy, sensor, and demo ingest roles. The listeners are mutually exclusive on one host/address. The LLM role cannot ingest, scan, approve, or change policy. |
| Installed package | The final package's **25-file** exact allowlist matched a separately retained SHA-256 digest of `SHA256SUMS`; no unexpected package file or symlink was present. Mutable `boundarywatch/data/` is excluded. |
| Native Desktop walkthrough | The hardened launcher opened the installed GUI. **Load synthetic snapshots** displayed 24 supplied records, six cited findings, and `reported_gap` coverage. The Evidence view showed the selected connector finding's source reference and unverified provenance. |
| Runtime source | No outbound client, scanner invocation, third-party package, or dynamic code execution is present in the service. The local HTTPS adapter is a serial demo server, not a mission availability control. |
| Private storage | The current source creates a missing SQLite parent at mode `0700` and DB file at `0600`; it rejects a symlinked DB or leaf parent, group/world-accessible parent or DB, and rechecks before every DB open. GUI and HTTPS launchers use `umask 077`; Bash syntax passed. This does not encrypt or authenticate stored records. |

Run from the installed package root:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s boundarywatch/tests -v
python3 boundarywatch/verify_integrity.py --manifest-sha256 DIGEST
```

`DIGEST` must come from a separately retained copy of the **current**
`SHA256SUMS` hash. A manifest stored beside its files cannot authenticate
itself if both are replaced. A matching capture digest checks only internal
consistency of supplied JSON, not collector identity or the original source.

This evaluation uses zero live mission assets and no authentic ARTEX trace.
It does not measure field precision, recall, exploitability, or AI/ARTEX
attribution. Confirm listener reachability, asset ownership, approved changes,
MCP authority, and feed health in protected systems before acting on a lead.
