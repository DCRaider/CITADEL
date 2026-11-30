# CyberSentinel BoundaryWatch

Both Desktop launchers point into the primary combined
`CyberSentinel-CounterChain` package. Double-click **CyberSentinel BoundaryWatch**, then click
**Load synthetic snapshots**. Review the six source-cited posture leads across
AI assets, Exposure, MCP tools, Connectors, Coverage, and Evidence. The supplied
inventory and observations are synthetic; they do not describe your network.

BoundaryWatch is a separate passive microservice that compares approved AI
asset and connector policy with observed exports. It makes changes in model
tool authority, listeners, cross-domain connectors, and feed coverage visible
to CyberSentinel. It neither scans assets nor executes a response.

The model can access six BoundaryWatch read-only tools through its MCP stdio
process or as namespaced tools on the combined custom HTTPS service at
localhost port 8443. Standalone BoundaryWatch HTTPS also defaults to 8443;
run one listener at a time on a host/address. Policy, sensor, demo-ingest,
and model-read credentials are separate. The demo uses Python's standard library, local SQLite, and no
outbound network calls. An airgap still requires host-level network controls.
The primary combined HTTPS listener is bounded to 32 simultaneous connections,
with a five-second TLS handshake timeout and 15-second socket I/O timeout;
the standalone BoundaryWatch listener remains serial. The bounded listener
does not supply high availability or full denial-of-service protection.
The launchers set `umask 077`; the SQLite parent must be private (`0700`) and
the database a regular private file (`0600`). New paths are created at those
modes, while older permissive or symlinked paths are rejected. Secure older
demo files before relaunching. Keep real mission records and credentials in
approved service-owned private storage outside the Desktop package.

Read `boundarywatch/README.md` for setup and schema,
`boundarywatch/DEMO_SCRIPT.md` for the walkthrough,
`boundarywatch/DESIGN.md` for mission deployment,
`boundarywatch/HTTPS.md` for the transport contract, and
`boundarywatch/SOURCE_REGISTER.md` for the read-only public source review.
`boundarywatch/VALIDATION.md` records source and final installed-package checks.

The running BoundaryWatch service loads or executes no ScopeSentry,
AI-Infra-Guard, or ARTEX code. Findings and capture digests reflect
supplied records. Source identity, exposure, authorization, and field accuracy
require independent validation before operational use.

To check the installed files, run
`python3 boundarywatch/verify_integrity.py --manifest-sha256 DIGEST` from this
package directory with the separately retained SHA-256 of `SHA256SUMS`.
Mutable `boundarywatch/data/` is excluded from that allowlist.
