# CITADEL development workflow

The [REA repository at commit
`6053481d47c518af7de8e6a88a3579f1f95e7851`](https://github.com/morluto/rea/tree/6053481d47c518af7de8e6a88a3579f1f95e7851)
was reviewed as a **development-only process reference**. CITADEL does not
install, import, execute, or copy REA code. REA is not a runtime dependency,
model tool, sensor, or source of ARTEX attribution.

CounterChain development uses an independently written, reviewable loop:

1. State the analyst question and the defensive decision it informs.
2. Record evidence provenance, missing observations, and authorized
   explanations before designing a detector or model tool.
3. Fix a bounded input/output and authority contract. Keep source text as
   data; let the CyberSentinel harness read through MCP stdio or the HTTPS
   tool API on port 8443 without ingest or response credentials.
4. Add targeted boundary tests for the proposed rule, trust boundary,
   false-positive lookalike, and fail-closed behavior.
5. Verify the exact offline package, its immutable manifest, and the
   presentation workflow before an operator deploys it.

`OPEN_DEMO.html` is a standalone, offline presentation and training simulator
for human analysts. It does not expose MCP/HTTPS tools, run the Python service,
write mission cases, or prove real ARTEX detection parity.
