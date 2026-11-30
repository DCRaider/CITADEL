# CITADEL training pack

**CITADEL** means **CyberSentinel Incident Training and ARTEX Defense Evidence
Lab**. Its fixed exercises help CyberSentinel practice defensive reasoning and
help an operator evaluate whether the model cites evidence, tests authorized
alternatives, and respects response authority. **CounterChain** is the
defensive service; **ARTEX Mirror** is its analysis workflow. The exercises
are invented vignettes, not captured ARTEX activity or original source logs.

## Exercise contract

The five IDs are `observe_coverage`, `protect_session_trust`,
`detect_proxy_rotation`, `respond_cloud_secret`, and `recover_key_rotation`.
Each detail includes synthetic fact references beginning with `training:`,
plausible hypotheses including an authorized lookalike, three response
choices, the recommended choice and rationale, verification steps, and a
review rubric with required points and prohibited claims. They cover
Observe, Protect, Detect, Respond, and Recover in that order.

The Python API is `get_training_pack(exercise_id: str | None = None)` from
`counterchain.training`. With no ID it returns the bounded index; with a fixed
ID it returns one exercise. The `counterchain_get_training_pack` model read
tool exposes the same fixed lookup through MCP and the HTTPS `/v1/tools/call`
route when that transport is enabled. The model cannot choose a file, URL,
rule, or database path. The JSON asset is opened and validated on each call
against a pinned SHA-256, strict field schema, fixed IDs, and size limit.
Missing or changed assets fail closed.

## Using the pack

An operator can have the CyberSentinel harness request one exercise, ask the
model to explain the evidence and a defensible next step, and compare its
answer with the rubric. Require explicit citations to the `training:` fact
references, the authorized alternative, missing coverage, and the need for
human approval before response actions. The answer and rubric are visible in
the read tool, so this is **guided practice**, not a blind model benchmark.
Use separately held-out, operator-reviewed cases for a scored evaluation.

`OPEN_DEMO.html` offers an independent, offline browser training mode for
human presentations on Windows, macOS, and Linux. It does not call the
CounterChain service or an LLM. The Python microservice and Tk application
were tested on Linux; the browser presentation does not make those services
cross-platform.

The pack does not fine-tune model weights, authorize actions, verify a
collector, or establish AI or ARTEX attribution. Its
`real_artex_parity_status` is always `not_established`. Keep any mission
telemetry and assessment labels in separately approved private storage.
