# BoundaryWatch: seven-minute mission walkthrough

This is a local synthetic demonstration. The fixture is not a scan result,
live inventory, source-authenticated audit, or ARTEX attribution. The app does
not connect to an AI service or change an endpoint.

| Time | Show | Analyst point |
| --- | --- | --- |
| 0:00–0:45 | Open **CyberSentinel BoundaryWatch** and read the synthetic/unverified banner. | CounterChain tracks incident behavior; this separate service tracks AI-stack posture and connector authority. |
| 0:45–1:30 | Click **Load synthetic snapshots**. Show the two manifests and supplied record counts. | Policy inventory and observed export are separate inputs. Their digests check local consistency, not source authenticity. |
| 1:30–2:30 | Select the unexpected listener finding. Open **Exposure** and **Evidence**. | The lead cites an observed asset and listener record. Confirm real reachability, owner, and approved change before calling it exposure. |
| 2:30–3:30 | Select MCP write-tool drift. Open **MCP tools** and the evidence reference. | A newly reported write/execute tool expands authority. The model may recommend review but cannot invoke that tool or change permissions. |
| 3:30–4:30 | Select the cross-domain connector. Open **Connectors**. | The target domain and authority are supplied claims. Validate the actual bridge, data class, and security-domain policy through trusted configuration. |
| 4:30–5:30 | Open **Coverage**. Inspect the expected feed and reported heartbeat states. | A missing or stale feed is a visibility gap. A reported-current heartbeat still does not prove collection completeness. |
| 5:30–6:15 | Open **Posture** and review all priority counts and unknowns. | Findings are review leads; no compromise, exploitation, AI adversary, or ARTEX verdict is made. |
| 6:15–7:00 | Explain the six MCP/HTTPS read tools and separate policy, sensor, demo, and LLM roles. | CyberSentinel can analyze evidence without receiving scan-task, policy-write, or response authority. |

For a fresh walkthrough, use a new local database path or stop the app and
remove only its synthetic `boundarywatch/data/demo.sqlite` file. A replay of
identical snapshots should be idempotent. Production use requires approved
source mappings, authenticated producers, representative benign tests,
source-side evidence, and separate operational review.
