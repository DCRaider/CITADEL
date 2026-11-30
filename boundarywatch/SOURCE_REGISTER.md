# BoundaryWatch source and reuse register

Reviewed 28 November 2026. These public projects inform the **problem
selection**, not the BoundaryWatch implementation. The delivered Python code,
rules, fixtures, and documents were written independently. No third-party
repository was cloned or pulled, and no scanner, skill, container, or rule pack
was copied or executed.

| Source | Relevant public capability | BoundaryWatch use and limit |
| --- | --- | --- |
| [Autumn-27/ScopeSentry](https://github.com/Autumn-27/ScopeSentry/blob/main/README.md) | Asset discovery, inventory, exposure and scan workflows. Its [v1.9.3 release notes](https://github.com/Autumn-27/ScopeSentry/releases/tag/v1.9.3) describe MCP functions including asset reads and active scan-task creation. | We use the defensive idea of an asset/coverage ledger. BoundaryWatch does not contain ScopeSentry code or attach its full MCP server to the CyberSentinel model role. The README states AGPL-3.0 plus separate commercial/organizational licensing; exact-version review is required before any future code reuse. |
| [Tencent AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard/blob/main/README.md) | AI infrastructure, agent, and MCP security assessment. The upstream README warns that its web platform lacks authentication for public deployment. | We treat AI-stack listeners and MCP tools as governed assets. BoundaryWatch imports only separately approved exports; it does not embed or run the scanner. Current upstream claims cannot establish this prototype's detection coverage. |
| [Autumn-27/AI-Infra-Guard](https://github.com/Autumn-27/AI-Infra-Guard) | Public fork of Tencent's project. Its [license file](https://github.com/Autumn-27/AI-Infra-Guard/blob/main/License.txt) describes the older fork's MIT and bundled third-party notices. | A fork is a different version and provenance path, not proof of current upstream behavior or safety. BoundaryWatch imports no fork code. Review exact version, license, dependencies, and offline build lineage before any later reuse. |
| [FBI IC3 ARTEX FLASH](https://www.ic3.gov/CSA/2026/261113.pdf) and [Microsoft ARTEX analysis](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) | ARTEX campaigns move quickly across exposed applications, identity, cloud, and supplier infrastructure. | These support prioritizing visibility of AI-stack assets and bridges. BoundaryWatch is a posture tool; it does not attribute an attack to ARTEX or AI. CounterChain handles separate behavioral incident leads. |

Repository labels, README text, release checksums, and third-party audit
claims are not a substitute for independent source, license, dependency, and
artifact review. A later lab integration should pin immutable versions,
validate provenance offline, isolate any active scanner, and pass only
bounded sensor-derived observations into BoundaryWatch.
