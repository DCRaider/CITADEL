# BaaRai ARTEX v0.7.0 source copy: static review record

**Reviewed 28 November 2026.** This is an inert copy of the complete
[BaaRai/ARTEX v0.7.0](https://github.com/BaaRai/ARTEX/tree/22ae88afabf66e47e73644a0528d8b427c4c80b8)
Git tree at commit `22ae88afabf66e47e73644a0528d8b427c4c80b8`, obtained
by copying each raw file individually. It is the BaaRai **community fork**,
separate from historical ARTEX `e6ec569`. No `git clone`, `git pull`,
upstream archive, image, dependency, or executable was fetched or run.

The `v0.7.0` annotated tag object
`28aab5a82b09528d0234d52b509f83d84e256afd` points to that commit but
is **unsigned**. The commit/tree pin verifies copied bytes relative to the
public Git history; it does not verify supplier identity, CI outputs, the
published image, or code safety.

## Byte and package checks

| Item | Result |
| --- | --- |
| Pinned commit | `22ae88afabf66e47e73644a0528d8b427c4c80b8` |
| Pinned tree | `031da25bbe4cfff3e371e20a31f066269c78eaa2` |
| Git blobs copied | 1,014 regular files, 16,249,137 source bytes; no symlink or submodule entries |
| Per-file check | Every raw file matched the tree's Git blob SHA-1 and has an independent SHA-256 in `SOURCE_MANIFEST.json` and `SOURCE_SHA256SUMS` inside the tar |
| Inert source tar | `artex_22ae88afabf66e47e73644a0528d8b427c4c80b8_source.tar`, 17,408,000 bytes, SHA-256 `0ec3326fcb3f674ea941cdd3cb94e85d04005c3380e415234214871eabee1fdf` |
| Tar readback | 1,014 source members plus two generated manifests; regular files only; all source SHA-256 values matched |
| Local vault check | 1,014 files copied into a private vault and rehashed; manifest SHA-256 `558e1ac4a3cabe58241e280e97faed5706f56200916fc5bed912618543577062` |
| Execution | None. All 30 original Git executable-mode blobs were stored as non-executable files. A magic-byte check found no ELF, PE, or ZIP blob in this tree. |

The separate `INDEPENDENT_TREE_VERIFICATION.json` records a fresh comparison
with the public commit and recursive tree APIs. For an airgapped repeat check,
run `python3 reference_artifacts/verify_copies_offline.py` from the combined
package root. It rebuilds the pinned Git tree ID from archived bytes and
original file modes without extracting or executing a member.

## Static composition inventory

The offline CounterChain `artex_sca.py` parser examined selected dependency
and build manifests and reported **910 dependency records**. It flagged
unpinned container bases, possible build network fetches, an unparsed
dependency record, a Go module replacement directive, and remote npm package
resolution. The separate private vault contains the full `sca_report.json`.
No offline advisory snapshot was available, so this is **not** CVE matching or
a malware scan. It also does not verify the downloaded dependency packages
or the source produced by a CI build.

The pinned [Dockerfile](https://github.com/BaaRai/ARTEX/blob/22ae88afabf66e47e73644a0528d8b427c4c80b8/Dockerfile)
uses mutable base image tags and obtains Go/npm, OS, Python, browser, and
recon tooling during build. [INSTALL.md](https://github.com/BaaRai/ARTEX/blob/22ae88afabf66e47e73644a0528d8b427c4c80b8/INSTALL.md)
also requires PostgreSQL 16 and a model endpoint. A copied repository tree
alone is **not** an airgap-ready executable. The source includes active
offensive skill paths and must not be exposed as model-callable code in
CyberSentinel. Its `LICENSE` is AGPL-3.0; obligations for redistribution or
modified network use require separate review.

This copy is source material for independent defensive analysis and a
separately governed, authorized lab build. It is **not** an authenticated
original ARTEX artifact, Trojan clearance, approved deployment, or permission
for CyberSentinel's model to execute offensive tools. A later build requires
exact offline dependencies, supplier/build provenance, isolation, scoped
authorization, and an independent review of both source and built output.
