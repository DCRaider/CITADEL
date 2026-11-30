# Historical ARTEX source copy: static review record

**Reviewed 28 November 2026.** This is an inert copy of the complete Git tree
at commit `e6ec56999175509551a1e43a3ee3b053d0941bd9`, obtained by copying
each raw file individually from the public [Hinln/ARTEX mirror](https://github.com/Hinln/ARTEX/tree/e6ec56999175509551a1e43a3ee3b053d0941bd9).
No `git clone`, `git pull`, upstream archive, image, dependency, or executable
was fetched or run. The original Autumn-27 repository is unavailable. The
same commit and tree object were independently observable in
[acheong08/artex](https://github.com/acheong08/artex/tree/e6ec56999175509551a1e43a3ee3b053d0941bd9)
and [RuoJi6/ARTEX](https://github.com/RuoJi6/ARTEX/tree/e6ec56999175509551a1e43a3ee3b053d0941bd9).
Shared Git objects support common history but do not authenticate author
identity, attest a release, or establish code safety. The commit is unsigned.

## Byte and package checks

| Item | Result |
| --- | --- |
| Pinned commit | `e6ec56999175509551a1e43a3ee3b053d0941bd9` |
| Pinned tree | `bcee5171ddb6ce4d8daacbd13b6b36d5f7601b2b` |
| Git blobs copied | 600 regular files, 12,474,085 source bytes; no symlink or submodule entries |
| Per-file check | Every raw file matched the tree's Git blob SHA-1 and has an independent SHA-256 in `SOURCE_MANIFEST.json` and `SOURCE_SHA256SUMS` inside the tar |
| Inert source tar | `artex_e6ec56999175509551a1e43a3ee3b053d0941bd9_source.tar`, 13,158,400 bytes, SHA-256 `ef2060f12917c0efa834f2fd775c52abaaf9cfea2a4351e0257fef6df92c75d2` |
| Tar readback | 600 source members plus two generated manifests; regular files only; all source SHA-256 values matched |
| Local vault check | 600 files copied into a private vault and rehashed; manifest SHA-256 `616f559ad22f8a64e2068bbccbc065691b320e1ebcd2a3e5538808a757bdf80c` |
| Execution | None. The six Git blobs recorded with executable mode were stored as non-executable files. |

The separate `INDEPENDENT_TREE_VERIFICATION.json` records a fresh comparison
with the public commit and recursive tree APIs. For an airgapped repeat check,
run `python3 reference_artifacts/verify_copies_offline.py` from the combined
package root. It reads the inert tar as bytes and rebuilds the pinned Git tree
ID, including original file modes; it never extracts or executes a member.

## Static composition inventory

The offline CounterChain `artex_sca.py` parser examined seven relevant
dependency/build manifests and skipped none. It reported **910 dependency
records** and these review flags: unpinned container base, possible build
network fetch, an unparsed dependency record, and remote npm package
resolution. It had no offline advisory snapshot, so it did **not** perform CVE
matching or verify the dependency packages themselves. The analyzer's output
is in the separate private local vault's `sca_report.json`; the tar preserves
the original source and the per-file copy manifests.

The copied [Dockerfile](https://github.com/Hinln/ARTEX/blob/e6ec56999175509551a1e43a3ee3b053d0941bd9/Dockerfile)
uses a mutable base tag, `curl ... | bash`, and global `@latest` Playwright
packages. It expects a separately compiled ARTEX binary.
The [Compose file](https://github.com/Hinln/ARTEX/blob/e6ec56999175509551a1e43a3ee3b053d0941bd9/docker-compose.yml)
uses a mutable `autumn27/artex` image tag. Its build and run paths require
additional software, including Go/npm dependencies, Playwright components,
PostgreSQL, a model endpoint, and an approved tool/runtime inventory. A copy
of repository source alone is **not** an airgap-ready executable.

The source tree contains an AGPL-3.0 `LICENSE`. This review does not certify
the code, image, dependencies, or any mirror as free from a Trojan or safe to
execute. Keep the tar outside Python import paths and model tools; perform a
separate authorized lab build with pinned offline inputs, source/dependency
review, isolation, and approved scope before considering execution.
