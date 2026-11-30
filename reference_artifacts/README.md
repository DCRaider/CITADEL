# Optional ARTEX source research snapshots

This directory preserves two static source tar snapshots **outside the CITADEL runtime**. Neither archive is imported by CounterChain, mounted into a model tool, built, or executed by the service. They document the historical ARTEX tree at `e6ec56999175509551a1e43a3ee3b053d0941bd9` and BaaRai's separate community fork at `22ae88afabf66e47e73644a0528d8b427c4c80b8` (`v0.7.0`). Both include their original AGPL-3.0 `LICENSE` files and generated per-file manifests.

| Archive | SHA-256 | Source files |
| --- | --- | ---: |
| `artex_e6ec56999175509551a1e43a3ee3b053d0941bd9_source.tar` | `ef2060f12917c0efa834f2fd775c52abaaf9cfea2a4351e0257fef6df92c75d2` | 600 |
| `artex_22ae88afabf66e47e73644a0528d8b427c4c80b8_source.tar` | `0ec3326fcb3f674ea941cdd3cb94e85d04005c3380e415234214871eabee1fdf` | 1,014 |

Run `python3 reference_artifacts/verify_copies_offline.py` from the repository root to rehash the archives and reconstruct the pinned Git trees without extraction. The [historical](SOURCE_COPY_REPORT.md), [BaaRai](BAARAI_SOURCE_COPY_REPORT.md), and [independent comparison](INDEPENDENT_TREE_VERIFICATION.json) records explain the exact source and limits of these checks. The static SCA reports parse selected manifests without obtaining dependencies or matching an offline advisory feed.

Matching an unsigned public Git tree establishes snapshot byte identity relative to that tree. It does **not** authenticate an author or release, establish that a built image matches the source, or certify that source and dependencies are free of malicious behavior. The archives contain offensive capability source; use an independent, isolated, authorized lab process if deeper execution review is ever approved. Keep these files outside the CyberSentinel model's executable tool path.
