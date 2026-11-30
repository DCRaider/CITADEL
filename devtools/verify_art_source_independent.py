"""Independently compare inert ARTEX tars with pinned public Git trees.

This reads archives as bytes. It never extracts, imports, builds, or executes
source members. A matching unsigned Git tree proves byte completeness relative
to that public tree, not original-author identity or code safety.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
import tarfile
import urllib.request


ROOT = Path(__file__).resolve().parent / "reference_artifacts"
SOURCES = (
    (
        "historical_e6ec",
        "Hinln", "ARTEX", "e6ec56999175509551a1e43a3ee3b053d0941bd9",
        "bcee5171ddb6ce4d8daacbd13b6b36d5f7601b2b",
        ROOT / "artex_e6ec56999175509551a1e43a3ee3b053d0941bd9_source.tar",
    ),
    (
        "baarai_v0_7_0",
        "BaaRai", "ARTEX", "22ae88afabf66e47e73644a0528d8b427c4c80b8",
        "031da25bbe4cfff3e371e20a31f066269c78eaa2",
        ROOT / "artex_22ae88afabf66e47e73644a0528d8b427c4c80b8_source.tar",
    ),
)
GENERATED = {"SOURCE_MANIFEST.json", "SOURCE_SHA256SUMS"}


def github_json(url: str) -> dict:
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "CyberSentinel-independent-source-verification",
                 "Accept": "application/vnd.github+json"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def verify_source(row: tuple) -> dict:
    label, owner, repo, commit, tree_sha, archive = row
    base = f"https://api.github.com/repos/{owner}/{repo}/git"
    commit_doc = github_json(f"{base}/commits/{commit}")
    if commit_doc.get("sha") != commit or commit_doc.get("tree", {}).get("sha") != tree_sha:
        raise ValueError(f"{label}: remote commit/tree differs from pin")
    tree_doc = github_json(f"{base}/trees/{tree_sha}?recursive=1")
    if tree_doc.get("sha") != tree_sha or tree_doc.get("truncated") is not False:
        raise ValueError(f"{label}: remote tree is missing or truncated")
    entries = tree_doc.get("tree")
    if not isinstance(entries, list):
        raise ValueError(f"{label}: remote tree has no entries")
    blobs = {}
    for item in entries:
        kind = item.get("type")
        if kind == "tree":
            continue
        if kind != "blob" or item.get("mode") not in ("100644", "100755"):
            raise ValueError(f"{label}: non-regular tracked entry: {item.get('path')}")
        name = item.get("path")
        if not isinstance(name, str) or name in blobs:
            raise ValueError(f"{label}: invalid or duplicate remote path")
        blobs[name] = (item.get("sha"), item.get("size"))

    seen = set()
    copied_bytes = 0
    generated = set()
    with tarfile.open(archive, "r:") as source:
        for member in source:
            name = member.name
            parts = PurePosixPath(name).parts
            if (not member.isfile() or name.startswith("/") or not parts
                    or ".." in parts or name in seen):
                raise ValueError(f"{label}: unsafe archive entry: {name}")
            seen.add(name)
            if name in GENERATED:
                generated.add(name)
                continue
            expected = blobs.get(name)
            if expected is None:
                raise ValueError(f"{label}: archive has an extra file: {name}")
            stream = source.extractfile(member)
            if stream is None:
                raise ValueError(f"{label}: unreadable archive entry: {name}")
            data = stream.read()
            if len(data) != member.size or len(data) != expected[1]:
                raise ValueError(f"{label}: size mismatch: {name}")
            git_sha = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
            if git_sha != expected[0]:
                raise ValueError(f"{label}: Git blob mismatch: {name}")
            copied_bytes += len(data)
    if generated != GENERATED or seen - GENERATED != blobs.keys():
        missing = sorted(blobs.keys() - (seen - GENERATED))
        raise ValueError(f"{label}: archive misses {len(missing)} tracked files")
    return {
        "source": label, "pinned_commit": commit, "pinned_tree": tree_sha,
        "remote_tree_truncated": False, "tracked_regular_files": len(blobs),
        "verified_source_bytes": copied_bytes, "missing_files": 0,
        "extra_source_files": 0, "generated_manifest_files": len(generated),
        "archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
        "verification": "all_archive_source_blobs_match_public_pinned_git_tree",
    }


if __name__ == "__main__":
    print(json.dumps([verify_source(row) for row in SOURCES], indent=2))
