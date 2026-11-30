"""Verify the two inert ARTEX source snapshots without extracting or running them.

Recomputes every Git blob and the complete Git tree from archived bytes and
the recorded original file modes. The pinned root tree IDs were independently
observed in public Git APIs. A match proves snapshot completeness relative to
those IDs; it does not authenticate an author or establish code safety.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
import tarfile


ROOT = Path(__file__).resolve().parent
SOURCES = (
    (
        "historical_e6ec",
        "artex_e6ec56999175509551a1e43a3ee3b053d0941bd9_source.tar",
        "e6ec56999175509551a1e43a3ee3b053d0941bd9",
        "bcee5171ddb6ce4d8daacbd13b6b36d5f7601b2b",
        "ef2060f12917c0efa834f2fd775c52abaaf9cfea2a4351e0257fef6df92c75d2",
        600,
    ),
    (
        "baarai_v0_7_0",
        "artex_22ae88afabf66e47e73644a0528d8b427c4c80b8_source.tar",
        "22ae88afabf66e47e73644a0528d8b427c4c80b8",
        "031da25bbe4cfff3e371e20a31f066269c78eaa2",
        "0ec3326fcb3f674ea941cdd3cb94e85d04005c3380e415234214871eabee1fdf",
        1014,
    ),
)
GENERATED = {"SOURCE_MANIFEST.json", "SOURCE_SHA256SUMS"}


def git_object(kind: str, data: bytes) -> str:
    return hashlib.sha1(
        kind.encode("ascii") + b" " + str(len(data)).encode("ascii") + b"\0" + data
    ).hexdigest()


def git_tree(files: dict[str, tuple[str, str]]) -> str:
    directories: dict[tuple[str, ...], dict[str, tuple[str, str]]] = {(): {}}
    for path, entry in files.items():
        parts = PurePosixPath(path).parts
        directories.setdefault(parts[:-1], {})[parts[-1]] = entry
        for index in range(1, len(parts)):
            directories.setdefault(parts[:index], {})
    for parts in sorted(directories, key=len, reverse=True):
        entries = directories[parts]
        body = b"".join(
            mode.encode("ascii") + b" " + name.encode("utf-8") + b"\0"
            + bytes.fromhex(sha)
            for name, (mode, sha) in sorted(
                entries.items(),
                key=lambda pair: pair[0].encode("utf-8")
                + (b"/" if pair[1][0] == "40000" else b""),
            )
        )
        digest = git_object("tree", body)
        if parts:
            directories[parts[:-1]][parts[-1]] = ("40000", digest)
        else:
            return digest
    raise ValueError("no root tree")


def verify(row: tuple) -> dict:
    label, filename, commit, tree, expected_archive_sha, count = row
    archive = ROOT / filename
    if hashlib.sha256(archive.read_bytes()).hexdigest() != expected_archive_sha:
        raise ValueError(f"{label}: archive SHA-256 mismatch")
    data: dict[str, bytes] = {}
    with tarfile.open(archive, mode="r:") as source:
        for member in source:
            path = PurePosixPath(member.name)
            if (
                not member.isfile()
                or member.name.startswith("/")
                or not path.parts
                or ".." in path.parts
                or member.name in data
                or member.mode & 0o111
            ):
                raise ValueError(f"{label}: unsafe or duplicate archive member")
            stream = source.extractfile(member)
            if stream is None:
                raise ValueError(f"{label}: unreadable archive member")
            blob = stream.read()
            if len(blob) != member.size:
                raise ValueError(f"{label}: truncated archive member")
            data[member.name] = blob
    if not GENERATED.issubset(data):
        raise ValueError(f"{label}: missing generated copy manifest")
    manifest = json.loads(data["SOURCE_MANIFEST.json"])
    if manifest.get("commit") != commit or manifest.get("tree") != tree:
        raise ValueError(f"{label}: manifest pin mismatch")
    records = manifest.get("files")
    if not isinstance(records, list) or len(records) != count:
        raise ValueError(f"{label}: manifest count mismatch")
    actual = set(data) - GENERATED
    if len(actual) != count:
        raise ValueError(f"{label}: source count mismatch")
    entries: dict[str, tuple[str, str]] = {}
    total = 0
    for record in records:
        path = record["path"]
        mode = record["original_git_mode"]
        if path not in actual or path in entries or mode not in ("100644", "100755"):
            raise ValueError(f"{label}: bad or duplicate source path/mode")
        blob = data[path]
        if (
            len(blob) != record["size"]
            or hashlib.sha256(blob).hexdigest() != record["sha256"]
        ):
            raise ValueError(f"{label}: byte/hash mismatch: {path}")
        blob_sha = git_object("blob", blob)
        if blob_sha != record["git_blob_sha1"]:
            raise ValueError(f"{label}: Git blob mismatch: {path}")
        entries[path] = mode, blob_sha
        total += len(blob)
    if set(entries) != actual or total != manifest.get("blob_bytes"):
        raise ValueError(f"{label}: missing/extra source or byte count mismatch")
    rebuilt = git_tree(entries)
    if rebuilt != tree:
        raise ValueError(f"{label}: rebuilt Git tree differs: {rebuilt}")
    return {
        "source": label,
        "commit": commit,
        "git_tree": rebuilt,
        "tracked_files": count,
        "source_bytes": total,
        "archive_sha256": expected_archive_sha,
        "status": "archive_bytes_match_pinned_git_tree",
    }


if __name__ == "__main__":
    print(json.dumps([verify(row) for row in SOURCES], indent=2))
