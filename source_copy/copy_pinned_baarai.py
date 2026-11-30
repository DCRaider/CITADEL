"""Copy individually pinned public source files for inert offline review.

This script never uses git, imports copied code, installs dependencies, or runs
ARTEX. The raw file bytes are checked against the repository's Git tree blobs.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import tarfile
import urllib.error
import urllib.parse
import urllib.request


OWNER = "BaaRai"
REPO = "ARTEX"
COMMIT = "22ae88afabf66e47e73644a0528d8b427c4c80b8"
TREE = "031da25bbe4cfff3e371e20a31f066269c78eaa2"
EXPECTED_BLOBS = 1014
EXPECTED_BYTES = 16_249_137
MAX_BLOB_BYTES = 2_000_000
MAX_TOTAL_BYTES = 25_000_000
WORK = Path(__file__).resolve().parent
DEST = WORK / "inert" / f"artex_{COMMIT}"
ARTIFACTS = WORK.parent / "reference_artifacts"
TAR = ARTIFACTS / f"artex_{COMMIT}_source.tar"
HEADERS = {"User-Agent": "CyberSentinel-offline-source-review"}


def fetch(url: str, *, limit: int) -> bytes:
    request = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(request, timeout=30) as response:
        body = response.read(limit + 1)
    if len(body) > limit:
        raise ValueError(f"Remote content exceeds bound: {url}")
    return body


def blob_sha1(content: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(content)).encode("ascii") + b"\0" + content).hexdigest()


def safe_path(raw: str) -> PurePosixPath:
    if (not isinstance(raw, str) or not raw or raw.startswith("/")
            or "\\" in raw or "\0" in raw or any(ord(c) < 32 for c in raw)):
        raise ValueError("Unsafe source path")
    path = PurePosixPath(raw)
    if any(part in ("", ".", "..") for part in path.parts) or path.as_posix() != raw:
        raise ValueError(f"Unsafe source path: {raw!r}")
    return path


def copy_one(entry: dict) -> dict:
    relative = safe_path(entry["path"])
    target = DEST.joinpath(*relative.parts)
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if any(parent.is_symlink() for parent in (target, *target.parents)):
        raise ValueError(f"Symlink in destination path: {relative}")
    if target.exists():
        if not target.is_file() or target.stat().st_size != entry["size"]:
            raise ValueError(f"Existing destination mismatch: {relative}")
        content = target.read_bytes()
    else:
        encoded = urllib.parse.quote(relative.as_posix(), safe="/")
        url = f"https://raw.githubusercontent.com/{OWNER}/{REPO}/{COMMIT}/{encoded}"
        content = fetch(url, limit=MAX_BLOB_BYTES)
    if len(content) != entry["size"] or blob_sha1(content) != entry["sha"]:
        raise ValueError(f"Git blob mismatch: {relative}")
    if not target.exists():
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(target, flags, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(content)
    if stat.S_IMODE(target.stat().st_mode) & 0o077:
        raise ValueError(f"Copied file is not private: {relative}")
    return {
        "path": relative.as_posix(),
        "git_blob_sha1": entry["sha"],
        "sha256": hashlib.sha256(content).hexdigest(),
        "size": len(content),
        "original_git_mode": entry["mode"],
    }


def make_tar(files: list[dict], metadata: dict) -> None:
    ARTIFACTS.mkdir(mode=0o700, parents=True, exist_ok=True)
    manifest = json.dumps(metadata, sort_keys=True, indent=2).encode() + b"\n"
    manifest_file = DEST / "SOURCE_MANIFEST.json"
    manifest_file.write_bytes(manifest)
    manifest_file.chmod(0o600)
    checksums = "\n".join(f"{item['sha256']}  {item['path']}" for item in files) + "\n"
    checksum_file = DEST / "SOURCE_SHA256SUMS"
    checksum_file.write_text(checksums, encoding="utf-8")
    checksum_file.chmod(0o600)
    with tarfile.open(TAR, "w", format=tarfile.PAX_FORMAT) as archive:
        for item in files:
            path = DEST.joinpath(*PurePosixPath(item["path"]).parts)
            info = tarfile.TarInfo(item["path"])
            info.size = item["size"]
            info.mode = 0o644  # Inert copy: even original executable blobs are not executable.
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = 0
            with path.open("rb") as stream:
                archive.addfile(info, stream)
        for name, content in (("SOURCE_MANIFEST.json", manifest),
                              ("SOURCE_SHA256SUMS", checksums.encode())):
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = 0
            import io
            archive.addfile(info, io.BytesIO(content))
    TAR.chmod(0o600)


def main() -> None:
    os.umask(0o077)
    commit_url = f"https://api.github.com/repos/{OWNER}/{REPO}/git/commits/{COMMIT}"
    commit = json.loads(fetch(commit_url, limit=200_000))
    if commit.get("sha") != COMMIT or commit.get("tree", {}).get("sha") != TREE:
        raise ValueError("Pinned commit/tree mismatch")
    tree_url = f"https://api.github.com/repos/{OWNER}/{REPO}/git/trees/{TREE}?recursive=1"
    tree = json.loads(fetch(tree_url, limit=2_000_000))
    if tree.get("sha") != TREE or tree.get("truncated"):
        raise ValueError("Pinned tree mismatch or truncated tree")
    entries = [entry for entry in tree["tree"] if entry.get("type") == "blob"]
    if (len(entries) != EXPECTED_BLOBS
            or sum(entry.get("size", 0) for entry in entries) != EXPECTED_BYTES
            or any(entry.get("mode") not in ("100644", "100755")
                   or entry.get("size", -1) < 0
                   or entry.get("size", 0) > MAX_BLOB_BYTES for entry in entries)
            or EXPECTED_BYTES > MAX_TOTAL_BYTES):
        raise ValueError("Pinned tree count, size, or file type differs")
    paths = [safe_path(entry["path"]).as_posix() for entry in entries]
    if len(set(paths)) != len(paths):
        raise ValueError("Duplicate paths in tree")
    DEST.mkdir(mode=0o700, parents=True, exist_ok=True)
    completed = []
    with ThreadPoolExecutor(max_workers=8) as executor:
        futures = [executor.submit(copy_one, entry) for entry in entries]
        for future in as_completed(futures):
            completed.append(future.result())
            if len(completed) % 50 == 0:
                print(f"Verified {len(completed)}/{EXPECTED_BLOBS} individual files", flush=True)
    completed.sort(key=lambda item: item["path"])
    metadata = {
        "source": f"https://github.com/{OWNER}/{REPO}/tree/{COMMIT}",
        "commit": COMMIT,
        "tree": TREE,
        "source_status": "baarai_v0.7.0_community_fork_unsigned_tag_unverified_build",
        "copy_method": "individual_pinned_raw_files_verified_against_git_blob_sha1",
        "execution_status": "not_executed_or_imported",
        "file_count": len(completed),
        "blob_bytes": sum(item["size"] for item in completed),
        "files": completed,
    }
    make_tar(completed, metadata)
    print(f"TAR {TAR} bytes={TAR.stat().st_size} sha256={hashlib.sha256(TAR.read_bytes()).hexdigest()}")


if __name__ == "__main__":
    main()
