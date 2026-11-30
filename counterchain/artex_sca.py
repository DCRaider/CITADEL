"""Bounded, offline source-composition inventory for an inert source vault.

This parser treats copied files only as data. It makes no network request,
executes no build directive, imports no dependency, and has no CVE database.
Its flags are review prompts, not vulnerability or malware verdicts.
"""

from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import re
import tomllib
from typing import Any


ANALYZER_VERSION = "1.0"
MAX_SCA_FILES = 500
MAX_SCA_FILE_BYTES = 2 * 1024 * 1024
MAX_SCA_TOTAL_BYTES = 32 * 1024 * 1024
MAX_DEPENDENCIES = 10_000
KNOWN_REVIEW_FLAGS = frozenset({
    "dependency_inventory_truncated", "dependency_record_unparsed",
    "dependency_not_exactly_pinned", "go_module_replace_directive_review",
    "remote_package_resolution_review", "python_requirement_external_or_nested_review",
    "python_build_dependencies_review", "container_base_not_digest_pinned",
    "container_remote_add_review", "container_build_potential_network_fetch",
    "container_host_network_review", "container_privileged_review",
    "container_net_admin_review", "container_docker_socket_review",
    "sca_input_limit_reached", "sca_manifest_unparsed", "sca_analysis_incomplete",
})
_NAME = re.compile(r"[A-Za-z0-9@][A-Za-z0-9@._/+:-]{0,127}\Z")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~^*<>=!|:-]{0,127}\Z")
_FETCH = re.compile(
    r"\b(?:curl|wget|git\s+clone|go\s+install|pip(?:3)?\s+install|"
    r"npm\s+(?:install|ci)|yarn\s+install|apt(?:-get)?\s+install|"
    r"apk\s+add|yum\s+install|dnf\s+install)\b", re.I
)


def _kind(path: str) -> str | None:
    name = Path(path).name.lower()
    if name == "go.mod":
        return "go_mod"
    if name == "package-lock.json":
        return "npm_lock"
    if name == "package.json":
        return "npm_manifest"
    if name == "requirements.txt" or name.endswith("-requirements.txt"):
        return "python_requirements"
    if name == "pyproject.toml":
        return "python_pyproject"
    if name == "dockerfile" or name.endswith(".dockerfile"):
        return "dockerfile"
    if name in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}:
        return "compose"
    return None


def _dependency(dependencies: list[dict[str, str]], kind: str, path: str,
                name: Any, version: Any, flags: set[str]) -> None:
    if len(dependencies) >= MAX_DEPENDENCIES:
        flags.add("dependency_inventory_truncated")
        return
    if (type(name) is not str or type(version) is not str
            or _NAME.fullmatch(name) is None or _VERSION.fullmatch(version) is None):
        flags.add("dependency_record_unparsed")
        return
    dependencies.append({"ecosystem": kind, "name": name,
                         "declared_version": version, "manifest_path": path})
    if any(marker in version for marker in ("^", "~", "*", ">", "<", "|")) or version == "latest":
        flags.add("dependency_not_exactly_pinned")


def _go_mod(text: str, path: str, dependencies: list[dict[str, str]],
            flags: set[str]) -> None:
    in_require = False
    for raw_line in text.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("replace "):
            flags.add("go_module_replace_directive_review")
        if line == "require (":
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        if line.startswith("require "):
            line = line[len("require "):].strip()
        elif not in_require:
            continue
        if line == "(":
            in_require = True
            continue
        fields = line.split()
        if len(fields) >= 2:
            _dependency(dependencies, "go", path, fields[0], fields[1], flags)
        else:
            flags.add("dependency_record_unparsed")


def _npm_lock(text: str, path: str, dependencies: list[dict[str, str]],
              flags: set[str]) -> None:
    data = json.loads(text)
    if type(data) is not dict:
        raise ValueError("npm lock must be an object")
    packages = data.get("packages")
    if type(packages) is dict:
        for key, value in packages.items():
            if not key or type(value) is not dict:
                continue
            name = key.rsplit("node_modules/", 1)[-1]
            _dependency(dependencies, "npm", path, name, value.get("version"), flags)
            resolved = value.get("resolved")
            if type(resolved) is str and (resolved.startswith("http:") or resolved.startswith("https:")):
                flags.add("remote_package_resolution_review")
    else:
        packages = data.get("dependencies")
        if type(packages) is not dict:
            flags.add("dependency_record_unparsed")
            return
        for name, value in packages.items():
            if type(value) is not dict:
                continue
            _dependency(dependencies, "npm", path, name, value.get("version"), flags)
            resolved = value.get("resolved")
            if type(resolved) is str and (resolved.startswith("http:") or resolved.startswith("https:")):
                flags.add("remote_package_resolution_review")


def _npm_manifest(text: str, path: str, dependencies: list[dict[str, str]],
                  flags: set[str]) -> None:
    data = json.loads(text)
    if type(data) is not dict:
        raise ValueError("npm manifest must be an object")
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        items = data.get(key, {})
        if type(items) is not dict:
            flags.add("dependency_record_unparsed")
            continue
        for name, version in items.items():
            _dependency(dependencies, "npm", path, name, version, flags)


def _requirements(text: str, path: str, dependencies: list[dict[str, str]],
                  flags: set[str]) -> None:
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith(("-", "git+", "http:", "https:")):
            flags.add("python_requirement_external_or_nested_review")
            continue
        if "==" not in line:
            flags.add("dependency_not_exactly_pinned")
            continue
        name, version = line.split("==", 1)
        _dependency(dependencies, "python", path, name.strip(), version.strip(), flags)


def _pyproject(text: str, path: str, dependencies: list[dict[str, str]],
               flags: set[str]) -> None:
    data = tomllib.loads(text)
    project = data.get("project", {})
    if type(project) is dict:
        declared = project.get("dependencies", [])
        if type(declared) is list:
            for item in declared:
                if type(item) is not str:
                    flags.add("dependency_record_unparsed")
                elif "==" in item:
                    name, version = item.split("==", 1)
                    _dependency(dependencies, "python", path, name.strip(), version.strip(), flags)
                else:
                    flags.add("dependency_not_exactly_pinned")
    build = data.get("build-system", {})
    if type(build) is dict and build.get("requires"):
        flags.add("python_build_dependencies_review")


def _dockerfile(text: str, flags: set[str]) -> None:
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        instruction, argument = parts[0].upper(), parts[1]
        if instruction == "FROM":
            image_parts = [item for item in argument.split() if not item.startswith("--")]
            image = image_parts[0] if image_parts else ""
            if "@sha256:" not in image and image.lower() != "scratch":
                flags.add("container_base_not_digest_pinned")
        elif instruction == "ADD" and re.search(r"\bhttps?://", argument, re.I):
            flags.add("container_remote_add_review")
        elif instruction == "RUN" and _FETCH.search(argument):
            flags.add("container_build_potential_network_fetch")


def _compose(text: str, flags: set[str]) -> None:
    checks = {
        "container_host_network_review": r"(?im)^[ \t]*network_mode[ \t]*:[ \t]*['\"]?host\b",
        "container_privileged_review": r"(?im)^[ \t]*privileged[ \t]*:[ \t]*['\"]?true\b",
        "container_net_admin_review": r"(?im)\bNET_ADMIN\b",
        "container_docker_socket_review": r"(?im)/var/run/docker\.sock",
    }
    for code, pattern in checks.items():
        if re.search(pattern, text):
            flags.add(code)


def analyze_source_tree(files_root: Path, inventory: list[dict[str, Any]]) -> dict[str, Any]:
    """Parse only selected small manifests from a trusted copied tree."""
    selected = [(row["path"], _kind(row["path"]), row["size"]) for row in inventory]
    selected = [(path, kind, size) for path, kind, size in selected if kind]
    kinds: Counter[str] = Counter()
    dependencies: list[dict[str, str]] = []
    flags: set[str] = set()
    skipped = 0
    analyzed = 0
    read_total = 0
    for path, kind, size in selected:
        if (analyzed >= MAX_SCA_FILES or size > MAX_SCA_FILE_BYTES
                or read_total + size > MAX_SCA_TOTAL_BYTES):
            skipped += 1
            flags.add("sca_input_limit_reached")
            continue
        try:
            raw = (files_root / path).read_bytes()
            if len(raw) > MAX_SCA_FILE_BYTES:
                raise ValueError("file grew past SCA limit")
            text = raw.decode("utf-8")
            if kind == "go_mod":
                _go_mod(text, path, dependencies, flags)
            elif kind == "npm_lock":
                _npm_lock(text, path, dependencies, flags)
            elif kind == "npm_manifest":
                _npm_manifest(text, path, dependencies, flags)
            elif kind == "python_requirements":
                _requirements(text, path, dependencies, flags)
            elif kind == "python_pyproject":
                _pyproject(text, path, dependencies, flags)
            elif kind == "dockerfile":
                _dockerfile(text, flags)
            else:
                _compose(text, flags)
        except (OSError, UnicodeError, ValueError, TypeError, RecursionError):
            skipped += 1
            flags.add("sca_manifest_unparsed")
            continue
        kinds[kind] += 1
        analyzed += 1
        read_total += len(raw)
    if skipped:
        flags.add("sca_analysis_incomplete")
    dependencies.sort(key=lambda item: (
        item["ecosystem"], item["name"], item["declared_version"], item["manifest_path"]
    ))
    return {
        "schema_version": ANALYZER_VERSION,
        "kind": "offline_static_sca_inventory",
        "advisory_matching": "not_performed_no_offline_advisory_snapshot",
        "execution_performed": False,
        "selected_files": len(selected),
        "analyzed_files": analyzed,
        "skipped_files": skipped,
        "manifest_types": dict(sorted(kinds.items())),
        "dependency_count": len(dependencies),
        "dependencies": dependencies,
        "review_flags": sorted(flags),
    }
