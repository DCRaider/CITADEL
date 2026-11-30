"""Render a per-domain Kubernetes List without external Python packages.

The output contains no credential values. Kubernetes accepts JSON manifests.
It intentionally creates one pod and one ReadWriteOncePod SQLite claim per
security domain; it is not a multi-writer or HA topology.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re

from entrypoint import BASE_ROLES, IDENTITIES, STORE_ROLES, STORES, read_config


DNS_NAME = re.compile(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?\Z")
IMAGE_DIGEST = re.compile(r"[^\s@]+@sha256:[0-9a-f]{64}\Z")
QUANTITY = re.compile(r"[1-9][0-9]*(?:Gi|Ti)\Z")
REVISION = re.compile(r"[a-z0-9](?:[-a-z0-9]{0,8}[a-z0-9])?\Z")


def _name(value: object, label: str) -> str:
    if not isinstance(value, str) or not DNS_NAME.fullmatch(value):
        raise ValueError(f"{label} must be a Kubernetes DNS label")
    return value


def load_settings(path: Path) -> dict:
    raw = path.read_bytes()
    if len(raw) > 16_384:
        raise ValueError("Settings exceed 16 KiB")
    settings = json.loads(raw)
    expected = {
        "namespace", "security_domain", "lab_security_domain", "image",
        "image_pull_secret", "storage_class", "storage_size",
        "client_namespaces", "stores", "identities", "run_as_user",
        "fs_group", "secret_revision",
    }
    if not isinstance(settings, dict) or set(settings) != expected:
        raise ValueError("Settings have missing or unknown fields")
    namespace = _name(settings["namespace"], "namespace")
    domain = _name(settings["security_domain"], "security_domain")
    if len(domain) > 31:
        raise ValueError("security_domain must be at most 31 characters")
    if settings["lab_security_domain"] is not None:
        _name(settings["lab_security_domain"], "lab_security_domain")
    if not isinstance(settings["image"], str) or not IMAGE_DIGEST.fullmatch(
        settings["image"]
    ):
        raise ValueError("image must be pinned to an internal sha256 digest")
    if settings["image_pull_secret"] is not None:
        _name(settings["image_pull_secret"], "image_pull_secret")
    _name(settings["storage_class"], "storage_class")
    if not isinstance(settings["storage_size"], str) or not QUANTITY.fullmatch(
        settings["storage_size"]
    ):
        raise ValueError("storage_size must be a Gi or Ti quantity")
    clients = settings["client_namespaces"]
    if (not isinstance(clients, list) or not 1 <= len(clients) <= 8
            or any(not isinstance(item, str) for item in clients)
            or len(set(clients)) != len(clients)):
        raise ValueError("client_namespaces must contain 1-8 distinct namespaces")
    for item in clients:
        _name(item, "client namespace")
    for key in ("run_as_user", "fs_group"):
        value = settings[key]
        if value is not None and (type(value) is not int or not 1 <= value <= 2**31 - 1):
            raise ValueError(f"{key} must be a positive numeric ID or null")
    if not isinstance(settings["secret_revision"], str) or not REVISION.fullmatch(
        settings["secret_revision"]
    ):
        raise ValueError("secret_revision must be a short lowercase DNS label")
    roles = set(BASE_ROLES)
    stores = settings["stores"]
    if not isinstance(stores, dict) or set(stores) != set(STORES):
        raise ValueError("stores must list every feature")
    if any(type(value) is not bool for value in stores.values()) or not stores["incident"]:
        raise ValueError("incident must be enabled and every store must be boolean")
    for store, needed in STORE_ROLES.items():
        if stores[store]:
            roles.update(needed)
    config = {
        "security_domain": domain,
        "lab_security_domain": settings["lab_security_domain"],
        "stores": stores,
        "roles": sorted(roles),
        "identities": settings["identities"],
    }
    if not isinstance(config["identities"], dict) or set(config["identities"]) != set(IDENTITIES):
        raise ValueError("identities must list every operator role")
    # Reuse the runtime's strict contract validation.
    from tempfile import TemporaryDirectory
    with TemporaryDirectory(prefix="citadel-render-") as folder:
        file = Path(folder) / "config.json"
        file.write_text(json.dumps(config), encoding="utf-8")
        read_config(file)
    settings["runtime_config"] = config
    settings["namespace"] = namespace
    return settings


def _metadata(name: str, namespace: str, labels: dict[str, str]) -> dict:
    return {"name": name, "namespace": namespace, "labels": labels}


def render(settings: dict) -> dict:
    namespace = settings["namespace"]
    domain = settings["security_domain"]
    name = "citadel-" + domain
    secret_name = name + "-credentials-" + settings["secret_revision"]
    labels = {"app.kubernetes.io/name": "citadel",
              "app.kubernetes.io/instance": name,
              "citadel.security-domain": domain}
    runtime = settings["runtime_config"]
    encoded = json.dumps(runtime, sort_keys=True, separators=(",", ":"))
    config_sha = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    config_name = name + "-config-" + config_sha[:16]
    role_files = [role + ".token" for role in runtime["roles"]]
    secret_items = [{"key": key, "path": key} for key in
                    ("tls.crt", "tls.key", *role_files)]
    pod_security: dict = {
        "runAsNonRoot": True,
        "seccompProfile": {"type": "RuntimeDefault"},
    }
    if settings["run_as_user"] is not None:
        pod_security["runAsUser"] = settings["run_as_user"]
    if settings["fs_group"] is not None:
        pod_security["fsGroup"] = settings["fs_group"]
    container_security = {
        "allowPrivilegeEscalation": False,
        "readOnlyRootFilesystem": True,
        "capabilities": {"drop": ["ALL"]},
    }
    common_mounts = [
        {"name": "state", "mountPath": "/state"},
        {"name": "runtime", "mountPath": "/run/citadel"},
        {"name": "tmp", "mountPath": "/tmp"},
        {"name": "config", "mountPath": "/etc/citadel", "readOnly": True},
    ]
    environment = [
        {"name": "PYTHONDONTWRITEBYTECODE", "value": "1"},
        {"name": "PYTHONUNBUFFERED", "value": "1"},
        {"name": "TMPDIR", "value": "/tmp"},
    ]
    init = {
        "name": "prepare-domain-store", "image": settings["image"],
        "imagePullPolicy": "IfNotPresent", "args": ["prepare"],
        "env": environment,
        "securityContext": container_security,
        "resources": {"requests": {"cpu": "100m", "memory": "256Mi"},
                      "limits": {"cpu": "1", "memory": "1Gi"}},
        "volumeMounts": [*common_mounts,
                         {"name": "projected-credentials",
                          "mountPath": "/run/citadel/source", "readOnly": True}],
    }
    main = {
        "name": "https", "image": settings["image"],
        "imagePullPolicy": "IfNotPresent", "args": ["serve"],
        "ports": [{"name": "https", "containerPort": 8443, "protocol": "TCP"}],
        "env": environment,
        "securityContext": container_security,
        "resources": {"requests": {"cpu": "500m", "memory": "1Gi"},
                      "limits": {"cpu": "2", "memory": "2Gi"}},
        "volumeMounts": common_mounts,
        "startupProbe": {"httpGet": {"path": "/ready", "port": "https",
                                      "scheme": "HTTPS"},
                         "periodSeconds": 10, "failureThreshold": 30},
        "readinessProbe": {"httpGet": {"path": "/ready", "port": "https",
                                        "scheme": "HTTPS"},
                           "periodSeconds": 10, "timeoutSeconds": 3,
                           "failureThreshold": 3},
        "livenessProbe": {"httpGet": {"path": "/health", "port": "https",
                                       "scheme": "HTTPS"},
                          "periodSeconds": 30, "timeoutSeconds": 3,
                          "failureThreshold": 3},
    }
    pod_spec: dict = {
        "serviceAccountName": name,
        "automountServiceAccountToken": False,
        "securityContext": pod_security,
        "terminationGracePeriodSeconds": 60,
        "initContainers": [init], "containers": [main],
        "volumes": [
            {"name": "config", "configMap": {"name": config_name}},
            {"name": "projected-credentials",
             "secret": {"secretName": secret_name, "defaultMode": 292,
                        "items": secret_items}},
            {"name": "runtime", "emptyDir": {"medium": "Memory", "sizeLimit": "16Mi"}},
            {"name": "tmp", "emptyDir": {"sizeLimit": "1Gi"}},
        ],
    }
    if settings["image_pull_secret"] is not None:
        pod_spec["imagePullSecrets"] = [{"name": settings["image_pull_secret"]}]
    service_account = {
        "apiVersion": "v1", "kind": "ServiceAccount",
        "metadata": _metadata(name, namespace, labels),
        "automountServiceAccountToken": False,
    }
    config_map = {
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": _metadata(config_name, namespace, labels),
        "data": {"config.json": encoded},
    }
    service = {
        "apiVersion": "v1", "kind": "Service",
        "metadata": _metadata(name, namespace, labels),
        "spec": {"type": "ClusterIP", "selector": labels,
                 "ports": [{"name": "https", "port": 8443,
                            "targetPort": "https", "protocol": "TCP"}]},
    }
    stateful_set = {
        "apiVersion": "apps/v1", "kind": "StatefulSet",
        "metadata": _metadata(name, namespace, labels),
        "spec": {
            "serviceName": name, "replicas": 1,
            "selector": {"matchLabels": labels},
            "updateStrategy": {"type": "RollingUpdate"},
            "template": {
                "metadata": {"labels": labels, "annotations": {
                    "citadel.example/config-sha256": config_sha,
                    "citadel.example/secret-revision": settings["secret_revision"],
                }},
                "spec": pod_spec,
            },
            "volumeClaimTemplates": [{
                "metadata": {"name": "state", "labels": labels},
                "spec": {"accessModes": ["ReadWriteOncePod"],
                         "storageClassName": settings["storage_class"],
                         "resources": {"requests": {"storage": settings["storage_size"]}}},
            }],
        },
    }
    peers = [{
        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": item}},
        "podSelector": {"matchLabels": {"citadel-access": domain}},
    } for item in settings["client_namespaces"]]
    policy = {
        "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
        "metadata": _metadata(name, namespace, labels),
        "spec": {"podSelector": {"matchLabels": labels},
                 "policyTypes": ["Ingress", "Egress"],
                 "ingress": [{"from": peers,
                              "ports": [{"protocol": "TCP", "port": 8443}]}],
                 "egress": []},
    }
    return {"apiVersion": "v1", "kind": "List",
            "items": [service_account, config_map, service, stateful_set, policy]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--output", type=Path,
                        help="Write JSON manifest here; omit to print to stdout")
    args = parser.parse_args()
    try:
        settings = load_settings(args.config)
        encoded = json.dumps(render(settings), indent=2, sort_keys=True) + "\n"
        if args.output is None:
            print(encoded, end="")
        else:
            args.output.write_text(encoded, encoding="utf-8")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
