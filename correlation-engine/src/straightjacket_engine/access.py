"""Explicit target-side consumer registration and cross-cluster credential binding."""

import argparse
import asyncio
import base64
import hashlib
import json
import re
import ssl
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from straightjacket_telemetry.kubernetes import Kubernetes, capture

from .bridge import validate_context
from .config import Target
from .deployment import NAMESPACE, resource
from .tools import kubectl


def consumer_identity(namespace: str, account: str) -> str:
    if any(not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", item) for item in (namespace, account)):
        raise ValueError("Consumer namespace and account must be explicit DNS labels.")
    if namespace in (
        "kube-system",
        "kube-public",
        "kube-node-lease",
        "straightjacket-runtime",
        "straightjacket-system",
        "straightjacket-processing",
        "kyverno",
        "cilium-secrets",
    ):
        raise ValueError("Register external consumers in their own ordinary restricted namespace.")
    return f"system:serviceaccount:{namespace}:{account}"


def render_access(namespace: str, account: str, targets: list[Target]) -> list[dict[str, Any]]:
    actor = consumer_identity(namespace, account)
    if not targets or len(targets) > 64:
        raise ValueError("Registration requires 1..64 exact approved workload targets.")
    name = "sj-consumer-" + hashlib.sha256(actor.encode()).hexdigest()[:20]
    subject = {"kind": "ServiceAccount", "namespace": namespace, "name": account}
    objects: list[dict[str, Any]] = [
        {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": namespace,
                "labels": {
                    "pod-security.kubernetes.io/enforce": "restricted",
                    "pod-security.kubernetes.io/enforce-version": "latest",
                    "pod-security.kubernetes.io/audit": "restricted",
                    "pod-security.kubernetes.io/warn": "restricted",
                },
            },
        },
        {
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": {"name": account, "namespace": namespace},
            "automountServiceAccountToken": False,
        },
    ]
    discovery = resource(
        "ClusterRole",
        name,
        rules=[
            {
                "apiGroups": [""],
                "resources": ["namespaces"],
                "resourceNames": ["kube-system"],
                "verbs": ["get"],
            },
            {
                "apiGroups": ["apiextensions.k8s.io"],
                "resources": ["customresourcedefinitions"],
                "resourceNames": [
                    "sandboxcontrols.sandbox.straightjacket.dev",
                    "sandboxoperations.sandbox.straightjacket.dev",
                ],
                "verbs": ["get"],
            },
        ],
    )
    objects += [
        discovery,
        resource(
            "ClusterRoleBinding",
            name,
            roleRef={
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": name,
            },
            subjects=[subject],
        ),
    ]
    runtime = resource(
        "Role",
        name,
        rules=[
            {
                "apiGroups": ["apps"],
                "resources": ["daemonsets"],
                "resourceNames": ["sandbox-controller"],
                "verbs": ["get"],
            },
            {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]},
        ],
    )
    runtime["metadata"]["namespace"] = "straightjacket-runtime"
    runtime_binding = resource(
        "RoleBinding",
        name,
        roleRef={
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "Role",
            "name": name,
        },
        subjects=[subject],
    )
    runtime_binding["metadata"]["namespace"] = "straightjacket-runtime"
    objects.extend([runtime, runtime_binding])
    for target_namespace in sorted({target.namespace for target in targets}):
        names = sorted({t.pod_name for t in targets if t.namespace == target_namespace})
        role = resource(
            "Role",
            name,
            rules=[
                {
                    "apiGroups": [""],
                    "resources": ["pods"],
                    "resourceNames": names,
                    "verbs": ["get"],
                },
                {
                    "apiGroups": ["sandbox.straightjacket.dev"],
                    "resources": ["sandboxcontrols"],
                    "verbs": ["get", "list"],
                },
                {
                    "apiGroups": ["sandbox.straightjacket.dev"],
                    "resources": ["sandboxoperations"],
                    "verbs": ["get", "list", "create"],
                },
            ],
        )
        role["metadata"]["namespace"] = target_namespace
        binding = resource(
            "RoleBinding",
            name,
            roleRef={
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "Role",
                "name": name,
            },
            subjects=[subject],
        )
        binding["metadata"]["namespace"] = target_namespace
        objects.extend([role, binding])
    clauses = [
        f"(request.namespace == {json.dumps(target.namespace)} && "
        f"object.spec.podName == {json.dumps(target.pod_name)} && "
        f"object.spec.podUID == {json.dumps(target.pod_uid)})"
        for target in targets
    ]
    policy = resource(
        "ValidatingAdmissionPolicy",
        name,
        spec={
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [
                    {
                        "apiGroups": ["sandbox.straightjacket.dev"],
                        "apiVersions": ["v1alpha1"],
                        "resources": ["sandboxoperations"],
                        "operations": ["CREATE"],
                    }
                ]
            },
            "matchConditions": [
                {
                    "name": "registered-consumer",
                    "expression": "request.userInfo.username == " + json.dumps(actor),
                }
            ],
            "validations": [
                {
                    "expression": " || ".join(clauses),
                    "message": "Consumer is limited to the exact approved Pod instances.",
                }
            ],
        },
    )
    policy["metadata"].pop("namespace", None)
    binding = resource(
        "ValidatingAdmissionPolicyBinding",
        name,
        spec={
            "policyName": name,
            "validationActions": ["Deny"],
        },
    )
    binding["metadata"].pop("namespace", None)
    # Apply the target restriction before handing out operation-create permissions.
    return [objects[0], objects[1], policy, binding, *objects[2:]]


async def public_api_ca(kube: Kubernetes) -> bytes:
    base = [*kube.base, "config", "view", "--minify", "--raw", "-o"]
    data = await capture([*base, "jsonpath={.clusters[0].cluster.certificate-authority-data}"])
    if data:
        ca = base64.b64decode(data, validate=True)
    else:
        path = (
            (
                await capture(
                    [
                        *base,
                        "jsonpath={.clusters[0].cluster.certificate-authority}",
                    ]
                )
            )
            .decode()
            .strip()
        )
        if not path:
            raise ValueError("An explicit public target API CA is required.")
        ca = Path(path).read_bytes()
    if b"PRIVATE KEY" in ca:
        raise ValueError("CA input must contain public certificates only, never signing keys.")
    return b"".join(
        cert.public_bytes(serialization.Encoding.PEM)
        for cert in x509.load_pem_x509_certificates(ca)
    )


async def bind_target(
    *,
    workload_context: str,
    workload_kubeconfig: str | None,
    workload_uid: str,
    engine_context: str,
    engine_kubeconfig: str | None,
    engine_uid: str,
    namespace: str,
    account: str,
    rotate: bool,
) -> None:
    actor = consumer_identity(namespace, account)
    validate_context(workload_context, workload_kubeconfig)
    validate_context(engine_context, engine_kubeconfig)
    if workload_uid == engine_uid:
        raise ValueError("Cross-cluster binding requires different verified clusters.")
    binary = await kubectl()
    target = Kubernetes(binary, workload_context, workload_kubeconfig)
    engine = Kubernetes(binary, engine_context, engine_kubeconfig)
    await target.connect()
    await engine.connect()
    if target.cluster_uid != workload_uid or engine.cluster_uid != engine_uid:
        raise ValueError("One of the selected contexts has the wrong cluster identity.")
    ca = await public_api_ca(target)
    server = target.base[target.base.index("--server") + 1]
    parsed = urlsplit(server)
    if (
        parsed.scheme != "https"
        or parsed.username
        or parsed.query
        or parsed.fragment
        or parsed.path not in ("", "/")
        or (parsed.port or 443) != 443
    ):
        raise ValueError("Target API must be a verified HTTPS origin.")
    token = (
        (
            await capture(
                [
                    *target.base,
                    "-n",
                    namespace,
                    "create",
                    "token",
                    account,
                    "--duration=1h",
                ]
            )
        )
        .decode()
        .strip()
    )
    if not token:
        raise ValueError("Target token issuance returned an empty credential.")
    tls = ssl.create_default_context(cadata=ca.decode())
    async with httpx.AsyncClient(verify=tls, timeout=15, follow_redirects=False) as client:
        response = await client.get(
            server.rstrip("/") + "/api/v1/namespaces/kube-system",
            headers={"Authorization": "Bearer " + token},
        )
        response.raise_for_status()
        if response.json()["metadata"]["uid"] != workload_uid:
            raise ValueError("Scoped target credential resolved to a different workload cluster.")
    secret = resource(
        "Secret",
        "engine-target-access",
        type="Opaque",
        stringData={
            "server": server,
            "ca.crt": ca.decode(),
            "token": token,
            "cluster_uid": workload_uid,
            "actor": actor,
        },
    )
    secret["metadata"]["annotations"] = {
        "straightjacket.dev/target-cluster": workload_uid,
        "straightjacket.dev/control-actor": actor,
    }
    if rotate:
        existing = await engine.raw(f"/api/v1/namespaces/{NAMESPACE}/secrets/engine-target-access")
        if existing["metadata"].get("annotations") != secret["metadata"]["annotations"]:
            raise ValueError("Refusing to overwrite an unrelated target credential.")
        secret["metadata"]["resourceVersion"] = existing["metadata"]["resourceVersion"]
    result = subprocess.run(
        [*engine.base, "-n", NAMESPACE, "replace" if rotate else "create", "-f", "-"],
        input=json.dumps(secret).encode(),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        timeout=30,
        check=False,
    )
    if result.returncode:
        raise RuntimeError("Target credential write failed; existing credential was not reset.")
    print("Target credential bound. It is short-lived; renew explicitly before expiry.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    render_parser = commands.add_parser("render")
    render_parser.add_argument("--config", type=Path, required=True)
    render_parser.add_argument("--consumer-namespace", default="straightjacket-consumers")
    render_parser.add_argument("--consumer-account", default="correlation-engine")
    bind = commands.add_parser("bind-target")
    bind.add_argument("--workload-context", required=True)
    bind.add_argument("--workload-kubeconfig")
    bind.add_argument("--workload-cluster-uid", required=True)
    bind.add_argument("--engine-context", required=True)
    bind.add_argument("--engine-kubeconfig")
    bind.add_argument("--engine-cluster-uid", required=True)
    bind.add_argument("--consumer-namespace", default="straightjacket-consumers")
    bind.add_argument("--consumer-account", default="correlation-engine")
    bind.add_argument("--rotate", action="store_true")
    bind.add_argument("--confirm-write", action="store_true", required=True)
    args = parser.parse_args()
    if args.command == "render":
        config = json.loads(args.config.read_text())
        actor = consumer_identity(args.consumer_namespace, args.consumer_account)
        if config.get("control_actor") != actor:
            raise ValueError("Registration actor differs from the engine's declared control_actor.")
        print(
            yaml.safe_dump_all(
                render_access(
                    args.consumer_namespace,
                    args.consumer_account,
                    [Target.model_validate(target) for target in config.get("targets", [])],
                ),
                sort_keys=False,
            )
        )
    else:
        asyncio.run(
            bind_target(
                workload_context=args.workload_context,
                workload_kubeconfig=args.workload_kubeconfig,
                workload_uid=args.workload_cluster_uid,
                engine_context=args.engine_context,
                engine_kubeconfig=args.engine_kubeconfig,
                engine_uid=args.engine_cluster_uid,
                namespace=args.consumer_namespace,
                account=args.consumer_account,
                rotate=args.rotate,
            )
        )


if __name__ == "__main__":
    main()
