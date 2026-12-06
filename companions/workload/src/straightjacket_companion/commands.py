"""Reviewed copy-only command recipes. This module never executes commands."""

import copy
import re
import shlex
from pathlib import Path
from typing import Any

import yaml
from straightjacket_telemetry.validation import allowed_domains as allowed_domains

ASSETS = Path(__file__).resolve().parents[2] / "assets"
CORE_PRODUCTS = ("cilium", "tetragon", "kyverno", "gvisor")


def dns_label(value: str, field: str) -> str:
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", value):
        raise ValueError(f"{field} must be a Kubernetes DNS label (1-63 lowercase characters).")
    return value


def network_manifest(namespace: str, pod_name: str, image: str | None = None) -> dict[str, Any]:
    manifest = yaml.safe_load((ASSETS / "network-debug-pod.yaml").read_text())
    manifest["metadata"].update(
        namespace=dns_label(namespace, "Namespace"), name=dns_label(pod_name, "Pod name")
    )
    if image is not None:
        if not isinstance(image, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]*", image):
            raise ValueError(
                "The network toolbox image must be a valid, non-empty image reference."
            )
        manifest["spec"]["containers"][0]["image"] = image
    return manifest


def entry(
    title: str,
    description: str,
    command: str | None,
    effect: str = "read-only",
    requires: str = "kubectl",
) -> dict[str, Any]:
    return {
        "title": title,
        "description": description,
        "command": command,
        "effect": effect,
        "requires": requires,
        "available": command is not None,
    }


def sections(
    product: str,
    context: str,
    namespace: str,
    pod_name: str,
    domains: list[str],
    system_namespaces: list[str],
    image: str | None = None,
    command_prefix: tuple[str, ...] = (),
    kubeconfig: Path | None = None,
) -> list[dict[str, Any]]:
    dns_label(namespace, "Namespace")
    dns_label(pod_name, "Pod name")
    if namespace in system_namespaces:
        raise ValueError("Choose a non-system namespace for workload testing.")
    if not context or any(ord(char) < 32 or ord(char) == 127 for char in context):
        raise ValueError("Select a configured kubeconfig context first.")
    domains = allowed_domains(domains)

    def kubectl(*args: str) -> str:
        config = ["--kubeconfig", str(kubeconfig)] if kubeconfig else []
        return shlex.join([*command_prefix, "kubectl", "--context", context, *config, *args])

    def group(title: str, commands: list[dict[str, Any]]) -> dict[str, Any]:
        return {"title": title, "commands": commands}

    manifest = network_manifest(namespace, pod_name, image)
    deploy = (
        "(\nset -e\n"
        + kubectl("apply", "-f", "-")
        + " <<'STRAIGHTJACKET_YAML'\n"
        + yaml.safe_dump(manifest, sort_keys=False)
        + "STRAIGHTJACKET_YAML\n"
        + kubectl(
            "-n", namespace, "wait", "--for=condition=Ready", f"pod/{pod_name}", "--timeout=150s"
        )
        + "\n)"
    )
    public_ca = kubectl(
        "-n",
        "straightjacket-system",
        "get",
        "secret",
        "lab-root-ca",
        "-o",
        "jsonpath={.data.ca\\.crt}",
    )
    configmap = (
        kubectl("-n", namespace, "create", "configmap", "lab-root-ca")
        + ' --from-literal=ca.crt="$PUBLIC_CA" --dry-run=client -o yaml'
    )
    trust = (
        "(\nset -euo pipefail\n"
        f'PUBLIC_CA="$({public_ca} | base64 --decode | openssl x509 -outform PEM)"\n'
        f"{configmap} | {kubectl('-n', namespace, 'apply', '-f', '-')}\n)"
    )
    setup = group(
        "Network test workload",
        [
            entry(
                "Create namespace (only if new)",
                "Skip existing namespaces. "
                "Non-system namespaces automatically inherit the baseline.",
                kubectl("create", "namespace", namespace),
                "writes-cluster",
            ),
            entry(
                "Prepare public lab-CA trust",
                "Copies only the public CA into this namespace, never the proxy or signing key. "
                "Requires access to the named public Secret; a manual copy, not autorotation.",
                trust,
                "writes-cluster",
                "kubectl, base64, OpenSSL; bash or zsh",
            ),
            entry(
                "Deploy network toolbox",
                "Alpine-based, not Ubuntu. Includes bash, curl and wget; runs non-root in gVisor, "
                "does not start its bundled web server. "
                "Waits for readiness; requires the trust ConfigMap.",
                deploy,
                "writes-cluster",
            ),
            entry(
                "Open interactive bash",
                "Stays running after you exit. Tools are already installed; no apt/root required.",
                kubectl("-n", namespace, "exec", "-it", pod_name, "--", "/bin/bash"),
                "interactive",
            ),
            entry(
                "Show installed tools",
                "Check the actual OS plus curl/wget versions in the selected pod.",
                kubectl(
                    "-n",
                    namespace,
                    "exec",
                    pod_name,
                    "--",
                    "/bin/bash",
                    "-lc",
                    "cat /etc/os-release; curl --version; wget --version",
                ),
            ),
            entry(
                "Remove the test pod",
                "Deletes only the named test pod, not the namespace or public trust ConfigMap.",
                kubectl("-n", namespace, "delete", "pod", pod_name),
                "writes-cluster",
            ),
        ],
    )
    network = group(
        "Connectivity checks",
        [
            entry(
                "HTTPS to the profile's allowed domain",
                "Uses the local DNS snapshot, not live policy discovery. "
                "Verifies the lab CA; no -k.",
                kubectl(
                    "-n",
                    namespace,
                    "exec",
                    pod_name,
                    "--",
                    "curl",
                    "--fail",
                    "--show-error",
                    "--max-time",
                    "15",
                    "--head",
                    f"https://{domains[0]}/",
                ),
            ),
            entry(
                "wget to the profile's allowed domain",
                "Checks HTTPS with the mounted public lab CA.",
                kubectl(
                    "-n",
                    namespace,
                    "exec",
                    pod_name,
                    "--",
                    "wget",
                    "--ca-certificate=/mnt/trust/ca.crt",
                    "--server-response",
                    "--spider",
                    "--timeout=15",
                    f"https://{domains[0]}/",
                ),
            ),
            entry(
                "Plain HTTP should fail",
                "Expected failure under the Straightjacket baseline: port 80 is not allowed.",
                kubectl(
                    "-n",
                    namespace,
                    "exec",
                    pod_name,
                    "--",
                    "curl",
                    "--max-time",
                    "10",
                    "--head",
                    f"http://{domains[0]}/",
                ),
            ),
        ],
    )
    blocked = next(
        (name for name in ("example.com", "example.net", "example.org") if name not in domains),
        None,
    )
    if blocked:
        network["commands"].append(
            entry(
                "Unapproved DNS should fail",
                "Expected DNS refusal under the profile's allowlist. "
                "Failure is the intended result.",
                kubectl(
                    "-n",
                    namespace,
                    "exec",
                    pod_name,
                    "--",
                    "curl",
                    "--max-time",
                    "10",
                    f"https://{blocked}/",
                ),
            )
        )
    flows = group(
        "Cilium and Hubble",
        [
            entry(
                "Cilium status",
                "Status from one selected Cilium agent.",
                kubectl(
                    "-n",
                    "kube-system",
                    "exec",
                    "daemonset/cilium",
                    "-c",
                    "cilium",
                    "--",
                    "cilium-dbg",
                    "status",
                ),
            ),
            entry(
                "Stream Cilium agent logs",
                "Follows logs across matching agents, with pod prefixes.",
                kubectl(
                    "-n",
                    "kube-system",
                    "logs",
                    "-l",
                    "k8s-app=cilium",
                    "-c",
                    "cilium",
                    "--prefix",
                    "--max-log-requests=10",
                    "--tail=100",
                    "--follow",
                ),
            ),
            entry(
                "Stream live packet-drop notifications",
                "Node-local datapath notifications, not a full packet capture or PCAPng export.",
                kubectl(
                    "-n",
                    "kube-system",
                    "exec",
                    "daemonset/cilium",
                    "-c",
                    "cilium",
                    "--",
                    "cilium-dbg",
                    "monitor",
                    "--type",
                    "drop",
                ),
            ),
            entry(
                "Open Hubble UI tunnel",
                "Keep this terminal open, then visit http://127.0.0.1:12000. "
                "No streaming into this app.",
                kubectl("-n", "kube-system", "port-forward", "service/hubble-ui", "12000:80"),
            ),
        ],
    )
    tetragon = group(
        "Tetragon runtime events",
        [
            entry(
                "Stream Tetragon JSON events",
                "Host runtime events across agents. Tetragon does not see gVisor guest syscalls "
                "as ordinary host application syscalls.",
                kubectl(
                    "-n",
                    "kube-system",
                    "logs",
                    "-l",
                    "app.kubernetes.io/name=tetragon",
                    "-c",
                    "export-stdout",
                    "--prefix",
                    "--max-log-requests=10",
                    "--tail=100",
                    "--follow",
                ),
            ),
            entry(
                "List cluster tracing policies",
                "Read-only; does not apply Sigkill/enforcement examples.",
                kubectl("get", "tracingpolicies"),
            ),
            entry(
                "List namespace tracing policies",
                "Lists namespaced tracing policies across namespaces.",
                kubectl("get", "tracingpoliciesnamespaced", "-A"),
            ),
        ],
    )
    preview = copy.deepcopy(manifest)
    preview["spec"].pop("runtimeClassName")
    preview["spec"].pop("nodeSelector")
    admission = group(
        "Admission and policy inspection",
        [
            entry(
                "Admission controller health",
                "Includes the namespace-security background reconciler.",
                kubectl("-n", "kyverno", "get", "deployments"),
            ),
            entry(
                "Stream admission controller logs",
                "Follows matching admission replicas. Does not weaken or stop admission.",
                kubectl(
                    "-n",
                    "kyverno",
                    "logs",
                    "-l",
                    "app.kubernetes.io/component=admission-controller",
                    "--prefix",
                    "--max-log-requests=10",
                    "--tail=100",
                    "--follow",
                ),
            ),
            entry(
                "Inspect current CEL policies",
                "Modern Kyverno APIs; not legacy ClusterPolicy execution.",
                kubectl("get", "mutatingpolicies,validatingpolicies,generatingpolicies"),
            ),
            entry(
                "Inspect native fail-closed guards",
                "These remain active if Kyverno deregisters its webhooks.",
                kubectl("get", "validatingadmissionpolicies,validatingadmissionpolicybindings"),
            ),
            entry(
                "Preview automatic defaults (no Pod created)",
                "Inspect returned YAML for gvisor and workload-pool selection. "
                "Requires the namespace.",
                kubectl("create", "--dry-run=server", "-f", "-", "-o", "yaml")
                + " <<'STRAIGHTJACKET_YAML'\n"
                + yaml.safe_dump(preview, sort_keys=False)
                + "STRAIGHTJACKET_YAML",
            ),
        ],
    )
    sandbox = group(
        "Sandbox execution and logs",
        [
            entry(
                "Inspect pod runtime and placement",
                "Configuration evidence; also check execution using uname below.",
                kubectl(
                    "-n",
                    namespace,
                    "get",
                    "pod",
                    pod_name,
                    "-o",
                    'jsonpath=runtime={.spec.runtimeClassName} node={.spec.nodeName}{"\\n"}',
                ),
            ),
            entry(
                "Prove gVisor execution",
                "Expect a gvisor compatibility-kernel suffix. The toolbox includes uname.",
                kubectl("-n", namespace, "exec", pod_name, "--", "uname", "-r"),
            ),
            entry(
                "Stream sandboxed application stdout",
                "Normal container stdout/stderr. This is not guest syscall/event telemetry.",
                kubectl("-n", namespace, "logs", f"pod/{pod_name}", "--tail=100", "--follow"),
            ),
            entry(
                "Stream gVisor installer health logs",
                "Node runtime installation/reconciliation logs, not application runtime events.",
                kubectl(
                    "-n",
                    "straightjacket-runtime",
                    "logs",
                    "-l",
                    "app=gvisor-installer",
                    "--prefix",
                    "--max-log-requests=10",
                    "--tail=100",
                    "--follow",
                ),
            ),
            entry(
                "Inspect runtime readiness",
                "Missing handler/readiness must not fall back to runc.",
                kubectl("get", "runtimeclass", "gvisor", "-o", "yaml"),
            ),
            entry(
                "gVisor guest runtime-event streaming",
                "Available through the independent straightjacket-telemetry CLI and viewer. "
                "Guest activity uses an owned, bounded seccheck lease. "
                "Select the exact running Pod instance for an identity-bound copy-only command. "
                "Diagnostic levels are separate from the installed guest capture policy.",
                None,
                "not-available",
                "Dashboard > gVisor runtime streaming; runtime-telemetry/README.md",
            ),
        ],
    )
    policy = group(
        "Network policy inspection",
        [
            entry(
                "Inspect allowed domains and TLS rules",
                "Reads the selected cluster's actual policy.",
                kubectl(
                    "get",
                    "ciliumclusterwidenetworkpolicy",
                    "non-system-dns-https-allowlist",
                    "-o",
                    "yaml",
                ),
            ),
            entry(
                "Inspect default deny and system exemptions",
                "The baseline selects all non-system namespaces.",
                kubectl(
                    "get", "ciliumclusterwidenetworkpolicy", "non-system-default-deny", "-o", "yaml"
                ),
            ),
        ],
    )
    access = group(
        "Cluster access and capacity",
        [
            entry(
                "Nodes and roles",
                "Read-only node placement overview.",
                kubectl("get", "nodes", "-L", "agentpool"),
            ),
            entry(
                "Node CPU and memory usage",
                "Requires the cluster metrics API.",
                kubectl("top", "nodes"),
            ),
            entry(
                "Pod CPU and memory usage",
                "Actual metrics, not local configuration snapshots.",
                kubectl("top", "pods", "-A"),
            ),
            entry(
                "Open k9s on this context",
                "Runs locally and explicitly selects this cluster.",
                shlex.join(
                    [*command_prefix, "k9s", "--context", context]
                    + (["--kubeconfig", str(kubeconfig)] if kubeconfig else [])
                ),
                "interactive",
                requires="k9s",
            ),
        ],
    )
    mapping = {
        "cilium": [flows, policy, setup, network],
        "hubble": [flows],
        "envoy": [flows, policy],
        "tetragon": [tetragon, setup],
        "kyverno": [admission, setup],
        "gvisor": [sandbox, setup, network],
        "gvisor-telemetry": [sandbox],
        "dns": [policy, setup, network],
        "network-policy": [policy, setup, network],
        "network-tests": [setup, network, sandbox],
        "tls": [setup, network],
        "aks": [access, setup],
        "gateway": [
            group(
                "Gateway routing",
                [
                    entry(
                        "Gateway classes",
                        "Controller registration and acceptance.",
                        kubectl("get", "gatewayclasses"),
                    ),
                    entry(
                        "Gateways and routes",
                        "An empty list is normal before applications expose routes.",
                        kubectl("get", "gateways,httproutes,grpcroutes,tlsroutes", "-A"),
                    ),
                ],
            )
        ],
    }
    return mapping.get(
        product,
        [
            group(
                "Integration commands",
                [
                    entry(
                        "Inspect platform namespaces",
                        "No live status is implied by this card's local review stage.",
                        kubectl("get", "namespaces"),
                    ),
                ],
            )
        ],
    )
