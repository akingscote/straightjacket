# Workload isolation

Every non-system namespace requires gVisor, workload-pool placement, restricted
Pod Security and default-deny networking. This is a custom experimental AKS
integration, not Microsoft's managed pod-sandboxing product.

## Admission and scope

The authoritative exclusions are in `src/straightjacket/namespaces.py`:
`kube-system`, `kube-public`, `kube-node-lease`, `cilium-secrets`, `kyverno`,
`straightjacket-system` and `straightjacket-runtime`.
All other names, including `default`, new namespaces and `kube-` lookalikes,
are workloads. User-controlled labels grant no exemption.

`workload.namespace` is only a bootstrap namespace/CSI identity example.
Applications can use other namespaces without changing the boundary.
Tenant RBAC must not permit deployments into reserved platform namespaces.

Kyverno's modern `policies.kyverno.io/v1` CEL policies fill omitted gVisor,
placement and security settings. Explicit conflicting values are rejected.
Policies handle Pods, standard controller templates and CronJobs; app/init/
ephemeral container security is checked.

Native ValidatingAdmissionPolicy/Deny backstops remain essential: Kyverno may
deregister webhooks when scaled to zero. Missing runtime/security/trust settings
must then fail closed, not become runc. Direct Pod prebinding is rejected;
unchanged nodeName on an already-bound Pod update is allowed.
Namespace background reconciliation excludes system namespaces in its **targets**
as well as triggers.

There is no workload annotation or label opt-out. Existing Pods are not
retroactively restarted/resandboxed by admission changes.
Cluster administrators and compromised hosts are outside this threat boundary.

## Runtime installation

The privileged `gvisor-installer` runs on Linux/amd64 workload nodes. It:

1. Verifies the pinned complete gVisor archive and checksum.
2. Installs the runtime under a versioned path without replacing default runc.
3. Preserves managed containerd configuration, adding a dedicated import/drop-in.
4. Restarts containerd only when needed and checks the active CRI handler.
5. Publishes the protected
   `straightjacket.dev.node-restriction.kubernetes.io/gvisor-ready` label.

RuntimeClass scheduling requires that label. Failed verification removes
readiness; there is no alternate-runtime fallback. The label is installer
health, not remote attestation.

gVisor uses systrap, not nested KVM. Containerd changes can affect node availability.
Reconcile new/reimaged nodes through the installer; removing its DaemonSet alone
does not undo host changes. Reviewed node replacement/reimage is the clean removal
path. Secure Boot/vTPM stay enabled.

## Networking, trust and observations

Cilium selects the same workload scope for default-deny and reviewed exact
DNS/inspected-HTTPS exceptions. Observation never grants traffic permission.
Scoped/capture labels can exclude ordinary allows, not weaken mandatory denial,
runtime or trust safeguards.

Admission mounts public roots plus the lab CA at conventional container trust
paths. It does not modify node trust stores or support every custom/pinned client.
[PKI and rotation](pki-csi.md).

Host Tetragon is not guest syscall capture; Hubble flows are not packets.
The installer also reconciles [host canaries](host-canaries.md); file coverage
and the node's loaded Tetragon policy are independent of gVisor readiness.
Native SecCheck is observational, not syscall allow/deny enforcement.
[Telemetry boundaries](telemetry.md).
The optional [sandbox controller](sandbox-controller.md) handles fixed lifecycle
operations separately from admission.

## Verification

Use the explicit kubeconfig/context from [deployment](deployment.md):

```sh
mise -C runtime-telemetry -E live exec -- kubectl \
  --kubeconfig "$LAB_KUBECONFIG" --context "$LAB_CONTEXT" get runtimeclass gvisor
mise -C runtime-telemetry -E live exec -- kubectl \
  --kubeconfig "$LAB_KUBECONFIG" --context "$LAB_CONTEXT" \
  create --dry-run=server -f your-workload.yaml -o yaml
```

In an owned disposable namespace, verify missing-value mutation, explicit-runc/
privilege/prebinding rejection, controller paths, real runtime execution and
allowed/denied network traffic. Readiness/dry-run alone is insufficient.
Never delete the native backstop or disable TLS verification to pass a test.
