# Straightjacket sandbox controller

This standalone, standard-library-only node agent executes a fixed set of gVisor
sandbox lifecycle operations for workloads on the same Kubernetes node. It is not an
HTTP service or a general command runner.

The optional AKS packaging embeds `src/straightjacket_sandbox_controller/controller.py` in a
ConfigMap and runs it in a privileged DaemonSet. Callers create namespaced
`SandboxOperation` resources instead of accessing the agent directly. The
controller:

- permits only `pause`, `resume`, and `snapshot`;
- accepts only non-system Pods on its own workload node;
- revalidates the Pod UID, gVisor runtime and CRI container identity;
- keeps a sandbox paused until an explicit `resume` operation;
- executes up to eight independent pause/resume operations concurrently per node,
  while fencing the same sandbox and suppressing duplicate in-flight operation UIDs;
- owns durable `SandboxControl` pause holds with authenticated, revision-checked
  acquisition/release, native admission protection and cross-process fencing;
- preserves manual holds and refuses legacy resume/snapshot bypasses;
- uses `runsc checkpoint --leave-running` for snapshots;
- uploads the three gVisor files directly, then publishes `manifest.json` last;
- never accepts a host path, command, sandbox ID, storage account, or container
  from an operation.

The correlation engine is one downstream consumer, not an authorization
prerequisite or the owner of this interface. Any independently RBAC-authorized
service account can submit protocol-1 coordinated pause/resume with
`requestedBy` matching its authenticated Kubernetes identity. Different actors
own independent holds, even with the same decision ID. Service accounts cannot
use unqualified legacy actions or snapshots; ordinary manual-user compatibility
and controller-only ledger/status writes are unchanged. No wildcard consumer
RBAC grants or engine namespace are required.

Pulumi provisions storage at deployment time. Blob names include cluster UID,
namespace, Pod UID, and operation UID. The controller uses Azure Workload
Identity and has no storage credential in environment variables or source.
Namespace batching is a client feature over the same per-Pod API, not an atomic
namespace freeze. Controller workers never roll back other Pods after a partial
failure or resume a hold on timeout/shutdown.

From the repository root:

```sh
mise run sandbox-controller-check
```

The agent remains one embedded standard-library file; CEL/YAML dependencies
are development-only admission tests. See
[`docs/sandbox-controller.md`](../docs/sandbox-controller.md#controller-owned-pause-holds-protocol-1)
for capability discovery, operation/status fields, crash recovery and limits.
The ownership protocol is offline-tested, not yet live-AKS verified.
