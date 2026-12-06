# Pause, resume and snapshots

The optional independent controller performs fixed gVisor lifecycle operations.
It is disabled by default and is not owned by the companion or processing engine.
One Kubernetes Pod is one sandbox: actions affect **all its containers**.

## Optional AKS deployment

```yaml
straightjacket:sandbox_controller:
  enabled: true
  storage_container: sandbox-snapshots
  grant_deployer_downloads: false
```

Review the explicit-stack Pulumi preview before deployment. This adds a
node-privileged DaemonSet, private StorageV2 account/container and an exact
Workload Identity federation with Blob Data Contributor.
The account disables public Blob access, Shared Key and cross-tenant replication,
and requires HTTPS/TLS 1.2. Retention/versioning/immutability need separate review.

Optional `grant_deployer_downloads: true` gives the Pulumi caller account-scoped
Blob Data Reader/delegation access, not writes. Other operators need their own
permission. Subscription Owner alone does not grant Blob reads.
No storage credential enters a Secret, ConfigMap or Pulumi input/output.

The controller runs only on verified Linux/amd64 workload nodes with the protected
gVisor-ready label. It derives CRI/sandbox identity and uses pinned runsc.
It is node-root trust, **not an arbitrary host command/path runner**.

## Operation interface

After [CLI setup](https://github.com/akingscote/straightjacket/blob/main/cli/README.md):

```sh
mise run sj -- pause workloads/my-app --cluster lab
mise run sj -- resume workloads/my-app --cluster lab
mise run sj -- snapshot workloads/my-app --cluster lab
```

Register `lab` against explicit verified credentials first.
The CLI checks identity, controller rollout and ownership. `--dry-run` performs
preflight without writes; `--safe` adds server dry-run and repeat checks.

Pause is **indefinite**. Client timeout, Ctrl+C, restarts and telemetry lease
expiry never resume it. Resume must be explicit and authorised.
Snapshot requires a running sandbox with no holds.
Namespace pause/resume selects a finite cohort, not an atomic namespace lock;
new/replacement Pods are not included and partial failures do not roll back.

The underlying request is immutable:

```yaml
apiVersion: sandbox.straightjacket.dev/v1alpha1
kind: SandboxOperation
metadata:
  name: snapshot-unique-id
  namespace: workloads
spec:
  podName: my-app
  podUID: EXACT_POD_UID
  action: snapshot
```

Only pause/resume/snapshot are supported. Clients cannot supply node, sandbox,
container, executable, host path or storage endpoint. System namespaces, stale
UIDs, node changes, runtime mismatches and inconsistent CRI identity are rejected.
The controller serialises one sandbox while allowing bounded parallel work on
different sandboxes; snapshot upload has a separate bounded worker.

## Controller-owned pause holds (protocol 1)

The controller enrolls eligible running workload Pods in a namespaced
`SandboxControl`. Its immutable spec contains Pod name/UID; it has no Pod
ownerReference that could silently erase holds during garbage collection.
Consumers identify it by exact spec and UID, not just its generated name.

Before coordinated operations, verify:

1. Both operation/control CRDs advertise
   `sandbox.straightjacket.dev/coordination-protocol: "1"`.
2. The controller template and **all owned Pods**, including terminating ones,
   advertise protocol 1, with the current generation fully updated/ready.
3. The exact ledger reports protocol 1, known ownership, no unresolved pending
   action and matching native identity observed within 30 seconds.

Missing/mixed support is unavailable, never permission to use a legacy resume.

| Ledger status | Meaning |
| --- | --- |
| `revision` | Monotonic ownership revision; pure observation does not consume it |
| `bindingGeneration` | Starts at 1; an existing binding is not retargeted |
| `nodeName`, `sandboxID` | Controller-resolved native binding |
| `ownership` | Known or unknown, independent of observed runtime state |
| `runtime` | State, observation time, Pod UID, node and sandbox |
| `holds` | Actor-owned coordinated/manual/unknown holds, including unresolved state |
| `pendingAction` | Durable native intent, retained on ambiguity |
| `decisions` | Bounded durable deduplication receipts, never silently evicted |

A native running observation does not erase a hold. Unexpected state becomes
unknown ownership. A replacement Pod/sandbox/ledger needs fresh enrollment.

Independently RBAC-authorised consumers use:

```yaml
spec:
  podName: my-app
  podUID: EXACT_POD_UID
  action: pause
  coordination:
    protocolVersion: 1
    controlUID: OBSERVED_LEDGER_UID
    bindingGeneration: 1
    expectedRevision: OBSERVED_REVISION
    decisionID: STABLE_DECISION_ID
    incidentID: STABLE_INCIDENT_ID
    requestedBy: system:serviceaccount:security-tools:response-bot
```

The actor above is illustrative, not an allowlist. Admission binds `requestedBy`
to the authenticated username. RBAC separately grants narrow operation reads/
create and ledger/discovery reads. Consumers never write ledgers/status.
Every service-account operation requires coordination; service-account snapshots
and coordinated snapshots are unsupported.

For resume, add `coordination.releaseHoldID`: release **this actor's named hold**,
not unconditional resume. It is forbidden on pause. Persist stable operation
names/specs and reconcile the same request after timeout. Repeated actor/decision
IDs return the original hold; changed requests conflict.

The hold ID is the accepted operation UID. Persist hold/intent before native
pause. Only explicit release of the final known hold can resume the sandbox;
manual, foreign and unknown holds remain protected.
Operation effects are `hold-acquired`, `hold-released-still-paused`, `resumed`,
`failed` or `unknown`, with binding/revision/hold and fresh runtime metadata.
Old `Succeeded` alone never proves current running state.

Native admission/Deny guards immutable specs and controller-only status/ledger
writes, including primary requests where subresource metadata is omitted.
Ordinary users retain manual operations subject to the same protected-hold
checks. The companion cannot impersonate another consumer.

### Fencing and recovery

Shared host locks, inherited native process fences and Kubernetes UID/
resourceVersion compare-and-swap protect actions. Node tombstones prevent API
state loss from silently authorising re-enrollment.
Recovery can reconcile pause intent or confirm an already-completed explicit
resume, but **never initiates native resume**.
Ambiguous actions remain fenced even after the client exits.

There is no timeout escape or generic override. Unknown ownership needs separate
reviewed maintenance, not a benign verdict.
Bounds are 128 holds and 256 completed decisions per binding; exhaustion refuses
new work instead of evicting authority. Pause reserves space for later release.
Only the controller can remove a known-running, unheld ledger after its exact
Pod disappears. Active/unknown ledgers can intentionally block namespace deletion.

## Snapshot and Blob layout

The controller uses `runsc checkpoint --leave-running`: it briefly suspends and
restores the same running sandbox, then uploads directly with Workload Identity.
CLI output is a receipt, not a local staging/upload step.
Checkpoint time depends on memory, mounts and I/O; no fixed latency is guaranteed.

```text
<cluster-uid>/<namespace>/<pod-uid>/<operation-uid>/
  checkpoint.img
  pages.img
  pages_meta.img
  manifest.json
```

The manifest commits last and records runtime/Pod/CRI identity, time, sizes and
SHA-256 digests. Existing content must match. Incomplete prefixes are not complete
snapshots. Uploads use bounded blocks and a 32 GiB aggregate cap; node files are
private sensitive evidence.

Interrupted/failed checkpoint RPCs retain unknown ownership so a delayed restore
cannot bypass a new hold. Snapshot upload runs separately from other sandboxes'
pause/resume work.

The CLI's explicit `--download-sas -o json` uses the operator's Azure login to
issue ten-minute container read/list authorisation. A prefix URL does **not**
narrow that container-wide scope. SAS is never persisted in operation/manifest.
On signing failure after successful upload, refresh the existing operation's
receipt instead of taking another snapshot.
`sj download snapshot --receipt FILE` verifies all four files without Kubernetes
or Azure login; network restrictions still apply.

## Companion and limits

The companion reviews exact Pod/controller identity, dry-runs and binds a short
one-use plan before a lifecycle write. It displays fresh native state separately
from Kubernetes phase and refuses protected/unknown resumes/snapshots.
Completed snapshots can be browsed through committed Blob manifests even after
the Pod disappears. Its SAS links are narrower, per-file read-only links.
There is no delete or restore UI.

Checkpoints are runtime/memory state, **not standalone disk exports or generic
process core dumps**. Leave-running does not prove an old checkpoint can be
restored into a replacement Pod.
[Offline inspection](snapshot-inspection.md) · [Restore limits](gvisor-checkpoint.md).

Validate pause/resume, stale identities, protected holds, failure recovery,
checkpoint hashes and clean owned-resource teardown on the actual deployed
runtime before relying on them. Offline tests and old recordings do not establish
current live qualification.
