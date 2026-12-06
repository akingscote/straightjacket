# gVisor checkpoint investigation

The authorized disposable-workload test on the current lab used pinned
`runsc release-20261109.0`, systrap, sandbox networking and the existing
`io.containerd.runsc.v1` handler. No operator workload was checkpointed and
containerd was not restarted.

## What actually worked

An owned restricted gVisor Pod ran a counter process. From the workload node's
privileged installer context, the matching sandbox was checkpointed with:

```text
runsc --root=/run/containerd/runsc/k8s.io --platform=systrap --network=sandbox \
  checkpoint --image-path=<unique-owned-directory> --leave-running <sandbox-id>
```

The command succeeded and produced `checkpoint.img`, `pages.img` and
`pages_meta.img`. The process counter continued from 8 to 9, and CRI-backed
`kubectl exec` still worked afterward. The checkpoint files and unique test
namespace were removed in cleanup.

`--leave-running` performs an immediate runtime restore; this validates that
specific path, **not restoration into a replacement Kubernetes Pod**.

## What did not work

The native CRI path, `crictl checkpoint --export=... <container-id>`, failed with
`criu binary not found in shim path or system PATH`. Installing CRIU is not
assumed to make runsc's state compatible with containerd's generic checkpoint
format. No packages were added to the managed node to bypass that failure.

## Required before exposing a general restore action

- Map Pod UID, node, CRI container and runsc sandbox identity, then revalidate
  before every privileged action. Never accept arbitrary host commands or paths.
- Account for the whole sandbox, including multiple containers and gofers.
- Prove independent restore with the pinned shim/containerd, mounts and network
  lifecycle; do not restore outside Kubernetes and label that Pod recovery.
- Treat artifacts as sensitive memory/filesystem evidence with private
  permissions, strict size/duration budgets, explicit export and expiry.
- Warn that checkpointing normally stops processes and that even leave-running
  may affect runtime PIDs, network connections and application timing.
- Preserve admission, mandatory gVisor and Cilium policy after restore; use only
  owned test workloads until these invariants have been verified.

Straightjacket now supports this exact, bounded checkpoint path through the
optional sandbox controller. It uploads the three files directly to a configured
private Blob container and publishes a digest-bearing manifest last. It does not
run a generic privileged command. See [the controller review guide](sandbox-controller.md).

The companion exposes pause/resume and **leave-running snapshot** as reviewed
`SandboxOperation` requests. General restore from an old checkpoint remains
unavailable.

Reference: [gVisor checkpoint/restore](https://gvisor.dev/docs/user_guide/checkpoint_restore/).
