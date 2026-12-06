# gVisor runtime telemetry

Native Sentry diagnostics and guest syscall activity are separate sources.
Neither is application stdout, installer health or Tetragon host events.
The independent [runtime package](https://github.com/akingscote/straightjacket/blob/main/runtime-telemetry/README.md) owns sessions,
SDK, decoder and CLI; the companion is a consumer.

## Capture path

```text
installed native SecCheck policy -> node-owned runsc session -> private Unix sink
  -> bounded shared replay -> authenticated Kubernetes exec -> SDK / CLI / app
```

Consumers verify cluster, Pod UID, node, CRI and owned installer identity.
They inspect the installed policy revision before subscribing. An unrelated
native `Default` session is refused, never overwritten.

The first subscriber starts capture; compatible consumers share it; the final
release/expiry stops it. Membership renewal bounds abandoned captures, not sandbox
Pause. Changing/removing policy closes affected sessions and requires
resubscription without restarting Pods.

## Installed native capture policy

`assets/runtime/telemetry-policy.yaml` declares the reviewed raw SecCheck points
and context. Pulumi mounts it in the installer; the agent supplies only its
owned sink. Consumers cannot pass capture rules, arbitrary sinks or host paths.
This policy is separate from editable deployment-profile bundles.

The baseline selects file/process/socket observations, not every Linux syscall.
Arguments are numeric; pointer values are not decoded filenames, buffers, argv
or environment. The decoder names Linux x86_64 calls and preserves unknown IDs
and zero results. Process names are untrusted short labels, not attested paths.
One Pod is one sandbox, regardless of container count.

This is on-demand capture, not first-instruction/startup coverage.

## Diagnostics

New sandboxes inherit native JSON diagnostic routing. Live warning/info/debug
controls affect the whole sandbox and persist after a reader stops. Existing
Pods without the boot-only destination need explicit redeployment; no automatic
restart is performed.

Root-only volatile files are periodically copy-truncated above per-file/aggregate
thresholds, with explicit rotation gaps. They are not durable storage or hard
quotas. Guest syscall events do not use these files.

## Loss and cleanup

Upstream retries are zero. Slow receivers can lose native events before the
collector sees them. Node queue loss, replay eviction and viewer loss are
separate. Current bounds include 48 KiB wire records, a 128-record/1 MiB output
queue and 2,000-record/8 MiB replay per capture.

Keep native loss generation/counters, producer sequences, epochs and explicit
gaps. Restart invalidates memory replay. Stop drains accepted packets under a
bounded deadline; unconfirmed cleanup is an error, not success.
It cannot recover earlier dropped or evicted events.

[Strict zero-loss delivery](strict-telemetry.md) requires a different coordinated
backpressure/durability contract. Larger queues and viewer filters do not provide it.

## Enforcement is separate

The native remote sink sends observations; it cannot receive per-syscall allow/
deny decisions. Capture filters select observations, not permitted execution.
Do not expose a guest-blocking toggle backed only by this asynchronous stream.
Transport validation is not attestation against a compromised host or Sentry.

Current Falco no longer supplies its old gVisor engine
([removal](https://github.com/falcosecurity/falco/pull/3797)).
The pinned gVisor SecCheck/remote-sink interfaces are used directly.
