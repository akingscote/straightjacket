# Runtime telemetry

Independent node sessions, fixed helpers, Kubernetes transport, decoder, SDK
and CLI. No companion imports or web-service dependency.

## Setup and use

From the repository root:

```sh
mise run telemetry-setup
mise trust runtime-telemetry/mise.live.toml
mise run telemetry-tools
mise run telemetry -- --help
mise run telemetry -- --context CONTEXT --namespace NAMESPACE \
  --pod POD --pod-uid POD_UID --source activity policy
mise run telemetry -- --context CONTEXT --namespace NAMESPACE \
  --pod POD --pod-uid POD_UID --source activity
```

Pass `--kubeconfig` for a dedicated file. `runtime` selects Sentry diagnostics;
`activity` selects installed-policy guest syscalls. The
[Go CLI](../cli/README.md) provides shorter Pod-name commands.
Setup is explicit, never a stream side effect.

## Separate lifecycles

| Capability | Lifetime / storage |
| --- | --- |
| Guest activity | Installed policy; first subscriber starts, last release/expiry stops; memory replay |
| Sentry diagnostics | Native boot destination and explicit log level; volatile bounded files |
| Network / DNS / HTTP / sandbox packets | Continuous while an explicit independent service runs; bounded durable replay |
| Node PCAP | Explicit foreground session on a verified workload node; private export |

Stopping one consumer must not stop another. No collector pauses/resumes a
workload. Native capture leases never expire a sandbox Pause.
[Network controllers](../docs/network-telemetry.md) ·
[Node PCAP](../docs/node-pcap.md) · [Capture limits](../docs/gvisor-runtime-events.md).

## Shared sessions and SDK

The installer hosts a session agent behind a mode-0600 Unix socket in a private
directory. A fixed exec bridge authenticates through Kubernetes. No public
listener, companion broker or arbitrary host-command interface is added.

`Kubernetes` verifies API/cluster UID, Pod UID, running container, installer/node
and pinned runtime. `Session.policy()` inspects without capture; `open()`
subscribes; `events()` yields records; `close()` releases this membership.
Diagnostics level control uses an expected revision and native acknowledgement.
Capture-policy changes are operator-only.

Memberships last 60 seconds and renew every 20. The SDK can reconnect three times
to the same epoch/membership/cursor, never silently create a replacement capture
after identity/policy/epoch changes. Unrelated native sessions are refused.

## Wire contract, version 1

Requests require `schema_version: 1`. Operations are `describe`, `policy`,
`open`, `read`, `status`, `renew`, `release`, `level`; the fixed bridge also
supports `follow`. Legacy `profile` requests are rejected.
Activity `open` requires the inspected `policy_revision`.
Membership operations bind random member ID, Pod UID and expected agent epoch.
IDs fence state; credentials/private socket permissions provide authorisation.

Replies contain `ok`, `epoch`, and `result` or typed `error`.
Replay retains 2,000 records / 8 MiB per session; reads return at most 128 records /
256 KiB and explicit skipped ranges. Four active captures, sixteen consumers
each and eight retained rings bound work. Queue/wire bounds and cleanup remain
separate from replay.

Native records include attachment, runtime-log, decoded guest-syscall, health
and gap events. SDK state/reconnect/upstream-loss/collector-loss/replay-loss/
control-error records must remain visible. Client-generated records have no
producer sequence.

CLI NDJSON retains version, source/kind, cluster/context, namespace/Pod/UID,
stream ID, epoch, producer sequence, receipt time and native details.
Deduplicate positioned native records by `(agent_epoch, session_id, sequence)`;
there is no global order or exactly-once/durable guarantee.
The [network protocol](../docs/network-telemetry-design.md) uses a different tuple.

Native drop counters use generation-aware serial ordering; counter regression
must not invent billions of drops. Presentation filtering never changes capture.
Graceful Stop confirms owned session deletion and bounded draining; uncertain
cleanup fails. Forced node/container termination can still prevent cleanup.

**Strict zero-loss/startup collection is not implemented.**
See [the core contract](../docs/strict-telemetry.md).

```sh
mise run telemetry-check
```
