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

## HTTP inspection pilot

`collectors/inspection/` is a blocking Envoy `ext_proc` gate, separate from the
`sj collect` observer. Use the standalone binding below for a single trusted
test route. For the opt-in AKS DaemonSet, see
[managed workload egress](../docs/strict-telemetry.md#managed-workload-egress).
The installer publishes only CRI identity metadata to the gate; it does not
receive the gate's Kafka mount.

**[Create a subscriber](../docs/subscribers.md)** for both `sj.http.v1` and
`sj.signals.v1`, including scoped CLI and Python examples and instructions for
the independent `signal-export` service.

### Run locally without Azure or a Kafka installation

From the repository root, use the existing Python, uv and telemetry Go pins.
`mise run inspection-check` exercises the gate with a private Kafka protocol
fixture, independent direct readers and resumable consumer groups. To also exercise
HTTP and HTTPS through a real upstream Envoy, supply a reviewed executable
(tested with 1.39.5):

```sh
SJ_TEST_ENVOY=/absolute/path/to/envoy mise run inspection-check
```

The [fixture](collectors/inspection/testdata/envoy.yaml) uses private Unix listeners,
temporary certificates and a verified loopback TLS origin. It is **not** an
AKS manifest. The exercise withholds broker receipts during a streaming response
and before the next request. The stream must reset without releasing the next
segment and the new request must not reach the origin. The Kafka fixture models
the protocol, not disk or replica survival.

### Gate and topic contract

For a separate owned test environment, provision a **restricted** `sj.http.v1`
topic, not the processing engine's `sj.observations.v1`. Require verified mTLS,
at least three replicas per partition, `min.insync.replicas >= 2`, unclean
leader election disabled, delete-only cleanup, and positive time and byte
retention budgets. Keep the topic identity, partitions and configuration fixed
while serving. The gate checks metadata at startup and every ten seconds, not
atomically with each write. Its client needs topic write/describe/describe-configs
and idempotent producer permissions, not topic creation or administrative writes.

Use separate absolute mode-0700 directories owned by the service user for the
socket (`inspection.sock`, mode 0600) and the private configuration mount.
Supply the broker CA `ca.crt`, writer identity `tls.crt` and `tls.key` via
the mount, never the lab inspection keys. Provide `binding.json` in the mount:

```json
{
  "schema_version": 1,
  "source": {
    "cluster_uid": "WORKLOAD_CLUSTER_UID",
    "node_uid": "NODE_UID",
    "namespace": "workloads",
    "pod": "example-agent",
    "pod_uid": "POD_UID",
    "containers": {"agent": "REPLACE_WITH_64_LOWERCASE_HEX_DIGITS"},
    "sandbox_id": "REPLACE_WITH_64_LOWERCASE_HEX_DIGITS",
    "policy_revision": "REPLACE_WITH_64_LOWERCASE_HEX_DIGITS"
  },
  "brokers": ["broker.example.test:9093"],
  "kafka_cluster_id": "KAFKA_CLUSTER_ID",
  "topic_id": "UNPADDED_BASE64URL_TOPIC_UUID"
}
```

```sh
mise run inspection-gate -- --config-dir "$WRITER_MOUNT" \
  --socket-dir "$ENVOY_SOCKET_DIR" --acknowledge-sensitive
```

In standalone mode bind exactly one sandbox per socket. This mode trusts the
operator to establish that binding. In managed mode the node derives the
sandbox and container membership from CRI and uses Envoy's connection attributes,
not application identity headers. The gate permits
64 concurrent exchanges and 256 KiB per incoming protobuf frame. It never
silently truncates. Kafka uses `acks=all`; the gate does not wait for readers.

Each record is JSON keyed by a gate-generated `exchange_id`. Use that ID and
decimal-string `sequence` (starting at 1) for per-exchange ordering and deduplication.
`schema_version: 1`, `source`, `observed_time_ns` (decimal string), `phase` and
`end_stream` identify the observation. Request and response headers, bodies and
trailers are distinct phases; the two directions can interleave. Only `:method`,
`:scheme`, `:authority` and `:status` are retained from headers. Managed
HTTPS request headers also carry `tls_version` and `server_name` from Envoy's
downstream connection, not proof of upstream success. Other headers
and trailer values are omitted and counted. Nonempty `body` fields are base64
of the original bytes. **Bodies can contain secrets.** Do not use credential
injection routes or grant these records to general metadata consumers.

### Subscribe directly

Provision a separate read-only mTLS identity and pinned `reader.json` on
each trusted processing host. See the [subscriber guide](../docs/subscribers.md)
for the profile format and SDK.

```sh
mise run subscribe -- --reader-dir "$READER_DIR" --all --identities --acknowledge-sensitive
```

Every live reader gets its own copy, with no local broker or shared-memory
process. Pass a distinct `--group` per processor to resume from Kafka offsets.
Replicas in the same group share work. The existing engine bridge is unchanged.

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
