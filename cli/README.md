# sj — Straightjacket CLI

Independent Go/Cobra CLI for existing controllers, telemetry and credential
bindings. Linux is supported; no companion or engine process is required.

## Setup

From the repository root:

```sh
mise trust cli/mise.toml
mise trust runtime-telemetry/mise.live.toml
mise run sj-setup
mise run telemetry-setup
mise run telemetry-tools
sj() { mise run sj -- "$@"; }
sj --help
```

Setup installs local tools only. It never deploys controllers, starts clusters
or imports credentials. Telemetry setup is needed for trace/collect, not lifecycle
or credential commands.

`mise run sj-build` creates `cli/.data/bin/sj`. The build records this checkout
and mise location for use outside the directory. Keep both available; it is not
yet a checkout-free portable binary. `--repository`/`SJ_REPOSITORY` override the
runtime path explicitly.

## Select a cluster

By default, `sj` resolves standard `KUBECONFIG`/`~/.kube/config` and current context.
Use explicit `--context`/`--kubeconfig`, or save a verified metadata-only alias:

```sh
sj config add lab --context YOUR_WORKLOAD_CONTEXT \
  --kubeconfig /absolute/path/to/workload.kubeconfig
sj config list
sj status workloads/my-app --cluster lab
```

Aliases are create-only and contain no credentials. `--cluster` cannot be combined
with explicit context/file flags. Missing selections fail, never fall back.
The resolved API, context and cluster UID remain pinned for the whole operation.

## Subscribe to Kafka signals

`sj subscribe` uses a [private reader profile](../docs/subscribers.md) rather
than Kubernetes. A saved `--cluster` alias pins the workload UID and finds the
reader directory at `signals/ALIAS` beside the CLI config. On a processing
host without kubeconfig, use an absolute `--reader-dir` instead.

```sh
sj subscribe --cluster lab --workload team/worker --acknowledge-sensitive
sj subscribe --reader-dir "$READER_DIR" --all --identities --acknowledge-sensitive
sj subscribe --reader-dir "$READER_DIR" --group audit --scheme https --acknowledge-sensitive
```

Live readers receive independent copies. Use distinct named groups for
independent resumable processors; replicas sharing one group split partitions.
Output is JSON Lines. `--raw` includes sensitive frames. Filters are not ACLs.

## Lifecycle operations

Requires the optional [controller and protocol-1 rollout](../docs/sandbox-controller.md):

```sh
sj pause workloads/my-app --cluster lab
sj resume workloads/my-app --cluster lab
sj snapshot workloads/my-app --cluster lab
sj status workloads/my-app --cluster lab -o json
sj operation OPERATION_NAME --namespace workloads --cluster lab
```

Pause is **whole-Pod and indefinite**. Resume releases ordinary manual ownership
only; protected/unknown holds block it. Snapshot needs a running sandbox with no
holds and is runtime/memory evidence, not disk export or restore.
The CLI checks Pod/CRI/cluster identity, controller rollout and fresh ownership.

| Option | Meaning |
| --- | --- |
| `--dry-run` | Full preflight, no operation created |
| `--safe` | Additional server dry-run and repeated pre-submission checks |
| `--wait=false` | Submit without waiting; does not cancel the controller operation |
| `--timeout` | Client wait limit, never pause expiry |
| `--pod-uid UID` | Refuse a replacement Pod |

The operation name prints before submission. After timeout/error, reconcile that
name rather than retrying a write. Ctrl+C does not undo submitted actions.
Service accounts must use the coordinated protocol, not manual CLI actions.

`sj pause --namespace NAME --cluster lab` (and resume) selects a finite cohort
of current Pod UIDs, with bounded parallel operations and per-Pod failures.
It is not an atomic namespace freeze, excludes future/replacement Pods, and
never rolls back successful pauses. Namespace snapshots are unsupported.

## Snapshots and downloads

```sh
sj snapshot workloads/my-app --cluster lab --download-sas --output json
# Save the sensitive JSON receipt privately, then:
sj download snapshot --receipt /private/path/receipt.json
```

The controller uploads; the CLI only submits/observes. Optional SAS generation
uses the operator's Azure login, not controller credentials. It grants ten-minute
read/list access to the **entire configured snapshot container**; a prefix URL
does not narrow authorisation. Keep receipts out of source/logs/recordings.

If signing fails after upload, refresh with
`sj operation OPERATION_NAME -n workloads --cluster lab --download-sas -o json`;
do not take another snapshot.
Download needs the receipt, HTTPS access and binary, not Azure/Kubernetes/mise.
It verifies identity/digests, rejects redirects and overwrites, and still obeys
storage network restrictions. [Offline inspection](../docs/snapshot-inspection.md).

## Logs and native telemetry

```sh
sj logs workloads/my-app --cluster lab --container app
sj trace syscalls workloads/my-app --cluster lab --policy
sj trace syscalls workloads/my-app --cluster lab --duration 5m
sj trace runtime workloads/my-app --cluster lab --duration 5m
```

Logs are application stdout/stderr. Runtime means Sentry diagnostics.
Syscalls follow the installed policy; `--policy` inspects without capture.
Streams are bounded, identity-checked, and preserve loss/gap records. Stopping
one consumer does not stop another. [Telemetry sources](../docs/telemetry.md).

## Network collection

In a separate terminal, run **one** explicit cluster-wide service:

```sh
sj collect --cluster lab --acknowledge-sensitive --acknowledge-loopback
# Alternatively, with reviewed HTTP-routing prerequisites:
sj collect --cluster lab --sources network,dns,http,packets \
  --acknowledge-sensitive --acknowledge-loopback --acknowledge-http-routing
```

Do not run both concurrently. HTTP can change owned routing/capture labels and
interrupt connections. Other OS users can reach the temporary Relay port.
Replay can contain sensitive headers and bodies.

```sh
sj collect status --cluster lab
sj trace network workloads/my-app --cluster lab
sj trace dns workloads/my-app --cluster lab
sj trace http workloads/my-app --cluster lab --acknowledge-sensitive
sj trace packets workloads/my-app --cluster lab --acknowledge-sensitive
```

Trace subscribes; it never starts collectors. `--response-bodies-only` is an HTTP
text filter, not raw-evidence redaction. `-o json` retains raw chunks/health.
Replay uses `--after SEQUENCE --broker-id EXPECTED_ID`; identity resets are not
continuations. [Network contract](../docs/network-telemetry-design.md).

## PCAP recording and export

```sh
sj start pcap --cluster lab --node YOUR_WORKLOAD_NODE \
  --duration 5m --acknowledge-node-wide --acknowledge-sensitive
# Wait for capturing; Ctrl+C requests graceful stop.
sj pcap status SESSION_ID --cluster lab
sj export pcap --cluster lab --session SESSION_ID \
  --file ./node.pcap --acknowledge-sensitive
```

Node capture includes host/platform traffic and requires a reviewed installer
rollout. System-pool nodes are unsupported. Exports retain provenance/loss
sidecars and refuse overwrites.
[Node PCAP and sandbox replay export](../docs/node-pcap.md).

## Credential injection

```sh
sj credentials status --transparent --cluster lab
sj credentials configure --transparent --cluster lab -n workloads \
  --selector app=worker --upstream api.example.com --path /v1 \
  --method GET,POST --secret provider-key
```

Default is review/dry-run; add `--apply` only after review. This references an
existing platform Secret and preserves the normal upstream URL. It never reads
or accepts credential values.
[TLS/SDS/redaction prerequisites](../docs/transparent-credentials.md).

The [legacy explicit gateway](../docs/credential-gateway.md) omits `--transparent`
and requires a gateway base URL. Both paths support only the reviewed singleton
binding; retargeting is refused. Partial writes remain explicit, with no automatic
rollback/retry. [Binding limits](../docs/credential-bindings.md).

## Development

`pkg/cmd` owns Cobra commands; `command` injects tools/streams; `kube` validates
transport/identity; `lifecycle` implements the controller protocol; `credentials`
owns fixed bindings; `process` bounds subprocesses.

```sh
mise run sj-check
mise run sj-build
```

Tests use fake Kubernetes transports and local subprocesses, not Azure.
The command structure is inspired by
[kubectl](https://github.com/kubernetes/kubectl/blob/42c02a9ec899ff118c8014a659a56c2549988657/pkg/cmd/rollout/rollout_pause.go);
no kubectl source is vendored. It does not use Deployment rollout pause.
