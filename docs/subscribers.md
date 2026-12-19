# Create a signal subscriber

A subscriber connects **directly to Kafka** from a processing host. There is
no local relay to start. It does not attach a proxy, change a capture policy
or connect to Kubernetes.

```text
workload node: Cilium Envoy -> blocking gate -> sj.http.v1    -+
collection host: network + native + logs    -> sj.signals.v1 -+ private Kafka
                                                              +-> audit processors
                                                              +-> analytics processors
                                                              +-> independent live readers
```

The HTTP gate waits for the broker, **not** for each subscriber. The other
signals have separate source coverage and loss limits.

## Configure a reader once

Use the [CLI setup](usage.md) or run `mise run subscribe --` in place of
`sj subscribe` from this checkout. The latter needs only mise, Python and uv,
not a cluster alias, Azure login or kubectl.

On each trusted processing host, mount the following files in a private
mode-0700 directory owned by the reader user (`READER_DIR`, absolute path):

- `ca.crt`, `tls.crt`, `tls.key`: a dedicated **reader** mTLS identity and
  broker trust bundle. Never use the HTTP writer, exporter or lab signing keys.
- `reader.json`: verified non-secret broker addresses, the workload cluster
  UID, Kafka cluster ID and Kafka topic UUIDs. Replace these placeholders with
  the actual values from the operator; omit topics this reader must not read.

```json
{
  "schema_version": 1,
  "cluster_uid": "WORKLOAD_CLUSTER_UID",
  "brokers": ["broker.example.test:9093"],
  "kafka_cluster_id": "KAFKA_CLUSTER_ID",
  "topics": {
    "sj.http.v1": "HTTP_TOPIC_UUID",
    "sj.signals.v1": "SIGNALS_TOPIC_UUID"
  }
}
```

Topic UUIDs are the 22-character unpadded base64url IDs from Kafka topic
descriptions, not names. The subscriber verifies the configured identities
and checks for changes periodically. It never creates topics or falls back
to another cluster. Provision read/describe access only for the required
topics and group permissions only for the intended processors.

**Filters are not access control.** A Kafka principal can read its entire
authorised topic. Selecting a signal or scheme avoids subscribing to an
unneeded topic, but workload and container filters run on the consumer.
Plan network capacity accordingly.

## Subscribe

For a saved `sj` alias such as `lab`, put the directory at `signals/lab`
beside your CLI configuration (normally `~/.config/straightjacket/signals/lab`).
The alias pins the workload UID without using Kubernetes:

```sh
sj subscribe --cluster lab --workload team/worker --acknowledge-sensitive
```

For a processor without any CLI configuration or Kubernetes access, pass
the directory directly. The following Bash helper shortens the examples:

```sh
subscribe() {
  mise run subscribe -- --reader-dir "$READER_DIR" --acknowledge-sensitive "$@"
}
```

Each command below starts one foreground subscriber. Use Ctrl+C to release
just that reader. `--identities` shows available Pod, sandbox and container
identifiers without printing payloads.

```sh
subscribe --all --identities
subscribe --signal http --signal network --signal dns --signal packets
subscribe --scheme https --workload swarm-example/swarm-router
subscribe --namespace swarm-example
subscribe --workload swarm-example/swarm-router
subscribe --workload swarm-example/swarm-router --pod-uid "$POD_UID"
subscribe --workload swarm-example/swarm-router --container router
subscribe --container-id "$CONTAINER_ID"
subscribe --gvisor "$SANDBOX_ID"
subscribe --signal http --container-id "$CONTAINER_ID" --include-sandbox
```

Add `--raw` to include the JSON `frame`. **This may reveal secrets.** Without
it, JSON Lines contain the signal, mode, size, source coverage, topic and
partition/offset, plus any requested identities.

| Selector | Meaning |
| --- | --- |
| `--all` or no selector | Every record on the configured topics, including health and gaps |
| `--signal` | Repeat to select several sources; combine with identity filters |
| `--scheme http` or `--scheme https` | Select all phases of plaintext or inspected HTTPS exchanges, including streamed bodies |
| `--cluster-uid`, `--namespace` | Exact workload cluster or namespace |
| `--workload NAMESPACE/POD` | Pod name, including future replacements; add `--pod-uid` to pin an incarnation |
| `--container NAME` | Requires `--workload`. Only events attributed to that container |
| `--container-id ID` | Exact 64-hex containerd ID, optionally with `containerd://` |
| `--include-sandbox` | With a container filter, also select shared events with verified membership |
| `--gvisor ID` or `--sandbox-id ID` | Exact 64-hex runsc sandbox ID, not the container or Pod UID |

One Pod is one gVisor sandbox. An HTTP request from that sandbox cannot
generally be ascribed to one of its containers. Container selectors are exact
for container logs and attributed guest syscalls. `--include-sandbox` does
**not** prove the selected member generated the traffic. Unknown identities
do not match. Combined selectors must match the **same** endpoint of a flow.
Cluster-level and unattributed records remain available in an unfiltered
subscription; keep one for coverage monitoring.

## Give each processor a copy

Without `--group`, every invocation independently reads **all selected
partitions from their current heads**. Readers do not divide work and do not
save offsets. For resumable processing use a distinct stable Kafka group per
independent subscriber:

```sh
subscribe --group audit --workload team/worker
subscribe --group accounting --workload team/worker
```

Both groups see the same matching events. Replicas **sharing** a group split
its partitions; use identical filters and processing semantics within a group.
Use a new group when changing the filter. For 50 independent functions that
each process the whole fleet, give each function its own group, then scale
its workers within that group. Avoid opening a fleet-wide feed per Pod per
function when those functions can route records by Pod UID themselves.

New groups start at the earliest retained record per partition. Existing
groups resume at committed offsets. If Kafka has expired the group itself,
there may be no saved position; retained records can be delivered again.
An offset outside retention is an explicit failure, not an automatic jump.
Records before the assignment's high watermark are labelled `replay`.

The CLI commits a named group's batch after writing matching records to
stdout, **not** after a downstream pipe has persisted them. Use the SDK for
processors that need to control that boundary.

## Python subscriber

Run on the processing host, not in the agent sandbox:

```sh
export READER_DIR
mise exec -- uv run --project runtime-telemetry --locked --group signals python - <<'PY'
import os
from pathlib import Path
from straightjacket_telemetry.subscriber import subscribe
from straightjacket_telemetry.subscriptions import Selector

selector = Selector(workload="team/worker", scheme="https")
with subscribe(Path(os.environ["READER_DIR"]), selector, group="web-audit") as records:
    for item in records:
        print(item.mode, item.partition, item.offset, item.frame["phase"], flush=True)
PY
```

Use `Selector()` for everything, `Selector(sandbox_id=...)` for a sandbox,
or pass `container_id=..., include_sandbox=True` to include shared traffic.
The SDK receives sensitive data even if the example prints only metadata.
Process each record durably **before** requesting the next one. A named group
advances only after a batch is fully iterated, including filtered-out positions.
Breaking out or raising an error leaves that batch uncommitted. Expect
redelivery and deduplicate by topic UUID, partition and offset. `coverage`
reports source health and gaps; filtering itself is not source loss.

HTTP is keyed by
`exchange_id`; order by decimal `sequence`, preserve each direction's
`end_stream`, and base64-decode nonempty `body` values. Missing parts mean
incomplete evidence. Other sources retain their own `position`, `event_id`,
`mode`, `source`, `targets` and `event`. Never treat replay as action authority.

## Try it without a cluster

Run `mise run inspection-check` from the repo root with the [telemetry
toolchain](usage.md). It uses synthetic data, a private Kafka protocol fixture
and multiple independent subscriber processes. Set
`SJ_TEST_ENVOY=/absolute/path/to/envoy` (upstream 1.39.5) to include the proxy
exercise. This doesn't verify AKS, replica durability or fleet capacity.

## Publish the other signals

On the trusted collection host, start the independent [network service](network-telemetry.md)
with the desired `network`, `dns` and/or `packets` sources. Record its
`BROKER_ID` and the verified workload `CLUSTER_UID`. Do **not** start the legacy
`http` mirror for a gated deployment. Use a different, write-only mTLS identity
with topic metadata/config read permission for `sj.signals.v1`:

```sh
mise run signal-export -- --context "$WORKLOAD_CONTEXT" --kubeconfig "$WORKLOAD_KUBECONFIG" \
  --cluster-uid "$CLUSTER_UID" --broker-id "$BROKER_ID" --state "$PWD/.data/signal-export" \
  --brokers "$BROKERS" --kafka-cluster-id "$KAFKA_CLUSTER_ID" \
  --topic-id "$SIGNALS_ID" --tls-dir "$EXPORTER_MOUNT" --acknowledge-sensitive \
  --sources network dns packets activity runtime application tetragon admission events metrics
```

Remove sources you don't need. `--broker-id` and `--state` are required only
for the network service sources. Cursors advance after broker delivery;
re-delivery is possible and retention gaps stay explicit. The exporter owns
only its SDK memberships. `activity` follows the installed gVisor policy;
`runtime` is Sentry diagnostics. Both use the node's existing four-capture
budget. An unavailable attachment reports a gap and requires explicit
reattachment. Never infer full swarm coverage from a connected subscriber.
`application` follows running container logs; `tetragon` and `admission` are
platform exporters, `events` is a Kubernetes watch and `metrics` samples node
usage. These streams are not guaranteed lossless. The separate, explicitly
approved node-wide PCAP workflow and Azure monitoring configuration are not
automatic payload feeds.

See [mandatory inspection deployment](strict-telemetry.md#managed-workload-egress)
for the HTTP gate and independent broker prerequisites.
