# Network collection

Independent controllers in `runtime-telemetry/` collect while their explicit
service runs, including with **zero subscribers**. CLI readers, companion tabs
and engine bridges are concurrent consumers. Stopping a reader does not stop
collection or another reader.

| Source | Producer | Records |
| --- | --- | --- |
| `network` | Cilium/Hubble | Endpoints, protocols, ports, direction, verdict/drop reason |
| `dns` | Cilium DNS proxy through Hubble | Observed queries, responses and rejections |
| `http` | Envoy ext_proc observer | Observed headers, body chunks and trailers |
| `packets` | Fixed privileged helper | Ethernet bytes, timestamps, interface/direction and loss |

These are not security-policy allowances. Network/DNS readers and packet capture
do not grant traffic. HTTP capture changes scoped routing while preserving
reviewed DNS/FQDN/SNI/TLS/authority constraints; incompatible policy is refused.
Hubble flows are not packets or full HTTP bodies.

## Installation and explicit startup

```sh
mise run telemetry-setup
mise trust runtime-telemetry/mise.live.toml
mise run telemetry-tools
mise run network-telemetry -- serve --context CONTEXT \
  --sources network dns \
  --acknowledge-sensitive-collection --acknowledge-loopback
```

Add `--kubeconfig /absolute/path/to/cluster.yaml` for private credentials.
The [sj CLI](https://github.com/akingscote/straightjacket/blob/main/cli/README.md) provides verified aliases and shorter commands.
The deployed installer must contain the reviewed helpers; changing this checkout
does not roll them out.

To include HTTP/packets, deliberately select those sources and acknowledge
HTTP routing:

```sh
mise run network-telemetry -- serve --context CONTEXT \
  --sources network dns http packets \
  --acknowledge-sensitive-collection --acknowledge-loopback \
  --acknowledge-http-routing
```

Run one service per cluster/directory, not both examples simultaneously.
Startup prints cluster UID, stable broker ID and private socket. Default storage
is `.data/network-telemetry/<cluster-hash>/`, private to the user. Other local OS
users can still reach the temporary loopback Hubble Relay port.

The service discovers current/new non-system Pods. HTTP/packet helpers require
eligible running gVisor Pods and revalidate CRI identity. These per-Pod
helpers retain a 64-Pod limit; Hubble-only network/DNS collection does not
start per-Pod helpers or use that limit. Attachment is asynchronous, not
first-instruction capture.

## Read a source

```sh
mise run network-telemetry -- follow --cluster-uid CLUSTER_UID --source network
mise run network-telemetry -- follow --cluster-uid CLUSTER_UID --source dns
mise run network-telemetry -- follow --cluster-uid CLUSTER_UID --source http
mise run network-telemetry -- follow --cluster-uid CLUSTER_UID --source packets
```

Follow subscribes; it does not start collection. Preserve coverage, gap and health
records even when filtering a Pod. Unverified attribution cannot authorise control
of a same-named replacement.

Network follows have no port/verdict filter, retaining observed forwarded and
denied outcomes. DNS retains proxy fields, not every name an application might
have considered: cache hits have no packet and DoH/DoT are not native DNS records.

## HTTP capture

This section describes the legacy mirror, not the optional
[mandatory gate](strict-telemetry.md#managed-workload-egress). In gated
mode subscribe to [the broker](subscribers.md) instead of starting a mirror.

Activation creates reviewed per-Pod listener/policy/RBAC resources and capture
labels. It can interrupt connections; old keep-alive connections may retain the
old route. Readiness is distinct from merely starting the helper.
No Pod/node restart is issued.

The fixed observer produces `record-chunk` records. Reassemble using
`(capture_id, trace, message)` and verify `part/parts` before decoding the
protobuf-JSON message. Header/body fields may themselves be base64.
Retain `trace-end`, `trace-error`, readiness, health and gaps; a terminal record
alone does not prove a complete exchange.

There is no deliberate per-body cutoff, but transport/concurrency/replay limits
can make evidence incomplete. Broker mode does not also write unbounded body
files. Separate explicitly reviewed companion capture-to-files remains available.

CLI HTTP text shows bounded headers/body previews, including SSE and bounded
gzip decoding. `--response-bodies-only` hides request/header presentation, not
raw evidence. `-o json` retains chunks and health. Raw replay can contain
credentials. This observer is not automatically compatible with credential
injection, arbitrary policy, arbitrary TLS protocols or WebSocket payloads.
A denied pre-HTTP connection has no decrypted body.

### Scoped inspected egress

`straightjacket.dev/egress-scope` excludes a Pod from shared DNS/HTTPS and reviewed
HTTP/80 grants, **not** default deny, runtime or trust admission.
The corresponding rendered platform exclusions must already be deployed;
adding a namespaced allow to an older additive policy cannot narrow shared grants.

Supply one namespaced Cilium policy annotated `straightjacket.dev/egress-scope:
v1`, selecting the same scope and excluding `straightjacket.dev/body-capture`.
It grants exact DNS via cluster DNS, exact FQDN/SNI/HTTP authority on 443, and
the platform `lab-proxy-tls`/`lab-origin-trust` contexts.
Inspection certificates must cover the selected names.

Managed profile certificate issuance does not automatically make a policy
compatible with full-body capture. Additional profile HTTPS policies and their
`sj-inspection-*` certificate references are currently refused by the capture
compatibility checks. Hubble HTTP metadata and the independent network/DNS
streams remain available. Do not remove an allow policy or bypass the capture
guard merely to obtain a body recording.

Missing policy fails closed. Unknown additional policies, broad DNS or ambiguous
scope fail capture preflight. The observer retains the original scoped policy
and ends capture if its UID/generation/selector changes.

## Packets and PCAP

Sandbox packets observe the reported network-namespace hook, with Ethernet
link type and explicit kernel/collector loss, truncation and timestamp source.
They do not reveal guest-internal loopback or decrypted TLS.
Payload-equal retransmissions remain distinct events.

The CLI can export retained sandbox replay with broker/source sequence bounds:

```sh
sj export pcap --cluster lab --broker-id EXPECTED_ID \
  --after FIRST_SEQUENCE --through LAST_SEQUENCE \
  --file ./sandbox-range.pcap --acknowledge-sensitive
```

Exports retain provenance/loss sidecars and refuse overwrites.
[Node-wide PCAP](node-pcap.md) is a different explicit host session using Linux
cooked packets, including platform/other workload traffic.

## Delivery, durability and lifecycle

The private broker provides bounded durable per-source replay, not lossless
collection or automatic workload backpressure. Current defaults are 128 MiB /
200,000 records per source. Readers cannot pin history indefinitely.

Use `(broker_id, source, sequence)` for replay identity. Agent epoch changes on
restart; capture ID changes on attachment. A replaced database is an identity
reset. Native loss, helper gaps, queue loss, replay eviction and viewer omissions
remain separate. Collectors never pause/resume workloads.

Ctrl+C in the service stops its owned helpers/routing; cleanup failure remains
an error. Subscriber disconnection releases only that membership.
[Wire/SDK contract](network-telemetry-design.md) ·
[Observation limits](telemetry-boundaries.md) ·
[Strict delivery design](strict-telemetry.md).
