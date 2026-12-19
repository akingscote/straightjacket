# Network wire and replay contract

This is the source integration contract for a **separate real-time processing
engine**. Collection, replay, SDKs and companion consumers remain independent.
The first downstream implementation now lives in
[`correlation-engine/`](https://github.com/akingscote/straightjacket/blob/main/correlation-engine/README.md); its source/build checks
do not establish deployed transport or live containment.

For installation and runnable commands for each controller, see
[Network telemetry controllers](network-telemetry.md).

## Core contract

| Decision | Contract |
| --- | --- |
| Collection lifetime | Continuous while the standalone service runs, including with zero consumers |
| Delivery under pressure | Non-blocking workloads, bounded durable replay, explicit loss/failure; not strict losslessness |
| Consumer model | Concurrent independent subscriptions; the companion can have several and is not the broker |
| Source separation | Cilium network, Cilium DNS, decrypted HTTP and raw packets are distinct sources |
| Workload scope | All non-system namespaces; helpers attach to eligible running gVisor Pods |
| Security policies | Observation does not grant network access; denied attempts remain useful telemetry |
| Control ownership | Only the external processor/operator decides to pause; collectors never pause or resume |
| Pause duration | Indefinite until explicit resume; unrelated to telemetry expiry or consumer leases |

## Components and trust boundaries

```mermaid
flowchart LR
    pod[Workload Pod / gVisor sandbox]
    cilium[Cilium datapath]
    dns[Cilium DNS proxy]
    envoy[Envoy TLS / HTTP inspection]
    hubble[Hubble Relay]
    packet[Fixed packet helper]
    http[Independent HTTP observer]
    networkController[Network controller]
    dnsController[DNS controller]
    broker[Private continuous broker / bounded durable replay]
    companion[Companion consumers]
    processor[Optional processing engine]
    cli[CLI / other SDK consumers]
    control[SandboxOperation controller]

    pod --> cilium
    cilium --> dns
    cilium --> envoy
    cilium -. network observations .-> hubble
    dns -. DNS observations .-> hubble
    hubble --> networkController
    hubble --> dnsController
    envoy -. decrypted HTTP .-> http
    pod -. network namespace packets .-> packet
    networkController --> broker
    dnsController --> broker
    http --> broker
    packet --> broker
    broker --> companion
    broker --> processor
    broker --> cli
    processor -- separate identity-bound pause request --> control
    control -- verified runsc operation --> pod
```

The diagram is a reference, not a claim that every traffic path is visible or
that these resources are currently deployed.

The broker is a standalone operator/processor-host process with a private
same-user Unix socket. It is not a companion endpoint and has no public
listener. Source access uses explicitly selected Kubernetes credentials;
node-side helpers independently verify CRI/sandbox identity. Hubble Relay uses
a temporary loopback tunnel whose kubectl command pins both context and API
server. Other OS users can reach that raw loopback tunnel; the documented
acknowledgement and trusted-host boundary still apply.

The existing installer hosts fixed helpers. It is not a generic host command
runner. HTTP activation creates only reviewed scoped capture resources,
preserving baseline restrictions and any verified existing HTTP/80 allowance.
An incompatible policy does not trigger a permissive fallback.

### Source-of-truth implementation map

Paths are relative to `runtime-telemetry/src/straightjacket_telemetry/`.

| Path | Responsibility |
| --- | --- |
| `network_sources.py` | Fleet discovery, Cilium/DNS adapters, source supervision, exact-context Relay tunnel |
| `http_source.py`, `http_capture.py` | Independent HTTP adapter, reviewed routing lifecycle and cleanup |
| `../../collectors/http/` | Fixed Go observational `ext_proc` receiver |
| `packet.py`, `packet_source.py` | Fixed namespace packet helper, validated SDK transport |
| `network_store.py` | Per-source committed sequence, private SQLite replay and eviction |
| `network_broker.py` | Source-independent subscription RPCs and consumer leases |
| `network_client.py` | Async consumer SDK, filtering, renewal and replay-gap notices |
| `network_cli.py`, `network_pcap.py` | Service/reader/export CLI and Ethernet PCAP encoding |

The companion adapter is `companions/workload/src/straightjacket_companion/network_streams.py`.
It does not own collection. gVisor guest/syscall telemetry remains the separate
existing `Session` interface in this same independent Python package, with
different memory-only replay and shared native-session semantics. Guest syscall
capture follows the installed native policy and runs only while subscribed;
network controllers run continuously while their service is running. An engine
must preserve that distinction rather than making the companion own either source.

## Source coverage is not application intent

| Evidence | What it can establish | What it cannot establish alone |
| --- | --- | --- |
| Cilium event | An observed datapath/policy outcome and endpoint metadata | Every attempted guest operation or every packet |
| DNS event | A query/response/rejection observed by Cilium's DNS proxy | Resolver cache activity, encrypted DNS, contents dropped before parsing |
| Decrypted HTTP | HTTP actually observed on the inspected Envoy path | A body never transmitted because an earlier connection/TLS attempt failed |
| Packet | Bytes observed at the reported network-namespace hook | Guest-internal loopback/local errors, arbitrary pre-hook drops or decrypted TLS |
| Guest network syscall | An observed guest operation and numeric arguments/result | Decoded destination buffers or HTTP payloads in the current raw syscall interface |

DNS normally precedes the HTTP connection, through a **different proxy**.
Network-policy denial, remote TCP refusal, timeout and missing coverage are not
interchangeable outcomes. A processor should retain the source facts and add
its interpretation separately.

Continuous attachment is asynchronous. Current helpers use bounded safety
leases with explicit rollover gaps, and new Pods are discovered after they
exist. This does not guarantee capture before the first workload instruction.
The HTTP/packet helper fleet is bounded to 64 eligible Pods. Hubble-only
network/DNS collection does not use this per-Pod limit. Unsupported/unavailable
sources and exceeded capacity fail visibly.

## Event envelope: version 1

A persisted record has this shape; the contents below are illustrative:

```json
{
  "schema_version": 1,
  "broker_id": "opaque-stable-replay-id",
  "agent_epoch": "opaque-current-broker-process-id",
  "cluster_uid": "verified-kube-system-namespace-uid",
  "source": "network",
  "sequence": 123,
  "received_at_ns": "1795374000000000000",
  "event": {
    "kind": "flow",
    "capture_id": "opaque-source-attachment-id",
    "targets": [
      {
        "namespace": "default",
        "pod": "agent",
        "pod_uid": "observed-pod-uid-or-null",
        "side": "source"
      }
    ],
    "details": {
      "time": "2026-11-22T19:00:00Z",
      "verdict": "DROPPED",
      "IP": {"source": "10.0.0.2", "destination": "192.0.2.1"},
      "l4": {"TCP": {"destination_port": 8443}}
    }
  }
}
```

`pod_uid` is JSON `null` when attribution cannot be established. Control/health
events may have no `targets` or `capture_id`. Receipt time is a decimal string,
not a JavaScript-safe integer. Native timestamps remain in source fields and
must not be confused with receipt time or cross-node clock synchronization.

Sequences are **per source**, durable across broker restarts with the same
database, and assigned after acceptance into replay. Use
`(broker_id, source, sequence)` for broker-level deduplication. `agent_epoch`
changes on restart; `capture_id` changes on source attachment/reconnection.
Neither establishes a global order across sources.

The SDK can also synthesize `event.kind: replay-loss` records with
`sequence: null` and an inclusive `first`/`last` missing range. These notices
are not persisted producer records and need not have an epoch/receipt time.

### Source payloads

- **Network:** `kind: flow`, `details` retains native source/destination, IP,
  L4, direction, verdict, drop reason, UUID and native timestamp when present.
  HTTP fields are not copied into this source.
- **DNS:** `kind: dns`, `details.dns` retains native DNS fields, with the L7
  request/response type and optional latency. This is a separate subscription
  even though it shares Hubble infrastructure.
- **HTTP:** `record-chunk` records contain `trace`, `message`, `part`, `parts`,
  source `time` and base64 `data`. Assemble by
  `(capture_id, trace, message)` before protobuf-JSON decoding. Body bytes/raw
  header values inside the decoded message are also base64. Preserve
  `trace-end`, `trace-error`, `health`, readiness and gap records.
- **Packets:** `kind: packet` includes base64 `data`, `captured_length`,
  `original_length`, `link_type` (Ethernet = 1), `timestamp_ns`,
  `timestamp_source`, `interface`, `direction` and truncation/identity metadata.
  Initial `capture` metadata states the capture point; `health` distinguishes
  kernel socket drops, collector drops, truncation and malformed records.

HTTP also emits `capture-start` (`lease_uid`, node, domains, `expires_at`),
helper `ready` (`pid`, `start_ticks`), `capture-state`, and `lease-end`.
`capture-state.state` is `preflight`, `starting`, `ready`, `expired`, `stopped`
or `failed`; it includes a diagnostic message and failure cleanup information.
Only **`capture-state.ready`** confirms the Cilium route/endpoint check;
the helper's `ready` message alone does not. Nested HTTP events retain their
native `source: tls-http`/`collector: envoy.ext_proc`; the broker envelope's
subscription source is `http`.

An expired lease marker does not prove successful subsequent cleanup. A failed
cleanup remains a failure, even if an earlier terminal-looking message was
received. Unfinished traces, missing chunks/messages, `trace-error`, increasing
`health.dropped` and rollover gaps indicate incomplete observations.
`trace-end` alone does not certify complete request/response semantics.
Broker HTTP mode does not produce a `capture-end` certificate or assemble
messages for the processor. Terminal records may be absent on transport or
storage failure.

Do not deduplicate packets using only payload hashes: retransmissions and
identical application messages are real events. The same communication can
also appear at multiple endpoints/datapath hooks and in several source types.
Correlation should link evidence, not silently discard it.

## Subscription, replay and restart contract

The wire protocol is newline-delimited JSON over the private Unix socket.
Requests require `schema_version: 1`, `cluster_uid`, `operation` and an optional
expected `broker_id`. Unsupported operations/fields are rejected. Responses
include `ok`, cluster/broker identity and `result` or an error string. Error
strings are diagnostic, not stable machine-readable error codes.

| Operation | Additional request fields | Behavior |
| --- | --- | --- |
| `status` | None | Source replay bounds, last coverage event, last observation receipt and consumer count |
| `subscribe` | `source`, optional `after` | New independent membership; omitted cursor starts at current head |
| `read` | `member`, `after` | Bounded batch, cursor, head and optional inclusive eviction gap |
| `renew` | `member` | Extends only this membership |
| `release` | `member` | Releases only this consumer; collection continues |

Status exposes the latest source coverage/control observation, not an aggregate
proof that every Pod is covered. Build per-target coverage from the stream.

Memberships expire after 60 seconds without renewal/read; the SDK renews every
20 seconds even while its caller processes a yielded record. The current limit
is 64 consumers. IDs correlate state; same-user socket permissions and peer
credentials form the transport boundary, not application authentication.

Replay defaults to 128 MiB encoded data / 200,000 records **per source**.
The maximum event is 128 KiB; read batches are at most 128 records / 512 KiB
of encoded records. SQLite overhead and framing are additional. A consumer
cannot pin old records indefinitely, and acknowledgement does not extend
retention.

The SDK does not promise transparent recovery from daemon restarts. On transport
failure or expired membership, reconnect with the expected broker ID and last
durably processed sequence. A replaced replay database must be treated as an
identity reset, not silently accepted as a continuation. A missing sequence
range is evidence of missing data, not evidence that no activity occurred.

Recommended processor transaction boundary:

1. Read a source record and validate its version, cluster and source identity.
2. Commit the record/detection result and its cursor atomically in the
   processor's own durable state.
3. Perform idempotent external actions through an action/outbox record.
4. On restart, request replay after that committed cursor and deduplicate.

For HTTP chunks, either persist assembly state with the chunk cursor or retain
the original chunks in processor storage. Committing a cursor while keeping
incomplete message assembly only in memory can lose the body on processor crash.

Source gaps, upstream drops, packet socket drops, collector queue drops, replay
eviction and viewer omissions are distinct. The processor should track them
separately. It may choose a containment policy for degraded coverage, but **the
collectors do not make that decision**. Browser truncation never changes the
accepted core source record.

## Identity-safe pause integration

Use the existing Kubernetes API, not the companion or broker, for control:

```yaml
apiVersion: sandbox.straightjacket.dev/v1alpha1
kind: SandboxOperation
metadata:
  name: processor-pause-unique-decision-id
  namespace: default
spec:
  podName: agent
  podUID: exact-observed-pod-uid
  action: pause
```

The optional controller must be deployed and ready. Supported actions are
`pause`, `resume`, `snapshot`; there is no generic `stop` action.
See [Sandbox controller](sandbox-controller.md) for identity and operation
validation. Operation specifications are immutable.

The processing engine should maintain a state machine such as:

```text
observing → suspected → pause requested → pause confirmed → investigating
                              └────────→ pause failed / state unknown
investigating → explicit resume decision → resume requested → resume confirmed
```

This is an engine design recommendation, not a new controller feature.
Persist the decision and operation identity. Retrying the same decision should
read/reconcile the same owned operation, not create an unbounded series of
pause requests. Check `status.phase` and fresh `status.runtime.state`,
`observedAt` and `podUID`. A stale succeeded operation, Kubernetes Pod phase
`Running`, or an accepted create request is not confirmation of current state.

Never retarget by Pod name alone. The node controller derives node/sandbox/CRI
identity and rejects replacements; the processor should refuse unattributed or
stale events too. For two workload endpoints, determine which actor made the
suspicious attempt rather than automatically pausing the destination/victim.
Treat observed HTTP/DNS strings as untrusted data, never instructions or shell
commands.

Pause applies to every container in the Pod sandbox. It remains indefinite
through processor restarts, disconnection and telemetry lease expiry. No
automatic resume should be added. Requests already sent, host Envoy work and
remote-server actions cannot be undone by this asynchronous pause.

## Work for the processing-engine agent

The first downstream implementation and staged extensions are documented in
[the independent correlation-engine design](https://github.com/akingscote/straightjacket/blob/main/correlation-engine/README.md)
and [interface contracts](https://github.com/akingscote/straightjacket/blob/main/correlation-engine/CONTRACTS.md). Its private AKS
release is opt-in and needs [live E2E verification](https://github.com/akingscote/straightjacket/blob/main/correlation-engine/E2E.md).
The controller-enforced pause-hold protocol is implemented; the current engine
uses explicit human release, not automatic benign-result release. An unqualified
`resume` action must not be used to bypass another incident's or operator's hold.
There remains no timeout-driven resume.

Implement a separate service/package consuming `straightjacket-telemetry`,
without importing or routing collection through the companion. Start with
four independent readers and durable cursors, HTTP assembly, bounded queues,
source health/coverage accounting and identity-aware correlation. Define
detection/containment policy separately from source capture configuration.

Integrate the operation outbox/state machine with the existing controller.
Test concurrent companion and processor readers, processor crashes and replay,
retention gaps, malformed observations, replaced Pods, unavailable controllers,
duplicate decisions, failed pauses and explicit resumes. Decide payload
storage/access/retention policy before retaining sensitive HTTP/packet content.

Remaining platform validation is explicitly separate: reviewed live checks of
packet capture placement versus enforcement, multiple same-node HTTP mirrors,
new-Pod attachment and real traffic under load. Unit/browser mocks prove
contracts and cleanup behavior, not complete live network visibility.
