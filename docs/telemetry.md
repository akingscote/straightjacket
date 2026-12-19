# Telemetry

Signals are separate capabilities, not interchangeable views of one event stream.
The independent `runtime-telemetry/` APIs serve the CLI, companion and other
consumers; collection is not owned by a browser tab.

[Create a subscriber](subscribers.md) to follow all published signals or
filter by workload, Pod UID, container or gVisor sandbox. The opt-in
[mandatory web egress](strict-telemetry.md#managed-workload-egress) path uses
a separate Kafka topic and a blocking gate, not the legacy HTTP mirror below.

| Source | What it observes | Important limit |
| --- | --- | --- |
| Guest syscalls | Selected native gVisor SecCheck points | Numeric arguments, not decoded guest buffers; subscription-driven |
| Sentry diagnostics | gVisor internal logs | Not application stdout; sensitive runtime metadata |
| Cilium / Hubble | Network-policy outcomes and flow metadata | Not packet bytes or every guest attempt |
| Cilium DNS | Queries/responses seen by the DNS proxy | Not cached lookups or arbitrary encrypted DNS |
| Inspected HTTP | HTTP on the reviewed decrypted Envoy path | Not arbitrary TLS protocols or provider-internal activity |
| Sandbox packets | Raw packets at the reported network-namespace hook | Not guest-internal loopback or decrypted TLS |
| Node PCAP | Explicit workload-node capture, including host traffic | Broader sensitive scope; not the sandbox Ethernet stream |
| Tetragon | Node/host events, including [baseline canary opens](host-canaries.md) | A canary hit is not proof of escape; host probes do not see ordinary guest syscalls |
| Application logs | Selected container stdout/stderr | Not native runtime diagnostics |
| Kubernetes / Azure | Events, metrics and configured collection routes | Configuration does not prove ingestion |

## Start small

After [CLI setup](usage.md), use a verified workload alias:

```sh
sj trace syscalls workloads/my-app --cluster lab --policy
sj trace syscalls workloads/my-app --cluster lab --duration 5m
sj trace runtime workloads/my-app --cluster lab --duration 5m
```

The first command inspects policy without starting capture. Subscribers cannot
choose a different capture policy. One Pod is one sandbox, regardless of its
container count. Changing the installed policy closes affected captures and
requires resubscription.

For network sources, start an explicit service in another terminal:

```sh
sj collect --cluster lab --acknowledge-sensitive --acknowledge-loopback
```

This starts flow/DNS collection without changing traffic allowances.
HTTP and packets have additional prerequisites and acknowledgements:
[network collection](network-telemetry.md).

## Coverage and loss

Network sources continue with zero subscribers while their service runs.
Guest sessions instead use renewable memberships: the first subscriber starts
capture and the last departure stops it. Stopping one reader must not stop other
readers.

Native drops, collector queue loss, replay eviction and viewer omissions are
different. Preserve their counters and provenance; absence of evidence is not
evidence of inactivity. Current collection is bounded and **not zero-loss**.
Startup capture and acknowledged durable delivery are
[unimplemented core requirements](strict-telemetry.md), not claims to infer from
a healthy viewer.

Read [observation boundaries](telemetry-boundaries.md),
[the native interface](gvisor-runtime-events.md) and
[the network integration contract](network-telemetry-design.md).
