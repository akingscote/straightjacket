# Architecture

Straightjacket is an **infrastructure harness**, not an LLM gateway or agent
framework. Compatible containerised applications use normal runtime and network
interfaces. The lab enforces policy below them.

## Workload cluster

| Layer | Responsibility |
| --- | --- |
| Azure AKS | Managed Kubernetes, separate system/workload pools, Secure Boot and vTPM |
| gVisor / runsc | One sandbox per workload Pod; guest syscall observation and optional lifecycle controls |
| Cilium / Hubble | Default-deny networking, explicit DNS/egress grants and flow observations |
| Workload-subnet NSG | Optional [shared egress denies](workload-sandbox.md#optional-shared-egress-denies) on external DNS and standard QUIC ports, independent of host policy; no hostname inspection |
| Envoy | Inspected HTTPS/HTTP on reviewed routes; optional credential injection |
| Kyverno + native admission | Runtime, scheduling, restricted execution and public trust mounts |
| Key Vault + Secrets Store CSI | Proxy certificate distribution; signing root stays local |
| Optional cert-manager | Profile-driven short-lived leaf issuance/renewal; separate intermediate custody, existing Envoy data path |
| Tetragon | Node/host observations, not guest application syscall inspection |

System namespaces are an explicit platform-owned list. Every other namespace,
including `default` and `kube-` lookalikes, is workload scope.
Changing namespace does not bypass sandboxing or network policy.

The privileged runtime installer checks the pinned gVisor distribution and active
CRI before marking workload nodes ready. It preserves AKS containerd configuration
and provides fixed helpers, not arbitrary host commands.

## Independent interfaces

`runtime-telemetry/` owns collection, protocol and SDKs.
`sandbox-controller/` owns optional pause/resume/checkpoint operations.
The `sj` CLI and workload companion consume those interfaces independently.
Neither app is required to keep an independent network collector running.

Network collection runs continuously while its explicit service is running.
Guest syscall capture is subscription-driven and follows the installed native
policy. These lifecycles must not be conflated.

The optional [mandatory web gate](strict-telemetry.md#managed-workload-egress)
uses Cilium-managed Envoy, a node-local CRI inventory and an independent
replicated Kafka topic for HTTP frame receipts. A separate exporter publishes
other sources without controlling web traffic. [Subscribers](subscribers.md)
read directly from Kafka with scoped mTLS identities. Live readers receive
independent copies; named groups can resume and divide work among replicas.

## Optional processing cluster

`correlation-engine/` has independent infrastructure, state, service credentials
and release steps. Its flow is:

```text
source bridges -> evidence + PostgreSQL receipts/outbox -> Kafka
  -> Flink detector -> incident coordinator -> deterministic human-review queue
  -> ClickHouse projections / authenticated operator APIs
```

Grafana reads aggregate-only views. Both local apps live under `companions/`:
`workload/` for the lab and `processing/` for the engine. The processing companion has its own engine
connection and normally runs on localhost:8001; the workload companion on :8000
only links to it.

Only the authorised control adapter needs workload-cluster credentials.
Controller-owned holds prevent one consumer from releasing another's pause.
The engine's presence is not required for manual controls or other integrations.

## Trust and deployment boundaries

This is not protection against a cluster administrator or compromised host.
Telemetry is evidence, not attestation; detection may arrive after an action.
TLS inspection supports reviewed HTTP destinations and compatible trust stores,
not universal TLS decryption.

The local companion includes a deeper interactive reference explorer. It shows
declared components and relationships, never live inventory or simulated activity.
See [limitations](limitations.md), [sandboxing](workload-sandbox.md),
[PKI](pki-csi.md) and the [reference index](reference.md).
