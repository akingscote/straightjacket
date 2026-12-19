# Technical reference

Start with [deployment](deployment.md) and [usage](usage.md). These narrower
guides explain the interfaces and operational constraints behind the short path.

| Area | Reference |
| --- | --- |
| Admission and runtime | [Workload sandbox](workload-sandbox.md) |
| Certificates and trust | [PKI / CSI](pki-csi.md) |
| Lifecycle and hold protocol | [Sandbox controller](sandbox-controller.md) |
| Runtime capture | [gVisor events](gvisor-runtime-events.md) |
| Network collection | [Controllers](network-telemetry.md), [wire/replay contract](network-telemetry-design.md) |
| Signal distribution | [Create a subscriber](subscribers.md), [mandatory web egress](strict-telemetry.md#managed-workload-egress) |
| Capture scope | [Observation boundaries](telemetry-boundaries.md), [strict delivery design](strict-telemetry.md) |
| Packet evidence | [Node PCAP](node-pcap.md) |
| Credentials | [Transparent injection](transparent-credentials.md), [binding limits](credential-bindings.md) |
| Legacy explicit gateway | [Gateway setup](credential-gateway.md) |
| Forensics | [Snapshot inspection](snapshot-inspection.md), [checkpoint/restore limits](gvisor-checkpoint.md) |
| Monitoring | [Development signals](development-monitoring.md) |
| Processing engine | [Build/deploy runbook](https://github.com/akingscote/straightjacket/blob/main/correlation-engine/E2E.md), [contracts](https://github.com/akingscote/straightjacket/blob/main/correlation-engine/CONTRACTS.md) |

Protocol documents and deployment runbooks deliberately retain detail
that a getting-started page should not duplicate.
