# Scope and limitations

**This is an experimental infrastructure concept, not a production platform.**
It is intended for disposable evaluation labs, not real or sensitive workloads.
There are no support, availability, containment or complete-observation guarantees.

| Area | Current boundary |
| --- | --- |
| Isolation | gVisor plus policy; not protection against a cluster administrator or compromised host |
| Application compatibility | Compatible Linux containers; restricted execution, gVisor and trust-store constraints still apply |
| TLS | Fixed-SAN baseline or opt-in profile-update certificate issuance; not first-handshake signing, arbitrary TLS protocols or universal client trust |
| Credentials | Optional exact-scope injection; safe simultaneous independent named bindings remain work |
| Observation | Optional [web frame acknowledgements](strict-telemetry.md#managed-workload-egress) do not imply zero-loss native capture or startup coverage; [subscriber replay](subscribers.md) is limited by Kafka retention |
| Pause | Whole-Pod and indefinite; does not undo requests or remote actions already sent |
| Snapshots | Sensitive runtime state/memory; not a complete disk export, generic process dump or restore product |
| Processing | Separate explicit deployment; deterministic human review, not automatic benign release |
| Scaling | Node autoscaling, not service HA or automatic application replication |
| Local apps | Trusted localhost, not authenticated multi-user services |

Detection is retrospective even when fast. Strong preventive policy does not
establish that a processing system will catch every harmful action before damage.
Do not treat a recording, successful mock test or Ready Pod as that proof.

For concrete remaining work, see the
[roadmap and capability gaps](roadmap.md)
and [strict telemetry design](strict-telemetry.md).
