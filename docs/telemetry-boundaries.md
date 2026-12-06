# What the observation boundary does and does not mean

The core must fix real collection gaps, but it must not claim observations that
cannot exist at a particular capture point.

| Case | What happens | Required interpretation |
| --- | --- | --- |
| Decimal IPv4 URL | The client can normalize the text to a normal IP before connecting | A network event records the destination IP. Original URL spelling needs application/proxy evidence; normalization is not a network bypass. |
| Cached DNS | The application/resolver may send no DNS packet | No new DNS packet means no new DNS observation. The subsequent connection can still be observed/enforced. This is not a dropped DNS event. |
| In-sandbox loopback | Traffic can remain entirely inside gVisor's guest network stack | Host/sandbox-boundary packet hooks may not see it. Guest socket syscalls are complementary; payload-level loopback observation needs additional native instrumentation. |
| DoH/DoT | DNS messages are carried inside encrypted HTTP/TLS | Unapproved destinations/ports remain denied. Approved DoH can require HTTP-body/DNS-message decoding; a port-53 DNS source does not automatically decode it. Arbitrary TLS decryption is not implied. |
| Provider-hosted tools | The provider, outside AKS, makes the downstream request | Observe tool intent/results exposed in the provider API exchange, not the provider's unseen outbound sockets. Provider account/tool controls matter too. |
| Startup/attachment gap | Workload executes before a collector attaches | A real collection lifecycle gap. Strict startup must move the barrier into the runtime, not a viewer. |
| Source/queue loss | A required observation was generated but dropped | A real delivery gap. Explicit counters are honest diagnostics, not a zero-loss fix. |

If the requirement includes guest-loopback payloads or semantic DoH inspection,
those are core feature requirements. A node-wide PCAP option does not solve them
by itself. The [strict telemetry contract](strict-telemetry.md) separately covers
startup and acknowledged delivery.

## IP-literal HTTPS is not an implicit uninspected escape

The current supported egress configuration accepts exact **DNS hostnames**.
It combines FQDN destination policy, DNS permission, TLS SNI, HTTP authority and
verified upstream TLS. Proxy certificates are issued for those DNS names.

An application using `https://122.222.10.12` generally does not send an approved
DNS SNI and needs certificate validation against an **IP SAN**, not a DNS SAN.
That is not a supported inspected destination today; under the reviewed
baseline it should be rejected, not forwarded as an uninspected exception.
Verify all effective policies: an independently added broad TCP/443 allow could
undermine that intended boundary.

`curl --resolve approved.example:443:IP https://approved.example/` is different:
it preserves the approved hostname/SNI and verifies the hostname while choosing
an address. Narrowing that inspected connection to exact IPs is supported by
the documented policy demonstration.

Supporting an **allowed and inspected IP-literal URL** needs explicit core
destination configuration, proxy IP-SAN issuance, upstream IP-SAN verification,
no-SNI routing and authority enforcement. Do not add a bare CIDR/443 rule and
describe it as TLS inspection.

## Collection, engine ingestion, detection and response

These are distinct stages:

1. A producer/collector observes a source event and exposes it through the
   independent interface/replay.
2. A separately enrolled bridge delivers that event to the engine's authenticated
   ingestion endpoint, and the engine durably accepts it.
3. A configured detector correlates eligible events into a finding/incident.
4. An explicitly enabled, authorized response client requests containment and
   confirms the controller's actual runtime/ownership state.

`sj collect` performs collection. A trace viewer proves only that its source
delivered records to that viewer. Neither implicitly deploys/enrolls the engine,
enables its control adapter or proves a detector fired.

This is not a reason to omit E2E verification. A complete test should follow
the same source identity/sequence through durable ingestion, detection and,
where approved, the exact Pod's pause hold. Readiness/configuration alone is not
that evidence. The collector remains independent so an engine/viewer outage
does not silently stop source collection.
