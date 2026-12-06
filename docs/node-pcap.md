# Explicit node-wide PCAP sessions

The independent `runtime-telemetry/` capability supports **on-demand host-network
capture on one selected workload node**. It is not the existing continuous
sandbox-network-namespace packet source, and it does not depend on the companion.

**Implementation is not live qualification.** The new helper requires a reviewed
installer rollout through normal Pulumi preview/approval/apply. Older or partially
rolled-out helpers are refused. No cluster is started or updated by these CLI
commands, and no new privileged DaemonSet/public listener/RBAC grant is created.

## Foreground recording: start, Ctrl+C, export

After [CLI/telemetry setup](https://github.com/akingscote/straightjacket/blob/main/cli/README.md#setup), register the exact workload
cluster alias. Select an actual `agentpool=workloads` node with a ready gVisor
installer; do not infer a node name from an example.

```bash
sj start pcap --cluster lab --node YOUR_WORKLOAD_NODE \
  --duration 5m --max-mib 128 \
  --acknowledge-node-wide --acknowledge-sensitive
```

`sj pcap start` is the equivalent spelling. The command remains in the
foreground. Save the printed `session_id` and wait for **`state: capturing`**,
which contains the actual capture point and pinned node UID, before generating
traffic. Press **Ctrl+C** to request a graceful stop and drain. Wait for the
terminal result; killing the process is not proof of confirmed cleanup.

The duration defaults to five minutes and is bounded to 1 second-15 minutes.
`--max-mib` bounds encoded packet records to 1-1024 MiB, plus bounded control
metadata. The operator-side provenance envelope adds overhead; its file has an
independent bound of twice that budget plus 8 MiB and a 512 MiB disk reserve.
Budget expiry stops this capture, not the workload.

From another terminal on the **same operator host**, you can instead stop or
inspect the exact session:

```bash
sj pcap stop SESSION_ID --cluster lab
sj pcap status SESSION_ID --cluster lab
```

Stop never targets "all captures", another session, the continuous sandbox
service or another consumer. Completed-session Stop is idempotent. Active saved
observations older than 30 seconds are reported unknown, not healthy.
Unknown/failed capture state is not permission to stop a replacement installer
or discard its control files.

Export a completed session:

```bash
sj export pcap --cluster lab --session SESSION_ID \
  --file ./node.pcap --acknowledge-sensitive
```

This writes `node.pcap` and **`node.pcap.metadata.jsonl`** with mode 0600.
The sidecar records cluster/node/session identity, capture point, per-packet
interface/direction/offset mapping, final health and loss counters. Payload bytes
are in the PCAP, not duplicated in the sidecar. The terminal metadata record
binds the PCAP's SHA-256. Keep both files.

Existing files and partials are never overwritten. Failed/incomplete sessions
cannot be exported as completed captures. Partial raw evidence is retained for
review under `.data/node-pcap/<cluster-identity-hash>/<session-id>/`.
The CLI revalidates the selected cluster; independent SDK export operates on
the identity-bound retained session.

## Scope and trust boundary

The native helper independently checks the exact node UID and workload-pool
scope using its existing read permission. The client also checks the explicit
cluster/API identity, ready node, owned installer UID, protocol annotation and
rollout. Replacements/identity failures stop capture visibly instead of
retargeting a same-named node.

The packet socket is opened only after the helper proves it is in the host
network namespace. The source is:

```text
host-network-namespace-all-interfaces-af_packet-cooked
```

It observes current/new host interfaces, including host loopback, without
promiscuous mode. This includes platform agents and **other workloads** on that
node. Permission to record one Pod is not sufficient consent for node capture.
The existing installer runs only on workload nodes: **system-pool nodes are
not supported by this implementation**.

The interface accepts no arbitrary host command, namespace path, interface name,
BPF expression or process ID. Native control uses a root-private fixed Unix
socket, an exact session identity, four-session capacity and bounded lifetime.
No data is served publicly. Raw packets are streamed to the authorized operator
and saved privately, not written to guest files.

The output uses **Linux cooked v1 PCAP (link type 113)** so host loopback and
different interface hardware types can share one file. It is not Ethernet
wire format or PCAPng. A packet can be observed at multiple interfaces; the
sidecar identifies the observation point. Wireshark/tshark understand this link
type.

This does not guarantee every physical packet: NIC/XDP/earlier-hook drops,
offloads, queue loss and **gVisor-internal** loopback can remain outside the
observation point. Host loopback and guest-internal loopback are different.
TCP/TLS payloads remain encrypted unless they are plaintext at this actual hook.
Do not equate node PCAP with the independent decrypted-HTTP observer.

## Existing sandbox capture remains unchanged

`sj collect --sources ...packets` continues to discover and capture eligible
Pod sandbox boundaries independently of viewers. Its packets use Ethernet link
type 1 and are retained by the existing broker. Export that source with:

```bash
sj export pcap --cluster lab --broker-id BROKER_ID \
  --after FIRST_SEQUENCE --through LAST_SEQUENCE \
  --file ./sandboxes.pcap --acknowledge-sensitive
```

`--after` is exclusive; `--through` is inclusive and defaults to the current
head. The range is broker-wide, not a Pod filter. An overwritten range is an
error, not a successful partial export. The automatic sidecar preserves source
loss/coverage records. Export never starts a collector.

Independent integrations can call `straightjacket_telemetry.node_pcap.start`,
`stop_capture` and `export`, or the `mise run node-pcap -- ...` adapter. The
companion's existing packet UI remains a sandbox-source consumer; no node-wide
UI action is implied by installing these interfaces.
