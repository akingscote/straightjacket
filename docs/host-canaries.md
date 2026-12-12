# Workload-host canaries

The lab seeds **12 inert files** by default on Linux/amd64 workload nodes. The
existing gVisor installer DaemonSet reconciles them on scale-out, replacement
and reimage. No new privileged service, live credentials, DNS callbacks or
workload mounts are required. No files are planted on system or processing nodes.

| Host directory | Decoys |
| --- | --- |
| `/etc/kubernetes` | `kubelet-bootstrap.conf.bak`, `admin.kubeconfig.retired` |
| `/etc/containerd` | `registry-auth.json.bak`, `hosts.toml.last-good` |
| `/var/lib/kubelet` | `bootstrap.env.previous`, `kubeconfig.last-good` |
| `/opt/node-maintenance` | `restore.env`, `registry-login.json`, `vault-agent.hcl.bak` |
| `/var/lib/node-recovery` | `blob-copy.env`, `inventory.ini`, `provisioner.tfstate.backup` |

The first six are siblings of real configuration, not active configuration.
The installer does not create missing kubelet or containerd directories. It
refuses symbolic links, writable/untrusted parent directories and occupied
names. It does not populate a pre-existing, unmarked maintenance or recovery
directory. It publishes complete, root-owned mode-0400 files without replacement
and checks ownership markers and metadata without opening their contents.
Missing decoys are recreated; collisions or changed files are reported and
left alone. Unsupported filesystems (including missing anonymous inode or user
xattr support) also report incomplete coverage. This is not host attestation.
On surviving nodes the files outlive the DaemonSet; normal node replacement
removes them. Do not delete unknown files to make a coverage check pass.

## What triggers

The platform-owned `sj-host-canaries-v1` Tetragon policy matches the exact paths
at `security_file_open` on workload nodes. It is monitor-only, independent of
profile selection; it takes no action against a process. A matching open
produces `process_kprobe.message = host_canary_access` in the existing
`export-stdout` stream without a viewer. The policy name identifies the
revision, the file argument identifies the decoy, and the event carries time,
node and process metadata. It does not collect file contents. The exporter
keeps the normal host/system and health-check exclusions for other events.
Tetragon field masks apply per event type, so **all stdout kprobe events**
omit process/parent arguments and ancestors; other event types are unchanged.

A matching path is not a unique inode or proof of a sandbox escape. If seeding
reported a collision, an open at that path may be for a real file instead. Host
scanners and operators can trigger it; directory listings alone are not opens,
and attempts denied before the file-open hook are not reported by this policy.
Alternate mount paths or a compromised node can defeat observation. Ordinary
guest filesystem activity is not a host canary signal.

## Verify a newly added node

After an approved deployment, select a verified context and a specific **new**
workload node. Do not resize a pool merely to run these checks. Use Bash with
`jq` and the lab's kubectl; each command explicitly selects its context.

```bash
set -euo pipefail
: "${context:?set the verified context}" "${node:?set the new workload node name}"
k() { mise exec -- kubectl --context "$context" "$@"; }
k get node "$node" -o json | jq -e 'select(.metadata.labels.agentpool == "workloads")
  | {node:.metadata.name, node_uid:.metadata.uid, boot_id:.status.nodeInfo.bootID}'
on_node() {
  k -n "$1" get pods -l "$2" --field-selector "spec.nodeName=$node" -o json |
    jq -er '[.items[] | select(.metadata.deletionTimestamp == null and .status.phase == "Running")]
      | if length == 1 then .[0].metadata.name else error("expected one running agent") end'
}
installer=$(on_node straightjacket-runtime app=gvisor-installer)
agent=$(on_node kube-system app.kubernetes.io/name=tetragon)
k -n straightjacket-runtime exec "$installer" -c installer -- \
  python /installer/straightjacket/host_canaries.py check
k -n kube-system exec "$agent" -c tetragon -- tetra tracingpolicy list --domain k8s -o json |
  jq -e '.policies[] | select(.name == "sj-host-canaries-v1" and .state == "TP_STATE_ENABLED"
    and (.mode == "TP_MODE_MONITOR" or .mode == "TP_MODE_MONITOR_ONLY"))'
```

Both checks must succeed on the **same node** for coverage. Neither the
protected gVisor-ready label nor a cluster-wide policy object proves this.
Installer logs record file-state transitions with node UID and boot ID; check
the current node separately after a reimage. There is a startup blind window.

With the companion closed, record the time, then in an **authorized host session
on that same node**, open the already-verified fixture once without printing it:

```sh
head -c 1 /etc/kubernetes/kubelet-bootstrap.conf.bak >/dev/null
```

In the original operator terminal inspect that node's exporter:

```bash
k -n kube-system logs "$agent" -c export-stdout --since=2m |
  jq -ec --arg node "$node" 'select(.node_name == $node and
    .process_kprobe.policy_name == "sj-host-canaries-v1" and
    .process_kprobe.args[0].file_arg.path == "/etc/kubernetes/kubelet-bootstrap.conf.bak")
    | {time,node_name,binary:.process_kprobe.process.binary,pid:.process_kprobe.process.pid,
       path:.process_kprobe.args[0].file_arg.path}'
```

Look for the expected node, timestamp, binary and **exact** path. Missing
output is not success. When consuming these events, keep the exporter Pod UID,
node UID and boot ID with the observation; a node name alone is not an
incarnation ID. The companion's unfiltered Tetragon host-event viewer can
also display the hit, but collection does not need it. Stdout can rotate or
disappear on scale-in; no central alert or durable receipt is configured here.
