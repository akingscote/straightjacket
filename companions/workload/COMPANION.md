# Using the workload companion

The companion is a local interface, not a deployment prerequisite or collection
broker. It trusts the localhost user; Azure/Kubernetes authorise live operations.
**Do not expose it publicly or through a proxy.**

## First run

From the repository root:

```sh
mise trust
mise trust companions/workload/mise.live.toml
mise install python uv
mise run companion-setup
mise run companion
```

Open **http://127.0.0.1:8000**. Later runs need only `mise run companion`.
Ctrl+C stops the app, not AKS. For another port:

```sh
mise run companion -- --port 8002
```

Port 8001 normally belongs to the separate
[processing companion](../processing/README.md).

## Connect to a cluster

Use the navbar cluster picker to install reviewed pinned tools, discover AKS
across enabled subscriptions and explicitly import the selected cluster's user
credentials. Installation is a bounded job, never a side effect of viewing data.

The app validates the exact Azure resource and API hostname. It stores private
per-cluster kubeconfigs without replacing your terminal's current context.
Cached cluster names survive restart but are not proof of a healthy connection.
Failed subscription discovery does not mean a cluster was deleted.

If credentials are stale, use the offered import review. A failed refresh
preserves the prior file; an unavailable selection never falls back to another
cluster.

## Find a capability

| Workspace | Purpose |
| --- | --- |
| Dashboard | Infrastructure overview, Workload and System capability groups |
| Library | Saved workloads, reviewed create-only deployment and copy-only recipes |
| Profiles | Saved native policy bundles, Simple/Advanced views, comparison and reviewed apply |
| Policies | Shared native policy/domain-list editing |
| Architecture | Interactive declared reference, not live topology |
| Operations | Bounded job and stream output, cancellation, resizing and pop-out |

The logo dropdown links to the processing companion. The workload app shares
neither its database nor engine connection.

Saving/selecting a profile does not apply it. Simple describes supported saved
rules; Advanced exposes their YAML. DNS lookup permission is not connection
permission. Unknown/conflicting rules remain explicit and block an unjustified
"only these destinations" summary.

Policy application requires identity checks, native dry-run, expiring plans and
revision checks. Partial writes are reported, not silently rolled back.
Deleting a saved Library entry does not delete deployed Pods.

Frozen historical profiles are compared with the installed namespace reservation
and scoped-egress exclusions. Loading an older snapshot does not remove current
platform exclusions or rewrite the saved snapshot.

## Workload monitoring and system diagnostics

Choose **Workload > Telemetry > Workload syscalls** for guest activity.
Choose **System > Telemetry > gVisor diagnostics** for native Sentry logs.
Application stdout, Tetragon host events, flows, DNS, HTTP and packets are
different sources; see [telemetry](../../docs/telemetry.md).
The Tetragon host-event viewer identifies [host canary opens](../../docs/host-canaries.md)
by path, node and binary. Leave workload filters unset to include host processes.

Only eligible running gVisor workload Pods appear in guest capture. One Pod is
one sandbox; container names are metadata, not container-only capture targets.
Inspect the installed policy, then subscribe to that revision. Viewer filters
do not change capture. Policy changes close affected sessions visibly.

Native drops, collector drops and replay loss stay separate. Pause-view freezes
presentation, not the workload or collector. Stop releases this viewer only;
changing targets releases the old source. Closing/minimising the output panel
does not stop a stream. Network viewers require an independently started broker.

## Sandbox pause, resume and snapshot

The optional [sandbox controller](../../docs/sandbox-controller.md) must be deployed
and ready. Dedicated Pause / resume and Snapshot pages act on eligible Pods.
Actions retain Pod UID/node, protocol/hold, dry-run and expiring-plan checks.

Pause affects the whole sandbox **until explicit Resume**. Kubernetes Pod phase
is not native runtime state. Unknown ownership and other consumers' protected
holds block manual Resume and Snapshot.

Snapshots briefly checkpoint a running, unheld sandbox, then upload through the
controller's Workload Identity. They are sensitive runtime/memory evidence, not
disk images. Saved-snapshot browsing reads committed Blob manifests even after
the Pod is gone. Download links are ten-minute, per-file read-only SAS URLs
using the operator's Azure permissions. There is no restore/delete UI.

## Full HTTP payload capture to local files

Full capture is an explicit sensitive operation, separate from Hubble's
minimised HTTP metadata. It can contain credentials, headers and bodies.
Review its scope, routing changes, output location and cleanup before starting.
Connections may be interrupted; incompatible policy and credential-injection
paths must not fall back to permissive capture.

The independent collector owns the routing lease and cleanup. Missing chunks,
loss and unfinished exchanges remain incomplete evidence. Hiding fields in a
viewer is not redaction of raw replay or local files.
[Network collection and limits](../../docs/network-telemetry.md).

## Credentials and certificates

Transparent injection uses the core CLI's reviewed exact caller/origin binding
and preserves normal upstream URLs. The companion never reads provider Secret
values. [Prerequisites and limits](../../docs/transparent-credentials.md).
The [legacy explicit gateway](../../docs/credential-gateway.md) is separate and
requires an application gateway URL.

Public trust injection is not universal TLS compatibility or dynamic signing.
Custom stores/pinning need explicit support; changing roots can require reviewed
Pod recreation. [PKI / CSI](../../docs/pki-csi.md).

When managed inspection is installed, profile reviews automatically include
cert-manager requests for new exact HTTPS destinations. Apply waits for the
certificates and rechecks the reviewed inputs before granting network access.
No Secret values or workload commands are involved. A failed review may leave
prepared certificates; partial results identify them. This is profile-update
issuance through existing Envoy, not first-handshake signing. Standalone workbench
and credential-binding prerequisites remain separate.

With the optional [mandatory web gate](../../docs/strict-telemetry.md#managed-workload-egress)
the workload stack owns certificate preparation and blocking routes together.
The companion refuses live profile writes in this mode. Use the
[subscriber guide](../../docs/subscribers.md) for HTTP, other signals and
container or sandbox filters; starting a legacy mirror is not required.

## Architecture explorer

Context, Platform and detail views show declared ownership, boundaries and
labelled relationships. Click a component for an inspector; keyboard navigation,
zoom, pan and Fit are supported. Selecting a diagram never starts a capture or
cluster write. Resource links require fresh selected-cluster metadata.
[Extension guide](ARCHITECTURE.md).

## Local data and backups

The default database is `companions/workload/.data/companion.db`. Stop the app before a
simple file backup; also preserve private `live/` credentials, Library snapshots
and sensitive captures. Never delete this directory to fix a connection.

For isolated development:

```sh
STRAIGHTJACKET_DATABASE=/absolute/path/to/temporary.db mise run companion -- --port 8002
```

`STRAIGHTJACKET_REPOSITORY` optionally selects another asset checkout.
Profiles' native policy releases/domain lists are shared repository assets;
profiles do not isolate those shared objects.

## Troubleshooting

Check `curl --fail http://127.0.0.1:8000/api/health`, tool installation and the
selected cluster's Azure power/provisioning state. Refresh stale identities
explicitly. Do not stop unrelated processes to reclaim a port.

For missing Chromium:
`mise exec -- uv run --project companions/workload --locked playwright install chromium`.
Run `mise run companion-check` and `mise run companion-browser`.
Loopback is reachable by other users on a shared machine, including the
separately acknowledged Hubble Relay port; it is not an OS-user isolation boundary.
