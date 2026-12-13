# Operations

Always verify the intended subscription, resource identity and explicit Pulumi
stack before a live change. Never initialise replacement state for an existing
deployment.

## Stop and restart

Using `SUBSCRIPTION`, `RG` and `CLUSTER` established in the
[deployment guide](deployment.md):

```sh
az aks stop --subscription "$SUBSCRIPTION" --resource-group "$RG" --name "$CLUSTER"
az aks show --subscription "$SUBSCRIPTION" --resource-group "$RG" --name "$CLUSTER" \
  --query '{power:powerState.code,provisioning:provisioningState}'
# When ready:
az aks start --subscription "$SUBSCRIPTION" --resource-group "$RG" --name "$CLUSTER"
```

The optional engine is a different cluster: use its own verified outputs.
Stopping compute does not remove disks, registry, public IP or storage charges.
After restart, wait for network controllers and verify current API endpoints.
The engine needs Calico readiness and exact current API-egress CIDRs, not merely
reachable service Pods. Preserve existing Secrets/PVCs; do not rerun fresh
credential bootstrap as a restart procedure.

## Verify shared egress denies

Before enabling the [opt-in deny rules](workload-sandbox.md#optional-shared-egress-denies),
check node and CoreDNS upstreams and any processing-pool dependencies on the
workload subnet. Review the explicit lab stack preview: expect two outbound
denies on the workload NSG and one Cilium policy, no system NSG or route changes.
Apply only after approval. To roll back, set the switch to false and review the
inverse preview; do not remove the ordinary workload default-deny or allowlist.

After rollout, verify each boundary separately:

1. Use Azure Network Watcher **NSG diagnostics** on a workload VMSS instance.
   In `az network watcher run-configuration-diagnostic`, pass the instance
   resource ID as `--resource`, its NIC's private IP as `--source`, and an
   operator-controlled public IP as `--destination`. Test outbound TCP and UDP
   53/853 and UDP 443. Confirm the named `deny-internet-tcp` or
   `deny-internet-udp` match. Compare TCP 443: neither deny should match.
   Repeat before and after the change. This evaluates Azure's effective rules
   independently of Cilium; it does not send packets to the destination.
2. From an owned disposable workload Pod, verify an approved name via CoreDNS
   and an inspected HTTPS request succeed. For fresh connections on denied
   transports to a controlled external endpoint, check Cilium's policy-drop
   verdicts; a timeout alone does not identify which layer blocked traffic.
3. Check node readiness and DNS from the workload subnet. Test fresh flows:
   Azure NSGs are stateful, and rule changes need not terminate existing flows.

The `shared_egress_denies_enabled` stack output describes configuration, not
live enforcement. See [Azure NSG semantics](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview)
and [AKS outbound dependencies](https://learn.microsoft.com/en-us/azure/aks/outbound-rules-control-egress).

## Preserve local state

Keep real `Pulumi.*.yaml`, backend state and passphrase access, `.local/pki/`,
private kubeconfigs and each app's `.data/`. The public repository contains
examples, not these files. A clean checkout is not an existing deployment backup.

Root signing keys stay local and out of Key Vault, Pulumi inputs/outputs and
logs. Public trust, proxy private material and upstream trust are different:
[PKI reference](pki-csi.md).

Back up companion SQLite data while the app is stopped. Preserve its separate
private credential files as well. Never put captures, keys or SAS receipts in
notes, source control or the public documentation site.

## Optional Azure monitoring

Monitoring is off by default. `straightjacket:monitoring.level` selects:

| Level | Managed collection |
| --- | --- |
| `off` | None |
| `platform` | Log Analytics and AKS/Key Vault diagnostics; optional exact Storage targets |
| `runtime` | Platform plus Container Insights, DCR/association and Sentinel |

Do not combine `level` with the legacy `enabled` setting.
Enabling a level consents to billable collection, not a spending cap.
Turning monitoring off deletes managed workspace data; export needed evidence
and review the preview. Runtime-to-platform retains the workspace but removes
runtime collection/Sentinel. The companion only discovers configuration.

## Changes and teardown

Use the same explicit preview/up commands and state as deployment.
Do not silently resize pools or remove policy to get a successful rollout.
Changing inline system-pool settings can replace the lab cluster.

The [deployment guide](deployment.md#costs-and-cleanup) covers destroy.
Retained engine storage and soft-deleted Key Vaults may outlive AKS.
Never discard unrelated state or bulk-delete Azure resources to work around an
uninstall failure. If a reviewed manual Helm uninstall removes a failed release,
refresh only that absent release before resuming Pulumi destroy.
