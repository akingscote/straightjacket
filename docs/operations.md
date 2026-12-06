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
