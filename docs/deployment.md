# Deploy the lab

Straightjacket provisions an experimental Azure AKS lab with Python Pulumi.
No AI agent or companion app is required. Commands below run from the repository
root. **Do not deploy production or sensitive workloads.**

## Before you start

You need Linux/WSL, [mise](https://mise.jdx.dev/), Azure CLI, OpenSSL and an
Azure subscription with resource-creation, role-assignment and provider-registration
permissions. Check regional AKS support, VM-family quota and costs first.

The example starts with one system and one workload VM. The optional engine
adds its own two-VM cluster. These are deliberately **non-HA** examples:
system-node failure interrupts platform controllers. Reusable defaults retain
two system nodes. Autoscaling changes node capacity, not application replicas.
Allow quota for pool maxima **and upgrade surge**.

## 1. Install and authenticate

```sh
git clone https://github.com/akingscote/straightjacket.git
cd straightjacket
mise trust
mise install
mise run setup
mise run check
az login
export SUBSCRIPTION=YOUR_SUBSCRIPTION_ID
export TENANT=YOUR_TENANT_ID
az account show --subscription "$SUBSCRIPTION" \
  --query '{subscription:id,tenant:tenantId,name:name}'
```

`setup` generates the pinned preview AKS SDK and restores locked dependencies.
Keep the Azure CLI and Pulumi on the same reviewed identity.

The lab's kube-proxy replacement requires this subscription feature:

```sh
az feature register --subscription "$SUBSCRIPTION" \
  --namespace Microsoft.ContainerService --name KubeProxyConfigurationPreview
az feature show --subscription "$SUBSCRIPTION" \
  --namespace Microsoft.ContainerService --name KubeProxyConfigurationPreview \
  --query properties.state -o tsv
```

Wait for `Registered`, then register the providers:

```sh
for provider in Microsoft.ContainerService Microsoft.Compute Microsoft.KeyVault \
  Microsoft.Network Microsoft.ManagedIdentity Microsoft.Storage; do
  az provider register --subscription "$SUBSCRIPTION" --namespace "$provider" --wait
done
```

Optional monitoring also needs `Microsoft.OperationalInsights`,
`Microsoft.Insights` and `Microsoft.SecurityInsights`; an owned engine registry
needs `Microsoft.ContainerRegistry`.

## 2. Configure a new stack

**Already have a deployment?** Restore its original backend state,
`infra/Pulumi.dev.yaml` and secrets-provider access. Select that stack; never
initialise replacement state against existing resources.

For a **new lab only**:

```sh
mise exec -- pulumi login --local
test -e infra/Pulumi.dev.yaml || cp infra/Pulumi.dev.yaml.example infra/Pulumi.dev.yaml
mise exec -- pulumi -C infra stack ls
# Only if dev does not exist in this backend:
mise exec -- pulumi -C infra stack init dev
```

Edit `infra/Pulumi.dev.yaml`: set the verified subscription/tenant IDs, name,
region, supported Kubernetes version, VM sizes and inspected domains.
Restrict API access to your public IP/range rather than the example's `0.0.0.0/0`.
Pin a profile version for repeatability. Leave paid monitoring, Dedicated Hosts,
sandbox controls and credential injection disabled unless deliberately needed.

Keep the backend, passphrase and ignored `.local/pki/` safely until teardown.
Never commit real stack files, state, keys or kubeconfigs.

The example sets `straightjacket:name: straightjacket`, so the AKS cluster is
named `straightjacket`, without a `-dev` suffix. The Pulumi stack is still `dev`;
its name does not determine the Azure cluster name. Changing this setting on an
existing lab can replace the cluster and other named resources; review the
preview and approve replacements separately rather than treating it as a rename.

## 3. Preview and deploy

```sh
mise exec -- pulumi -C infra preview --stack dev --config-file Pulumi.dev.yaml
mise exec -- pulumi -C infra up --stack dev --config-file Pulumi.dev.yaml
```

Review changes and approve interactively. `--config-file` is relative to `infra/`.
Allow roughly 30 minutes for Azure, Helm and runtime bootstrap.
The deployment includes PKI and platform add-ons, **not application workloads**.
Read [sandbox boundaries](workload-sandbox.md) and [certificate trust](pki-csi.md)
before changing security settings.

## 4. Connect and verify

Import credentials into a dedicated private file, not your default kubeconfig:

```sh
mise trust runtime-telemetry/mise.live.toml
mise run telemetry-tools
RG="$(mise exec -- pulumi -C infra stack output resource_group_name --stack dev)"
CLUSTER="$(mise exec -- pulumi -C infra stack output cluster_name --stack dev)"
umask 077
mkdir -p .local/contexts
chmod 700 .local/contexts
export LAB_KUBECONFIG="$PWD/.local/contexts/lab-dev.kubeconfig"
export LAB_CONTEXT=straightjacket-lab
az aks get-credentials --subscription "$SUBSCRIPTION" \
  --resource-group "$RG" --name "$CLUSTER" \
  --file "$LAB_KUBECONFIG" --context "$LAB_CONTEXT"
chmod 600 "$LAB_KUBECONFIG"
mise -C runtime-telemetry -E live exec -- kubectl \
  --kubeconfig "$LAB_KUBECONFIG" --context "$LAB_CONTEXT" get nodes
```

Check Cilium/Tetragon, Kyverno, the gVisor installer and certificate-cache readiness.
Then use a disposable owned namespace to verify admitted gVisor execution,
rejected alternate runtimes, allowed inspected HTTPS and denied egress. Never
disable policy or TLS verification to make a probe pass. Readiness alone is not
proof of enforcement; see [verification boundaries](workload-sandbox.md#verification).

Continue with [the CLI and local apps](usage.md).

## Optional processing and collectors

The engine has [separate infrastructure](https://github.com/akingscote/straightjacket/blob/main/correlation-engine/infra/README.md),
state, environments and [service deployment steps](https://github.com/akingscote/straightjacket/blob/main/correlation-engine/E2E.md).
Infrastructure creation does not install its services.
Collectors also start explicitly; see [telemetry](telemetry.md).
There is no unattended command that deploys every optional capability.

## Costs and cleanup

AKS Free covers the control plane, **not VMs, disks, networking or storage**.
Monitoring and Dedicated Hosts add charges. Stopping AKS retains storage and
other billable resources; destroying it is a separate action.

After confirming the intended stack and data loss:

```sh
mise exec -- pulumi -C infra destroy --stack dev --config-file Pulumi.dev.yaml
# Only if you also deployed the independent engine:
mise exec -- pulumi -C correlation-engine/infra destroy \
  --stack dev --config-file Pulumi.dev.yaml
```

Verify managed resources and node resource groups are gone. Preserve local PKI,
stack configuration, backend state and companion data. Engine storage can be
retained and requires separate cleanup approval. Key Vault purge protection
retains soft-deleted vaults; subscription registrations remain.
See [operations](operations.md) for stop/start and recovery.

## Reproducibility and agent independence

Keep the source revision, lockfiles, stack settings/state, exact profile versions
and engine image digests. Provisioning is repeatable, not a byte-identical cloud
build: Azure IDs, IPs, credentials and certificates change. Discover new cluster
identities rather than reusing old ones. Preview and offline tests do not establish
live capacity, enforcement or ingestion.
