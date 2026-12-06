# Engine infrastructure

An independent Pulumi project for the optional processing cluster.
It has its own environment, lockfile, configuration and `file://./.state` backend.
It does not import the lab's components, state, PKI or generated SDK.

## What it provisions

- Separate resource group, network, identities and AKS cluster.
- Fixed tainted system pool and autoscaled processing pool. The explicit non-HA
  example starts 1+1; the reusable system default is two. Processing defaults
  to 1–2 and AKS owns its live count.
- Secure Boot/vTPM, disabled SSH, no node public IPs, one surge node per pool.
- Azure CNI Overlay/Calico, restricted processing namespace, native admission
  backstops, default deny and cluster DNS.
- Azure Disk/File CSI support, **not service PVCs or workloads**.

No engine services, provider Secrets, registration, workload-cluster permissions,
public service or paid monitoring are installed. Free AKS control plane does not
make compute/storage/networking free.

Exact platform exemptions include `calico-system` and `tigera-operator` alongside
the Kubernetes system namespaces. Preserve these so managed networking can
recover. Application Pods stay in `straightjacket-processing`, with approved
identity/placement and restricted execution. There is no arbitrary namespace or
toleration-based bypass.

## Configure and review capacity

Copy this directory's `Pulumi.dev.yaml.example` to ignored `Pulumi.dev.yaml`
only for a new approved deployment. Set:

| Setting | Required review |
| --- | --- |
| Subscription / tenant | Explicit verified IDs |
| `name` / `location` | Distinct `sj-engine-` prefix and supported region |
| `authorized_api_cidrs` | Operator public IPv4 `/24`–`/32`, not world-open |
| `system` / `processing` | VM size, quota-charged vCPUs, memory and quota family from current Azure SKU data |
| Node bounds | Fixed system count, independent user initial/min/max |
| Network ranges | Non-overlapping VNet/subnet/pod/service CIDRs |

Validate current regional/family/surge quota, Gen2/Trusted Launch support,
allocatable resources and full service requests. New system pools require at
least 4 vCPU/4 GiB; old deployments do not prove current support.

```text
initial vCPU = system_nodes * system.vcpus + initial_nodes * processing.vcpus
peak vCPU = (system_nodes + 1) * system.vcpus + (max_nodes + 1) * processing.vcpus
```

Include the lab and other subscription usage. Node scaling is not service HA.
Single-system-node failure interrupts controllers; single-instance stores need
verified recovery. Do not silently resize pools or assume spare lab capacity.

The AKS name is `data-processing-straightjacket-<suffix>`; other resources retain
the engine prefix. Changing an existing cluster name replaces it. Preserve
original state/configuration and review data migration rather than renaming live.

## Optional registry

Default: no registry or pull assignment.
`registry.create_basic: true` creates a separately billed Basic ACR with admin
passwords disabled and engine-kubelet AcrPull only.
Alternatively `registry.existing_resource_id` assigns pull on one exact reviewed
registry. Verify registry RBAC versus ABAC and network access. No image is built
or pushed by infrastructure.

## Environment and checks

Run from `correlation-engine/infra`, not another project's virtualenv:

```sh
mise exec -- uv sync --locked
mise exec -- uv run --locked ruff format --check src tests __main__.py
mise exec -- uv run --locked ruff check src tests __main__.py
mise exec -- uv run --locked mypy src __main__.py
mise exec -- uv run --locked pytest --basetemp=.test-work
```

Tests use mocks/local CEL evaluation, not Azure or personal credentials.

## State and deployment

For an existing deployment restore its original `.state`, stack settings and
secrets-provider access; never initialise replacement state.
For a **new** independently approved stack, from this directory:

```sh
PULUMI_BACKEND_URL="file://$PWD/.state" mise exec -- pulumi stack init dev
PULUMI_BACKEND_URL="file://$PWD/.state" mise exec -- pulumi preview \
  --stack dev --config-file Pulumi.dev.yaml
# After reviewing changes, capacity, recurring cost and approval:
PULUMI_BACKEND_URL="file://$PWD/.state" mise exec -- pulumi up \
  --stack dev --config-file Pulumi.dev.yaml
```

The project rejects backend overrides outside its `.state`. Never point it at
the lab backend or store passphrases in files. Infrastructure creation is not
service installation: continue with [E2E.md](../E2E.md).

## Release outputs and recovery

Use `engine_cluster_uid`, Azure identity/name/resource-group outputs,
`engine_api_server`, `engine_api_service_ip`, `engine_api_peer_cidrs` and
`engine_api_cidrs` to configure the release. API CIDRs are exact discovered
service/endpoint `/32`s, not proof of connectivity. Never replace them with a
broad Internet allowance.

Registry, namespace, processing-pool, capacity-budget and network outputs describe
this cluster only. Credentials are secret provider inputs, not exported files.
Target `cluster_uid`, API ranges and scoped control credentials come from separate
workload-cluster registration.

After stop/start, verify Calico/Tigera readiness and current API endpoints,
refresh the reviewed outputs and rerender exact egress if needed. Reachable engine
Pods alone do not prove policy enforcement. Preserve Secrets, PVCs and state;
do not rerun fresh credential bootstrap to recover.

The pinned stable Azure API does not require the lab's kube-proxy preview feature.
Check [AKS network-policy guidance](https://learn.microsoft.com/en-us/azure/aks/use-network-policies)
and current Microsoft schemas when upgrading.
