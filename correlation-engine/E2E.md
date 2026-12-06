# Separate-cluster end-to-end walkthrough

The default topology is **two independent AKS clusters**:

- The existing lab keeps its system/workload pools, controllers and source APIs.
- This directory owns the processing cluster, services, operator APIs and state.
- A host-side bridge is one of many source consumers. Only the optional control
  adapter receives a narrowly scoped **workload-cluster** credential.

The processing cluster authenticates its own ingestion/operator clients.
Reviewing retained incidents does not require the workload cluster to be up.
No companion process is required, and no privileged node helper gets a public
listener. The engine is not an inline dependency of workload execution.

No AI agent is required: the commands below build, provision, bootstrap, render,
apply and verify the release. They require explicit operator configuration,
Azure/registry credentials and deployment approval. See
[reproducibility limits](../docs/deployment.md#reproducibility-and-agent-independence);
this is not a single unattended installer.

**Source/build checks are not live E2E verification.** Do not deploy, raise
quota, create a registry, change admission or enable control without approval.

## 1. Build the independent project

From the repository root:

```sh
mise run engine-setup
mise run engine-tools
mise -C correlation-engine install java maven
mise run engine-check
mise run engine-build
```

Engine dependencies, lockfile, tool pins, sources, tests, Java job and
deployment assets all live in `correlation-engine/`. Shared telemetry SDKs and
controller capabilities stay with their existing owners.

Checks use real disposable PostgreSQL and Flink operator/checkpoint harnesses,
not a Python substitute detector. The engine no longer ships a browser page.

The Python wheel/source archive and shaded Java jar are build artifacts, not
published images. If local Docker is available:

```sh
docker build -f correlation-engine/Dockerfile -t YOUR_REGISTRY/engine:0.1.0 .
docker build -t YOUR_REGISTRY/detector:0.1.0 correlation-engine/flink
# After authenticating Docker to the reviewed registry:
docker push YOUR_REGISTRY/engine:0.1.0
docker push YOUR_REGISTRY/detector:0.1.0
```

If WSL Docker integration is unavailable, an explicitly approved build in your
own registry is an alternative. ACR builds upload source and incur charges:

```sh
: "${SUBSCRIPTION:?Select the owned subscription}"
: "${REGISTRY:?Select the owned registry}"
mise -C correlation-engine exec -- az acr build \
  --subscription "$SUBSCRIPTION" --registry "$REGISTRY" \
  --image engine:0.1.0 --file "$PWD/correlation-engine/Dockerfile" "$PWD"
mise -C correlation-engine exec -- az acr build \
  --subscription "$SUBSCRIPTION" --registry "$REGISTRY" \
  --image detector:0.1.0 --file "$PWD/correlation-engine/flink/Dockerfile" \
  "$PWD/correlation-engine/flink"
```

Inspect the context first. `.dockerignore` excludes private data, stack YAML,
credentials and virtualenvs. Resolve operator-built image digests afterward;
release inputs require `REGISTRY/IMAGE@sha256:DIGEST`. Never use an unrelated
registry or assume kubelet pull permission exists.

For ACR, authenticate with `az acr login --subscription "$SUBSCRIPTION" --name
"$REGISTRY"` and obtain each digest with `az acr repository show --subscription
"$SUBSCRIPTION" --name "$REGISTRY" --image engine:0.1.0 --query digest -o tsv`
(repeat for `detector:0.1.0`). `REGISTRY` is the ACR resource name;
`YOUR_REGISTRY` above is its full login server. Set `ENGINE_IMAGE` and
`FLINK_IMAGE` to their full `login-server/repository@sha256:...` references.

## 2. Provision processing independently, after review

Follow [the independent infrastructure guide](infra/README.md). Its Pulumi
project/stack/backend are separate from the lab; never initialize replacement
state against an existing cluster or point it at the lab's resource names.
Keep real configuration, backend state, PKI and local data out of source.

A dev deployment explicitly selecting `system_nodes: 1` starts with **1 fixed
system node + 1 processing node**, with processing autoscaling **1-2**. The lab's
separate system/workload sizing uses **1 system + 1 workload node** and workload
autoscaling **1-2**: **four baseline VMs across the two clusters**.
Both reusable system-count defaults remain two. Validate the single-system-node
topology with Azure before applying; it deliberately accepts platform-controller
outages during system-node failure, restart or upgrade. Maxima and each pool's
upgrade surge must be budgeted separately. VM sizes, availability, vCPU-family
and regional quotas, disks, networking and registry costs require review.

Do not resize the existing lab or silently share its system capacity.
Review the independent preview before applying anything. Source implementation
does not establish sufficient capacity, live enforcement or stateful recovery.

## 3. Establish two explicit identities

Use distinct, explicitly selected contexts and private kubeconfigs where
required. Append the corresponding `--kubeconfig` to commands when using a
private context; never overwrite the terminal's default kubeconfig/context.

```sh
: "${WORKLOAD_CONTEXT:?Select the workload cluster explicitly}"
: "${ENGINE_CONTEXT:?Select the independent processing cluster explicitly}"
WORKLOAD_UID="$(mise -C correlation-engine exec -- kubectl --context "$WORKLOAD_CONTEXT" \
  get namespace kube-system -o jsonpath='{.metadata.uid}')"
ENGINE_UID="$(mise -C correlation-engine exec -- kubectl --context "$ENGINE_CONTEXT" \
  get namespace kube-system -o jsonpath='{.metadata.uid}')"
```

Copy `deploy/config.example.json` to an ignored local location such as
`.local/engine-config.json`. Replace `cluster_uid` and each producer's
`cluster_uid` with **WORKLOAD_UID**, and `engine_cluster_uid` with **ENGINE_UID**.
Keep `placement: standalone`, `control_enabled: false`, and `targets: []`.

Replace the documentation-only `engine_api_cidrs` with the independently
verified API service/endpoint addresses exported by the infrastructure or
observed from the engine cluster's `default/kubernetes` Service and Endpoints.
Use exact `/32` or `/128` peers, including the post-DNAT endpoint addresses
required by the chosen CNI. No broad Internet HTTPS allowance is accepted.
`target_api_cidrs` remains empty until live control is separately approved.

## 4. Bootstrap and deploy the private engine release

After approval, create engine credentials/TLS once:

```sh
mise exec -- uv run --project correlation-engine --locked \
  python -m straightjacket_engine.deployment bootstrap-secrets \
  --engine-context "$ENGINE_CONTEXT" --engine-cluster-uid "$ENGINE_UID" \
  --confirm-create
```

This is create-only: random credentials and TLS leaves go directly to the
engine cluster's Secrets without displaying their contents. The disposable CA
signing key is never uploaded. Existing objects or partial failure stop the
operation; it never resets old credentials/storage. Inspect partial creation
before a separately reviewed repair. Dev leaves expire after 14 days; renewal
is explicit, not an implicit rotation loop.

```sh
mise exec -- uv run --project correlation-engine --locked \
  python -m straightjacket_engine.deployment render \
  --engine-image "$ENGINE_IMAGE" --flink-image "$FLINK_IMAGE" \
  --config .local/engine-config.json > .local/engine-release.yaml
mise -C correlation-engine exec -- kubectl --context "$ENGINE_CONTEXT" \
  apply --dry-run=server -f .local/engine-release.yaml
# Only after reviewing namespaces, RBAC, network policy and persistent storage:
mise -C correlation-engine exec -- kubectl --context "$ENGINE_CONTEXT" \
  apply -f .local/engine-release.yaml
```

No public ingress/LoadBalancer is introduced. Data-only mode deploys no control
adapter and grants no operation-create permission in the processing cluster.
The initializer creates PostgreSQL schema/roles, Kafka topics/ACLs and
ClickHouse tables; workers can initially wait/restart until it completes.

```sh
mise -C correlation-engine exec -- kubectl --context "$ENGINE_CONTEXT" \
  -n straightjacket-processing get pods,pvc,jobs
# Use the engine-initialize-<revision> Job name from this rendered release:
mise -C correlation-engine exec -- kubectl --context "$ENGINE_CONTEXT" \
  -n straightjacket-processing wait --for=condition=complete \
  job/engine-initialize-RENDERED_REVISION --timeout=300s
mise -C correlation-engine exec -- kubectl --context "$ENGINE_CONTEXT" \
  -n straightjacket-processing rollout status deployment/engine-ingress --timeout=180s
mise -C correlation-engine exec -- kubectl --context "$ENGINE_CONTEXT" \
  -n straightjacket-processing rollout status deployment/engine-operator --timeout=180s
```

Inspect individual failing Pods/jobs. Do not expose Secrets, dump environments
or weaken TLS/admission/network rules to make readiness pass. Readiness alone
does not prove transport, detection or successful recovery.
Initializer names include a Pod-template revision: an image upgrade runs the
idempotent schema/grant setup again without replacing immutable completed Jobs.
Existing credentials and data are preserved.

Shared evidence/checkpoint PVCs use the owned `engine-private-files` StorageClass:
SMB mounts map to UID/GID 10001 with private file/directory modes. Evidence uses
an application-owned `objects/` subdirectory, not the volume mount root. Retain
data when adopting older PVCs: preserve their class with `--shared-storage-class`,
review ownership-checked PV mount options and remount only owned engine Pods;
never delete/recreate claims as a permission workaround. The owned class uses
Retain, so storage cleanup is an explicit reviewed operation.

## 5. Exercise real processing without workload authority

Copy only the engine's public CA:

```sh
mise -C correlation-engine exec -- kubectl --context "$ENGINE_CONTEXT" \
  -n straightjacket-processing get configmap engine-ca \
  -o jsonpath='{.data.ca\.crt}' > .local/engine-ca.crt
```

In separate terminals:

```sh
mise -C correlation-engine exec -- kubectl --context "$ENGINE_CONTEXT" \
  -n straightjacket-processing port-forward --address 127.0.0.1 service/engine-ingress 18443:8443
mise -C correlation-engine exec -- kubectl --context "$ENGINE_CONTEXT" \
  -n straightjacket-processing port-forward --address 127.0.0.1 service/engine-operator 18444:8443
```

Other local OS users can reach these ports; authentication remains mandatory.
Do not expose them on `0.0.0.0`, disable TLS, or change node OS trust.

```sh
mise run engine-e2e -- --engine-context "$ENGINE_CONTEXT" \
  --engine-cluster-uid "$ENGINE_UID" --workload-cluster-uid "$WORKLOAD_UID" \
  --ingress https://127.0.0.1:18443 --operator https://127.0.0.1:18444 \
  --ca .local/engine-ca.crt
```

This submits five synthetic replay-only denials and retries each batch, then
requires a result from **real Kafka → Flink → coordinator → judge and
ClickHouse**: one incident, exactly five evidence IDs, uncertain assessment,
acknowledged projections and no hold/action. No connection to the workload
cluster is needed for this replay test. Failure/timeout is not converted into
a pass; bounded fixture evidence remains for diagnosis.

The operator service at `https://127.0.0.1:18444` is API-only: `/` and frontend
asset paths return 404 on both HTTP services sharing the API factory.
An authorized client can issue a short-lived `engine-reader` or `engine-operator`
token in the **engine cluster**, audience `straightjacket-engine`.
Authenticated `/v1/telemetry` distinguishes accepted versus projected source
records; `/v1/status` reports backlog and control state. Acknowledgement changes
revision without a lifecycle operation; evidence reads remain audited.
Grafana is separate, with its own generated administrative login and read-only
datasource. Six [provisioned dashboards](GRAFANA.md) cover system overview,
telemetry delivery, collection coverage, detection/review, network destinations
and node resources; System overview
is the home page. They query aggregate PostgreSQL views backed by a private
transactional metric index, not raw events, identities or case payloads.
Recorded telemetry and test replays remain separate. The default seven-day window
shows retained runs without claiming that collection is currently active.
TLS uses `verify-full` and the mounted public CA. Node resources comes from its
own explicit sampler or labelled one-time snapshots, not the event-count stream.
For older installations, datasource provisioning is still create-only. Update
only the existing datasource's `tlsConfigurationMethod: file-path` and
`sslRootCertFile: /ca/ca.crt`, preserving its password, then reload Grafana.
Do not rerun credential bootstrap as an upgrade or repair.
Existing installations also need the additive dashboard schema migration and
file-provisioning mounts described in [the dashboard guide](GRAFANA.md); do not
apply an unrelated full release or replace existing credentials/storage.

### Processing UI access

The [separate processing companion](../companions/processing/README.md) on localhost:8001 owns
**Signals**, **Open Grafana** and **Open Flink**. Its fixed engine-only configuration
is independent of the workload companion's cluster selection. Confirm local
access to open a temporary, fixed tunnel. After identity/readiness checks
the dashboard opens in a new tab, with an Open-link fallback for blocked popups.
Flink additionally requires acknowledgement of its unauthenticated job controls.
The tunnels close after 30 minutes, leaving Signals or disconnecting; using a
dashboard's separate tab keeps its tunnel open. Grafana still requires browser
trust of the public engine CA, available under its certificate help.
No administrative credentials or service configuration are changed.

For manual access instead, use these fixed local ports:

| UI | Local URL | Access |
| --- | --- | --- |
| Grafana | `https://127.0.0.1:18445` | Engine CA trust; login unless anonymous Viewer access is explicitly enabled |
| Flink | `http://127.0.0.1:18446` | Private administrative interface; no built-in login |

Use the previously verified **engine** context, not the companion's selected
workload cluster. In separate terminals, after explicitly setting
`ENGINE_CONTEXT` and the absolute `ENGINE_KUBECONFIG` path:

```sh
mise -C correlation-engine exec -- kubectl \
  --context "${ENGINE_CONTEXT:?Select the verified engine context}" \
  --kubeconfig "${ENGINE_KUBECONFIG:?Select its private kubeconfig}" \
  -n straightjacket-processing port-forward --address 127.0.0.1 \
  service/grafana 18445:3000
```

Only open the Flink tunnel after accepting that **other local OS users can
reach it**, and that its UI/REST API can cancel or modify processing jobs.
It is not a read-only dashboard. Never bind it to a public address:

```sh
mise -C correlation-engine exec -- kubectl \
  --context "${ENGINE_CONTEXT:?Select the verified engine context}" \
  --kubeconfig "${ENGINE_KUBECONFIG:?Select its private kubeconfig}" \
  -n straightjacket-processing port-forward --address 127.0.0.1 \
  service/flink-rest 18446:8081
```

To remove Grafana's sign-in requirement for this private dev deployment, render
with `--grafana-anonymous`, review the diff and apply only its Grafana StatefulSet.
This opts into unauthenticated **Viewer** access in `Main Org.`; it does not grant
Editor/Admin, change the aggregate-only datasource grants or disable HTTPS. Retain
the flag on subsequent renders. Any local OS user able to reach the tunnel can
then view Grafana's operational data. Operator API authentication is unchanged.
Administrative Grafana login remains available with the existing credentials;
no credentials or saved dashboards are reset. Open Grafana's root URL above,
not a previously bookmarked `/login` page.

Flink shows jobs, tasks, checkpoints and backpressure. Stop its tunnel when
finished. Grafana's existing login is in `engine-credentials-grafana`, keys
`GF_SECURITY_ADMIN_USER` and `GF_SECURITY_ADMIN_PASSWORD`; retrieve only those
keys through your authorized Kubernetes client and keep them out of companion
notes, source and logs. Do not rotate credentials merely to open the UI.
Apache Kafka has no bundled web UI.
[Kafbat UI](https://github.com/kafbat/kafka-ui) is an Apache-2.0 option, but is
**not installed**; any addition needs separately scoped Kafka credentials,
TLS, authentication and explicit raw-message-access review.

## 6. Connect the independent source broker

Follow [the existing source-controller guide](../docs/network-telemetry.md).
The broker runs on a trusted host outside either cluster and retains collection
ownership, even with no engine subscriber. Start only reviewed sources:

```sh
mise run network-telemetry -- serve --context "$WORKLOAD_CONTEXT" \
  --sources network dns \
  --acknowledge-sensitive-collection --acknowledge-loopback
```

This minimal setup collects network/DNS metadata only. Packet collection is a
separate sensitive source; HTTP adds real routing operations and needs its
separate acknowledgement. The bridge must select only enabled broker sources:
its backwards-compatible default subscribes to all four and fails visibly if
any selected source is disabled.
Record the printed workload UID, broker ID and private socket. Add a live
producer to the engine config with those exact identities and actor
`system:serviceaccount:straightjacket-processing:engine-bridge` (issued by
the **engine** cluster). Keep control disabled. Review/re-render/apply and
restart only affected engine services; configuration loads at startup.

```sh
mise run engine -- bridge --context "$WORKLOAD_CONTEXT" --cluster-uid "$WORKLOAD_UID" \
  --sources network dns \
  --engine-context "$ENGINE_CONTEXT" --engine-cluster-uid "$ENGINE_UID" \
  --broker-id "$BROKER_ID" --socket "$BROKER_SOCKET" \
  --state .data/engine-bridge --producer "$PRODUCER_ID" \
  --url https://127.0.0.1:18443 --ca .local/engine-ca.crt
```

Use newly owned gVisor toolbox Pods in a unique workload-cluster namespace,
not the operator's existing workloads. Produce five bounded, genuinely denied
connections from the client Pod to a peer Pod IP/denied TCP port. Confirm
Hubble `DROPPED` records with the **client Pod UID**; timeout alone is not proof.
Verify an observe-only incident. Keep the companion subscribed too:
stopping/restarting this bridge must not stop collection or other consumers,
and must use its saved cursor or expose a real replay gap.

### First live streaming milestone: observe only

Keep `control_enabled: false` and `targets: []` in the engine configuration.
Use a unique owned test namespace and an actual operator-built Ubuntu image:
`deploy/milestone/Dockerfile` consumes only that Dockerfile and
`src/straightjacket_engine/traffic.py` copied to its build context. Deploy by
resolved digest with gVisor, restricted non-root execution, public/lab CA trust,
a writable bounded `/tmp` and an active deadline. No `pip` or package installs
occur inside the workload.

### Repeatable bounded run

The independent runner coordinates setup, collection, traffic, drain, verification
and owned cleanup. It is a CLI consumer of the core interfaces, not an execution
endpoint in either companion.

Copy `deploy/milestone/run.example.json` to an ignored local configuration. Supply
both explicit contexts, isolated kubeconfigs and cluster UIDs; the already-built
Ubuntu digest; and the existing canonical engine config/release paths. The
default traffic duration is 120 seconds, capped at 840. Use a short **new** private
state directory for each run; never reuse an old Pod-scoped journal.

```sh
# Read the exact scope first; this performs no cloud writes.
mise run engine-milestone -- --config correlation-engine/.data/milestone.json \
  --state .local/milestone-my-review
# Only after approving that plan:
mise run engine-milestone -- --config correlation-engine/.data/milestone.json \
  --state .local/milestone-my-review --confirm
```

The runner refuses an otherwise active gVisor workload lab. It creates a unique
restricted namespace and two owned Ubuntu Pods, preserves clusterwide DNS, and
adds only their exact peer/DNS rules. It appends two live producer enrollments
to the existing canonical/deployed engine config and reloads **only engine-ingress**.
Before any live writes it verifies all required Calico/Tigera controllers and
compares the API-only egress policy with the actual authenticated Kubernetes
service and ready endpoint addresses. A stale `/32` after AKS restart is a blocker,
not a reason to allow broad egress. Inspect the saved
`engine-network-readiness.json`, reconcile the exact current addresses in both
the existing private config/release and the fixed API-only NetworkPolicy, and
verify token-reviewed engine reads before retrying.
Controller readiness is checked again before the final delivery result; actual
network enforcement requires a separately owned deny/allow/deny traffic check.
Historical enrollments and data remain available for journal recovery.
It does not initialize databases, bootstrap Secrets, update images, resize pools
or enable workload control.

If the lab kubelet lacks pull access to the already-built image, optional
`pull_access` contains only `registry_id` and `workload_resource_id` ARM IDs.
The runner verifies the AKS API hostname and registry/image match, derives that
cluster's actual kubelet identity, and creates only an exact-registry `AcrPull`
assignment when missing. Only its newly created assignment is removed afterward;
existing grants are preserved. Omit this option when pull access already exists.

Watch **Logs and events → Read counts** in the processing companion while the
runner prints source progress. It temporarily sets diagnostics to Info only for
the owned client sandbox and restores Warning before releasing its membership.
Capture has a hard 900-second bound, but warmup is not counted as traffic time.
The runner waits for the application's actual final record to be durably received
before requesting a normal native-consumer stop and drain. A slow warmup that
leaves insufficient time for the requested traffic duration fails before the
trigger; use a shorter duration rather than cutting collection off mid-workload.
Native/network journals and evidence are retained. The final `result.json`
requires all eight actual payload types, accepted/projected agreement, verified
public-CA TLS interception, real forwarded/dropped peer flows, reconstructed
HTTP exchanges, no reported nonzero loss counters, a continuing Flink checkpoint,
zero workload actions and completed owned cleanup. Startup/reconnection
uncertainties remain visible; this is not a guaranteed-lossless or scale claim.

A missing `result.json` is **not success**. Retain the run directory and inspect
the exception, `enrollments.json`, `native-targets.json`, journals and cleanup
records. The existing native bridge's `--drain-only` mode can deliver an old
journal without reopening an expired Pod. Never reset data or reuse its identity
for replacement Pods. Unexpected Pods or sandbox operations/holds block namespace
deletion for review.

### Manual source orchestration

The fixed client waits up to ten minutes for `/tmp/start` before generating traffic.
Prepare the orchestration before creating the Pods, and start all consumers,
confirm their exact-Pod attachments, and trigger traffic in one coordinated run.
Do not let independent consumer timers expire while manually preparing commands.
For at most
840 seconds inside the 900-second collection window it shuffles HTTPS/HTTP requests
to **akingscote.co.uk only**, allowed
peer TCP/8080 connections and random high-port probes against the exact owned
RFC1918 peer IP. Redirects are not followed. Each attempt emits a unique request
ID and measured outcome to stdout; a timeout is never labelled a proven denial.
The fixed `python -m straightjacket_engine.milestone` renderer emits only an owned
namespace, restricted Pods and two namespace-local Kubernetes NetworkPolicies,
enforced by Cilium, permitting this exact labelled client/peer pair on TCP/8080.
Those peer rules add no external peer, HTTP/80 or HTTPS/443 allowance.
An additional owned **namespaced** Cilium policy permits only the selected
client's `akingscote.co.uk` lookup through the existing CoreDNS route.
`ndots: 1` avoids unrelated search-suffix queries. The clusterwide DNS policy is
unchanged. The HTTP observer accepts this extra policy only when its selectors
are capture-label independent and its exact names are already inspected HTTPS
origins; wildcard DNS, extra ports/routes and capture-label selectors fail review.
The observer does not create or broaden that DNS policy itself.
Keep all other default-deny policies. An existing reviewed HTTP/80 extension is
preserved when present, but the full-body observer follows the HTTPS listener,
not every plaintext HTTP exchange.

Enroll a separate native producer with a new stable journal ID as `broker_id`.
Use an ignored private JSON target file containing
`[{"namespace":"OWNED_NAMESPACE","pod":"CLIENT","pod_uid":"EXACT_UID"}]`.
After reviewing source collection and engine configuration:

```sh
mise run engine -- native-bridge \
  --context "$WORKLOAD_CONTEXT" --kubeconfig "$WORKLOAD_KUBECONFIG" \
  --cluster-uid "$WORKLOAD_UID" \
  --engine-context "$ENGINE_CONTEXT" --engine-kubeconfig "$ENGINE_KUBECONFIG" \
  --engine-cluster-uid "$ENGINE_UID" \
  --broker-id "$NATIVE_JOURNAL_ID" --producer "$NATIVE_PRODUCER_ID" \
  --state .local/native-bridge --targets .local/native-targets.json \
  --url https://127.0.0.1:18443 --ca .local/engine-ca.crt --duration 900
```

This consumer subscribes to both guest syscalls and native Sentry diagnostics,
follows every current owned Tetragon exporter and the enrolled Pod's application
containers, and releases only its own SDK memberships on bounded completion.
It does not set runtime verbosity; any diagnostic-level change is a separately
explicit SDK control. It never substitutes application stdout for Sentry logs.
Start the independent network broker and network bridge too. Confirm attachments
before explicitly creating the client trigger file through the selected context.
Keep the operator's loopback transport supervised and identity-checked during a
long run. The pinned kubectl 1.36 supports `KUBECTL_PORT_FORWARD_WEBSOCKETS=false`
when its default carrier is unreliable; this does not disable Kubernetes or
engine TLS verification. Tunnel restart is bounded and retains the same cluster,
service and loopback address. Ingress transport retries reuse the exact pending
batch identity and stop after their finite budget.
After a failed/expired capture, use the same command with `--drain-only` to
deliver its existing journal without reopening the old Pod. A replacement Pod
needs a new exact enrollment, not an edited journal scope or cursor reset.

Do not claim the milestone from source readiness alone. Match request IDs to
real inspected HTTPS records, confirm peer allowed/drop verdicts with Hubble,
and verify native syscalls, actual Sentry diagnostic records, node Tetragon
events and application attempts in durable engine evidence and query receipts.
Poll authenticated `/v1/telemetry` while traffic is running, retaining counts,
acceptance/projection latency and each loss category. Acceptance is not query
projection; neither proves zero upstream loss. Check the real Flink job and
checkpoints, with no lifecycle action or automatic release.
Verify the observed TLS leaf directly against the **public** lab root and keep
hostname/chain verification enabled. Never read or copy proxy/signing keys.
Check the restored Flink job and completed checkpoints, not Pod readiness alone.
Retain the original serialized `Observation` identity/POJO layout on compatible
Flink upgrades; never clear HA/checkpoint state to bypass a recovery failure.

Stop traffic/consumers after the approved 15-minute window. Stop the network
service gracefully and verify its owned routes/helpers were removed before
deleting only the owned test namespace. Preserve private journals and engine
evidence; do not reset existing data or credentials. Cluster shutdown is separate.
Allow final source health/stop records to drain through the still-open private
broker before closing its socket. Inspect source-specific loss counters and
timestamp-replay gaps separately from downstream viewer/delivery backlog.

## 7. Separately approve cross-cluster control

Upgrade/enable the lab's optional sandbox controller through the lab's own
reviewed Pulumi preview if necessary. Verify protocol-1 CRDs, a homogeneous
ready rollout and fresh known ownership for the exact test Pod.
See [the controller protocol](../docs/sandbox-controller.md#controller-owned-pause-holds-protocol-1).

Add the exact target namespace/name/UID to the engine config, set
`control_actor: system:serviceaccount:straightjacket-consumers:correlation-engine`,
and review exact `target_api_cidrs` for the workload API. Use a new dedicated
ordinary restricted consumer namespace/account, not a platform identity.

```sh
mise exec -- uv run --project correlation-engine --locked \
  python -m straightjacket_engine.access render \
  --config .local/engine-config.json > .local/engine-consumer-access.yaml
mise -C correlation-engine exec -- kubectl --context "$WORKLOAD_CONTEXT" \
  apply --dry-run=server -f .local/engine-consumer-access.yaml
# Only after reviewing this exact consumer and target scope:
mise -C correlation-engine exec -- kubectl --context "$WORKLOAD_CONTEXT" \
  apply -f .local/engine-consumer-access.yaml
```

Registration creates no workload Pod/node pool, grants no Secret or ledger write,
and adds an exact Pod-UID admission restriction for that consumer. Core
controllers remain generic: other authorized consumers have separate identities,
decisions and holds.

```sh
mise exec -- uv run --project correlation-engine --locked \
  python -m straightjacket_engine.access bind-target \
  --workload-context "$WORKLOAD_CONTEXT" --workload-cluster-uid "$WORKLOAD_UID" \
  --engine-context "$ENGINE_CONTEXT" --engine-cluster-uid "$ENGINE_UID" \
  --confirm-write
```

This validates both clusters, issues a scoped target credential and writes it
directly to an engine-cluster Secret without printing it or copying admin
kubeconfigs. Only the control adapter mounts it. The credential is short-lived;
explicitly renew with the same command plus `--rotate` before expiry.
Rotation checks ownership/resourceVersion and preserves existing credentials
on failure. Expiry/outage never resumes a held sandbox.

Now explicitly set `control_enabled: true`, re-render/dry-run/apply the engine
release and restart affected services. The target credential is never reused
for ingestion, operator login, Flink, judge or queries.

## 8. Required live outcomes and cleanup

Do not call E2E complete until these are observed:

- Real denials produce a finding; an enrolled pause is claimed only after
  fresh native confirmation. The deterministic judge stays uncertain.
- Two incidents/consumers and a manual hold coexist. Explicitly releasing one
  hold leaves all others paused; legacy/stale/wrong-owner requests fail.
- Replaced Pod UIDs and unknown ownership never inherit control authority.
- A target-cluster outage leaves the engine UI/evidence accessible and reports
  control as unavailable. No success-shaped fallback or inverse action occurs.
- Duplicate ingress, broker gaps, outbox/Kafka failures and storage exhaustion
  retain identities or expose loss/refusal; they never fabricate completeness.
- An owned engine JobManager restart restores retained HA/checkpoint state;
  no empty-state restart is presented as recovery.
- Independently reviewed node scale-out/scale-in respects approved bounds,
  persistent volumes, state and holds. CPU usage alone does not grow node pools.

Clean up owned test namespaces in a `finally` path only after all their holds
have been explicitly released and exact runtime state is known running.
Active/unknown ledgers intentionally block namespace deletion. Never delete
ledgers, force resume or restart the operator's workloads to make a check pass.
Do not delete consumer identities or destroy the processing cluster while it
owns unresolved holds without a separately reviewed recovery plan.

## Optional co-location and future work

Co-location inside the lab is an **explicit alternative**, not the default.
It requires the lab's reviewed processing-pool/namespace safeguards, compatible
profile, `placement: colocated`, equal verified cluster UIDs and the local
coordinator identity. It never silently falls back from standalone mode.

This is a non-HA dev release with finite row/byte/queue budgets. Accepted history
and pending work are not silently pruned. Review retention/backup/restore before
longer runs; never reset databases as a test shortcut.

Foundry remains a future optional judge adapter. Provider identity, evidence
scope/consent, residency, licences, costs and failure semantics require separate
review; no hosted model call exists in this release.
