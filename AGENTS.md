# Working on Straightjacket

Straightjacket is an ephemeral AKS security lab, not a production platform.
Infrastructure is Python Pulumi, tools/tasks are managed by mise, and Python
dependencies are locked with uv. The companion is an independent localhost app.
Read `README.md`, then the relevant guides under `docs/` and `companions/workload/`.
For companion work, also follow `companions/workload/AGENTS.md` and its
`companions/workload/ARCHITECTURE.md` extension guide. Feature additions, changes and
removals anywhere in the repository must review and update affected companion
architecture views, descriptions, relationships and links in the same change.

## Code ownership and layout

- `infra/`: Pulumi project, thin entrypoint/exports, ignored real stack YAML,
  and sanitized configuration examples. Resource logic does not belong here.
- `src/straightjacket/config.py`: typed configuration, defaults and validation.
- `src/straightjacket/lab.py`: component composition and explicit dependencies.
- `src/straightjacket/components/`: capability-owned Azure/Kubernetes resources.
  Paid monitoring is isolated under `components/monitoring/`.
- `src/straightjacket/namespaces.py`: authoritative system-namespace exclusions
  and helpers for admission/network selectors.
- `src/straightjacket/runtime_installer.py`: privileged workload-node gVisor
  reconciliation, containerd configuration and runtime-readiness checks.
- `assets/`: canonical infrastructure manifests, chart values, Gateway CRDs,
  non-secret PKI configuration, monitoring queries and demonstration policies.
- `tests/`: offline configuration, Pulumi mock-graph and PKI/runtime tests.
- `companions/workload/`: workload companion source, browser assets/logos, tests,
  catalog, workload recipes, guides, dependencies and lockfile.
- `companions/processing/`: independent engine-only companion, with its own
  connection, private local data, environment, dependencies and tests.
- `correlation-engine/`: independent engine services, Java Flink job, private
  authenticated operator APIs, release renderer and separate-cluster AKS `infra/` project/state,
  alongside the companion rather than inside the lab. Use its own environments.
  Deterministic review never implies automatic release or live verification.
- `sdks/`: ignored generated AKS SDK; regenerate through mise, do not hand-edit.

Extend the component owning a feature. Add new components through `lab.py`, keep
external manifests/queries separate from resource wiring, and expose useful
non-secret outputs through `infra/__main__.py`. Preserve the original license
and bundled asset/logo attribution.

## Local commands

Run from the repository root unless indicated:

```sh
mise install
mise run setup              # Generates the pinned AKS SDK, then uv sync --locked
mise run fmt
mise run check              # Ruff format/lint, mypy, offline infrastructure tests

mise run companion-setup    # Separate companions/workload/.venv; no Pulumi setup needed
mise run companion          # http://127.0.0.1:8000; foreground, Ctrl+C to stop
mise run companion-check    # Ruff format/lint, mypy, non-browser tests
mise run companion-browser  # Temporary localhost server + Chromium workflow

mise run engine-setup        # Separate correlation-engine/.venv and lockfile
mise run engine-check        # Disposable PostgreSQL, lint and types
mise run engine-build        # Python package + pinned Java/Flink job; no cloud apply
```

For frontend edits, also run the existing formatter:

```sh
npx --no-install prettier@3.10.1 --check \
  companions/workload/src/straightjacket_companion/static/app.js \
  companions/workload/src/straightjacket_companion/static/index.html \
  companions/workload/src/straightjacket_companion/static/style.css
```

Use `--write` to format. If the formatter or Chromium is missing, install that
tool before retrying; Chromium setup is documented in `companions/workload/COMPANION.md`.
Keep each project's manifest and lockfile together when changing dependencies.
Never reuse the root virtualenv for the companion or vice versa.

Use focused existing tests while iterating. Infrastructure tests need CFSSL and
OpenSSL but no Azure login or live Pulumi backend. Browser/API tests must use
temporary databases and injected fake contexts, not personal kubeconfig names.
Static/mock checks do not prove live runtime or network enforcement.

## Infrastructure invariants

- Every namespace outside the **explicit platform-owned system list** is workload
  scope, including `default`, newly created names and `kube-` lookalikes. Neither
  prefixes nor user-controlled labels grant an exemption.
- `workload.namespace` is only the bootstrap namespace/CSI identity example.
  It does not define the security boundary. Do not force applications into it.
- All non-system Pods require gVisor on workload nodes, restricted Pod Security,
  and clusterwide default-deny networking. Do not introduce permissive fallback.
- Kyverno uses modern `policies.kyverno.io/v1` CEL mutation/validation.
  Legacy ClusterPolicy CRDs existing does not mean legacy execution is supported.
  Handle Pod, standard-controller and CronJob template paths explicitly.
- Keep native ValidatingAdmissionPolicy/Deny backstops: Kyverno can deregister
  webhooks when scaled to zero, so webhook failurePolicy alone is insufficient.
- Reject alternate runtimes, conflicting placement and direct Pod prebinding;
  allow unchanged nodeName on updates to already bound Pods.
- Namespace background reconciliation must explicitly exclude system namespaces
  in its targets, not only its trigger.
- RuntimeClass scheduling requires the protected gVisor-ready node label.
  The installer verifies the complete pinned archive/checksum and active CRI;
  do not replace the managed containerd config wholesale or restart it needlessly.
- Secure Boot/vTPM remain enabled on both pools. Dedicated Hosts and paid Azure
  monitoring are explicit opt-ins, disabled by default.
- Preserve fixed system capacity and workload autoscaler ownership of live count.
  Check real VM-family/regional/surge quota before changing sizes or scale limits.
  Do not silently resize pools or assume a one-system-node topology is supported.
- Egress permits exact configured DNS names and inspected HTTPS, not broad
  internet access. Do not weaken TLS verification to make tests pass.

See `docs/workload-sandbox.md` and `docs/pki-csi.md` before changing these paths.
AKS kube-proxy disablement uses a pinned generated preview SDK and subscription
feature registration. Re-check current Microsoft schemas when upgrading; change
SDK generation, imports, dependencies and lockfile consistently.
The Cilium release must depend on the resolved concrete Gateway CRD resources,
not only their lazy YAML ConfigGroup component. Otherwise teardown can delete
CRDs before Helm uninstalls its GatewayClass and the release can get stuck.
If a reviewed manual Helm uninstall removes a failed release, refresh only that
absent release in Pulumi before resuming destroy; do not discard unrelated state.

## PKI and private data

- Preserve ignored `.local/pki/`, real stack YAML, Pulumi backend state and
  `companions/workload/.data/companion.db`. Never reset them as a convenience.
- Root signing keys stay local and out of Key Vault, Pulumi inputs/outputs,
  source, logs and companion notes. Keep credentials/passphrases out of files.
- Proxy leaf/key material goes through Key Vault and CSI, not source or Pulumi
  resource inputs. The opt-in managed-inspection exception uses cert-manager
  platform-only TLS Secrets and Cilium SDS for short-lived leaves. Its intermediate
  uses a separate signing vault/CSI identity and system-node consumer; the root
  stays local. Never share signer access with the all-node proxy reader.
  ECDSA leaf profiles must not request RSA key-encipherment usage.
- `straightjacket-system/lab-root-ca` contains only the public `ca.crt`.
  `lab-proxy-tls` contains private proxy material and must not be copied as trust.
  `lab-origin-trust` contains the public upstream CA bundle, not lab signing keys.
- CSI needs real mount consumers to synchronize Secrets. The cache pod-template
  digest forces remounts when sync definitions change; rotation alone may only
  patch existing Secrets and fail to create newly added ones.
- Namespace trust ConfigMap copies require manual refresh after root replacement.
  Other namespaces need their own exact federation for CSI; never wildcard Azure
  identity subjects. Do not modify node OS trust stores.

## Companion boundaries

The dashboard is workload-function focused, with compact Networking, System,
Telemetry and Security panels. **Cilium, Tetragon and gVisor** have dedicated
navbar workspaces, not a core-product card row. Kyverno stays accessible through
Workload admission and the policy library. Profiles and Architecture have separate
navbar views; architecture includes labelled reference Pod-pair/egress SVGs,
not simulated deployed activity. Later user diagrams may extend them.
Manual platform inventory and research stay collapsed under Tools.
Product marks are bundled locally. Capture, forensics and unimplemented telemetry
controls must remain visibly unavailable, not simulate execution or collection.

mise is required at startup. `contexts.py` reads names only through the pinned
kubectl resolved by mise. Names are metadata, not proof of cluster health.
`live.py` owns explicit-context, identity-checked read-only watches, logs, flows
and node metrics. The app trusts the localhost user: no app passphrase, unlock
flow or offline/preview mode. `live_api.py` retains same-origin checks.
Browser tab IDs correlate cleanup, not authentication. Do not add auth middleware.
There is no general shell/command endpoint. The optional independent network
controllers expose a private broker outside the companion; the app is only a
consumer. Keep network-controller collection running independently of consumer
subscriptions; guest syscall capture retains its separate installed-policy,
subscription-driven lifetime.
Cache only Azure-discovered cluster metadata, retaining selection across hard
refreshes and app restarts. Expired/restarted snapshots are saved identities,
not healthy connections: revalidate the exact Azure resource before connecting
or importing credentials. Preserve cached entries for failed subscription reads,
but remove confirmed-absent entries from the picker without deleting local data.

`operations.py` permits only reviewed pinned-tool installation jobs, Azure AKS
discovery across enabled subscriptions, and user-credential imports.
`companions/workload/mise.live.toml` owns CLI versions; never accept package names, versions
or repositories outside its fixed allowlist. Installation is an explicit bounded
job, never an implicit side effect of a stream or discovery request.
Azure calls specify subscriptions without switching the account. Each imported
cluster has its own mode-0600 kubeconfig under mode-0700 `companions/workload/.data/live/`;
publish imports atomically and preserve existing credentials on failure.
Never overwrite the terminal's default kubeconfig/current context or return
credential contents to the browser. Preserve these ignored files during cleanup.

`commands.py` renders validated, shell-quoted, **copy-only** recipes. Every
generated kubectl/k9s command explicitly names its context. Unlinked/missing
contexts must fail visibly, never fall back to another/current cluster. Clear
stale recipes when selection/targets change; label writes and prerequisites.
The backend never executes recipe strings. Live adapters execute independently
validated argument vectors with process/time/output limits. Preserve bounded
history, visible loss/gap counters, cancellation, leases and shutdown cleanup.
Source changes clear stale commands and stop the previous source.
Hubble's ephemeral loopback Relay tunnel needs explicit acknowledgement: other
OS users can reach that port, just as they can reach the trusted-localhost app.
Viewer minimization always omits HTTP URLs/headers and Tetragon process arguments.

`redaction.py` implements a narrowly reviewed Cilium
ConfigMap override followed by a Cilium-agent rollout. Require a short-lived,
resource-version-checked plan and a modal acknowledging disruption; do not
describe an agent rollout as an AKS/node-VM restart. Show partial writes/failures.
This override does not edit Helm values/Pulumi source and may be replaced by later
reconciliation. Do not silently expand this into generic policy or node writes.
`policy_workbench.py` adds/replaces only owned, explicitly scoped Cilium bundles
after gVisor/restricted-namespace preflight and server-side dry-run. Preserve
expiry, Pod UID/resource-version checks and partial-write reporting. It does not
remove unrelated allows or read TLS Secret values; certificate/trust preparation
remains manual. Platform namespaces and uninspected external egress are rejected.

`monitoring.py` discovers Azure diagnostics, collection routes and Sentinel links;
it never enables billable collection. Distinguish Off, platform-only, runtime
pipeline configured and unknown; readiness/configuration does not prove ingestion.
`resources.js` browses Pods and container metadata without exposing environment
variables or raw Secret-bearing manifests. Keep `companions/workload/TODO.md` current for
the agreed network-policy, separate severity/detail, checkpoint and monitoring work.

Profiles and product YAML/notes are local snapshots. Policy templates, review
stages and tool links are shared; do not imply profile isolation for those.
Use additive SQLite migrations, retain local edits, and preserve optimistic
revision checks. Do not expose this unauthenticated loopback app publicly.

The default test image is a pinned Alpine toolbox with bash/curl/wget, not plain
Ubuntu. Its entrypoint is overridden to sleep; it explicitly uses gVisor,
restricted non-root execution and public CA trust. The optional Ubuntu Dockerfile
requires the operator's own build/registry. Do not claim it is a published image.
The independent `runtime-telemetry/` interfaces, SDK and CLI are the primary
telemetry streaming mechanism. Keep collection, protocol, shared sessions and
controls independent of the companion; it is only one downstream consumer
alongside other integrations, not a required broker or the owner of collection.
`guest.py` and `runtime_logs.py` adapt those interfaces for the companion.
Its gVisor telemetry page must be dedicated to native diagnostics and guest
syscalls: no generic Quick insight, toolbox deployment, system/Cilium inventory
or unrelated sources. List only eligible running gVisor workload Pods across
non-system namespaces, with namespace-qualified identities. One Pod is one
sandbox; show its containers as metadata, never imply container-only capture.
Empty states may link to Library; a special test Pod is never required.
Default this consumer to Application syscalls. Label Sentry diagnostics as
gVisor internal troubleshooting logs, with one runtime log-level control and no
competing viewer severity dropdown. Keep native loss, collector queue loss and
replay loss explicit and separate; presentation filters never change capture.
Dashboard telemetry names describe actual sources, not a generic processing
stage: independent raw network packets, Cilium DNS observations, Hubble flow metadata, inspected
TLS-decrypted HTTP, gVisor guest syscalls/native diagnostics, Tetragon node/host
events, application stdout/stderr, Kubernetes Events, node metrics and Azure
monitoring configuration. Do not equate HTTP inspection with distributed
application tracing or arbitrary TLS-protocol decryption, flows with packets,
or configured cloud routes with verified ingestion.

Ordinary application stdout, installer health logs and host Tetragon events are
different from native Sentry diagnostics and guest syscall telemetry. Preserve
shared node-owned sessions, refusal of unrelated native trace sessions, renewable
consumer memberships, revision-checked controls, bounded replay/queues, visible
loss, zero upstream retries, no guest event files, cleanup/error handling and
Pod/CRI/node identity checks. Stopping one consumer must not stop other consumers.
Guest capture follows the installed native SecCheck policy, not viewer-selected
profiles. Consumers inspect and subscribe to its revision; operator changes close
affected captures and require resubscription, without restarting Pods.
The remote sink does not enforce syscall allow/deny decisions.
Never turn this fixed privileged helper into a generic command/path runner.

## Live changes and teardown

Do not assume the dev cluster is still deployed. Verify stack/configuration,
Azure account and resource ownership before any cloud action. Preview changes,
and obtain approval for deployment, destructive operations, cost increases or
security-boundary changes. Use explicit stack/config paths:

```sh
mise exec -- pulumi -C infra stack ls
mise exec -- pulumi -C infra preview --stack dev --config-file Pulumi.dev.yaml
mise exec -- pulumi -C infra up --stack dev --config-file Pulumi.dev.yaml
mise run kubeconfig
```

With `-C infra`, the config-file path is relative to `infra/`. Read actual
subscription/resource identifiers from stack configuration/outputs; never
hardcode personal identifiers or passphrases here. Use explicitly selected
kubectl contexts for live checks, not the terminal's possibly unrelated current
context. Create unique owned test namespaces, clean them up in `finally`, and do
not delete/restart the operator's existing workloads during verification.

Stopping AKS and destroying a stack are different. After explicit approval for
full teardown, use:

```sh
mise exec -- pulumi -C infra destroy --stack dev --config-file Pulumi.dev.yaml
```

Verify managed resources and the AKS node resource group are gone. Keep local CA,
companion data, stack configuration and backend state; do not remove the stack
record unless asked. Key Vault purge protection retains a soft-deleted vault for
its configured retention period. Subscription feature/provider registrations
are prerequisites and are not unregistered by destroy. Never bulk-delete
unrelated Azure resources or local directories to work around a teardown error.
