# Development monitoring

The immutable **development v6** profile includes the existing restricted
gVisor/admission/network baseline, exact inspected HTTPS policies, the approved
`akingscote.co.uk` DNS name, and a new **observe-only Tetragon node policy**.
Earlier profile versions and their digests remain unchanged.

**Development v7** retains that monitoring configuration and corrects the native
Pod-update backstop's CEL type checking for controller templates. It is the
current channel head; v1-v6 remain immutable and readable. `dyn(oldObject)` affects
static typing only: direct node prebinding is still denied, and a bound Pod may
retain only its unchanged node name on update. This was applied through the
reviewed profile flow on November 28 after platform reconciliation.

The companion's **Profiles → Advanced → Monitoring coverage** table describes all eight
sources and links to their actual viewers. It is a declaration, not a claim that
collectors are running or that the processing engine received their output.
Use **Refresh policy status** to compare native policies with the connected lab,
and **Review & apply profile** for a server-side dry-run and explicit confirmation.
Publishing v6 does not apply it to a cluster.
The default Simple view summarizes saved network/sandbox rules and shows the
repository's separate native syscall selection. It does not change capture,
combine all cluster policies into an effective allowlist or attest live deployment.
The independent profile processor checks supported interactions before Simple
shows a restricted-web headline. Missing DNS grants, overlapping denies and
unresolved TLS conditions are visible findings, not an implicit policy change.

| Source | Development configuration | Collection owner |
|---|---|---|
| Cilium/Hubble flows | Default-deny plus reviewed DNS/HTTP/HTTPS rules; denied attempts are not allowed merely to observe them | Independent network controller |
| DNS | Provider baselines plus the exact approved demo origin | Independent DNS controller |
| Inspected HTTP | Existing verified TLS interception for approved HTTPS origins | Independent HTTP collector; body capture requires its routing acknowledgement |
| Raw packets | No extra traffic allowance | Independent packet controller |
| gVisor guest syscalls | Required gVisor runtime; installed `assets/runtime/telemetry-policy.yaml` covers selected process, file and network calls | Native SecCheck sessions; capture policy is a separate deployment setting |
| Sentry diagnostics | Native runtime log routing, separate from application stdout | Native runtime sessions; runtime verbosity is an explicit control |
| Tetragon node/host events | `sj-profile-node-observation` adds file-open metadata under selected host paths and TCP connection metadata; base exec/exit export remains separate | Tetragon node agents and downstream log adapters |
| Application logs | No extra policy required | Kubernetes container stdout/stderr adapters |

The platform's [host canary policy](host-canaries.md) is not part of this
profile and does not change its immutable digest.

The profile's Tetragon policy observes **host-kernel** events on lab nodes, including
runtime processes. It cannot see the application's guest syscalls inside gVisor.
It reads metadata, not file contents. Its canonical probes use `Post` only:
no signals, return-value overrides, enforcement notifications or external actions.
Profile loaders permit exactly this bundled cluster-wide specification; they do
not become generic host-probe installers. Other custom Tetragon policies retain
their explicit namespace/application restrictions.
Profile comparisons account for Tetragon's server-inserted default fields without
ignoring non-default capture options or enforcement actions. The deployed policy
was verified in monitor-only mode with both hooks loaded on each lab node.

The extra DNS name does not allow arbitrary external traffic or bypass TLS.
Paid Azure monitoring remains a separate opt-in and is not enabled by this profile.
No viewer filter changes capture policy. Applying policies alone starts neither
the independent network broker nor an engine subscriber.

## What is and is not available

The workload companion opens the real network, DNS, HTTP, packet, syscall,
diagnostic, host-event and application-log viewers. Pod resource requests/limits
are edited through Library and its existing reviewed deployment path; they are
not a live node-resizing toggle. Obsolete proposed severity controls have been
removed rather than implying they configure collection.

Reviewed leave-running sandbox snapshots have their own working action.
SBOM collection, filesystem exports, memory-analysis workflows and restore remain
explicitly unavailable. They are not represented as simulated execution.

The separate [processing companion](https://github.com/akingscote/straightjacket/blob/main/companions/processing/README.md)
shows accepted/searchable counts and opens Grafana/Flink. A source counter,
readiness check or configured route is not proof of ingestion or zero loss.
The [bounded milestone runner](https://github.com/akingscote/straightjacket/blob/main/correlation-engine/E2E.md#repeatable-bounded-run)
checks actual payloads, durable evidence, query receipts, inspected TLS,
allowed/denied peer traffic and continuing Flink checkpoints.
