# Processing architecture

The engine is an independent downstream consumer, not a prerequisite for the
lab or core collection/control APIs. [Contracts](CONTRACTS.md) define message and
failure semantics; [E2E](E2E.md) defines explicit deployment/qualification.

## Data flow and ownership

```text
Private source broker / native SDK / host exporters
  -> same-host source bridges
  -> authenticated ingestion
  -> immutable evidence + PostgreSQL receipts/outbox
  -> Kafka -> Flink detector -> coordinator -> deterministic judge
                                      -> authenticated operator decisions
                                      -> scoped workload control adapter
  -> ClickHouse projections
  -> aggregate PostgreSQL views -> Grafana
```

| Component | Owns | Does not own |
| --- | --- | --- |
| Source bridges | SDK membership, private durable cursors/journals, provenance and gap reporting | Source takeover, routing changes or response decisions |
| Ingestion | Validation, raw evidence, receipts and publish outbox | Invented identity or silent skipping |
| Kafka | Bounded durable processing transport | Source collection or permanent evidence archive |
| Flink | Keyed temporal state and candidate findings | Workload credentials or direct lifecycle actions |
| Coordinator | Incidents, action intents, revision checks and human decisions | Arbitrary Kubernetes writes or model-authored commands |
| Judge | Bounded assessment | Cluster access, browsing, shell execution or policy deployment |
| Evidence | Immutable payloads/manifests, access audit and retention bounds | Secret scraping or unlimited accumulation |
| ClickHouse | Query projections | Authoritative action/incident transactions |
| Operator APIs | Authenticated case/evidence reads and explicit decisions | Generic command/SQL/URL-fetch endpoint |
| Grafana | Aggregate operational counts and measurements | Raw payloads or workload control |
| Node sampler | Explicit read-only metrics from both clusters | Browser-owned collection or node writes |

The processing console under `../companions/processing/` normally runs on localhost:8001 with its
own configuration. The workload companion only links to it; neither app starts
collectors or grants control authority by opening a view.

## Placement and trust

Default placement is a separate processing AKS cluster, project and state.
The explicit non-HA examples start with one fixed system and one user node in
each cluster: **four VMs combined**. User pools independently autoscale 1–2.
Reusable system defaults remain two. Validate actual regional support, quota,
surge, service requests and storage before deployment.

Engine nodes use Azure CNI Overlay/Calico, standard NetworkPolicy and restricted
processing workloads, not the lab's gVisor/Cilium runtime. Preserve exact
`calico-system` and `tigera-operator` system exemptions so networking can recover.
Verify both Calico and exact current API egress after restarts.

Dedicated placement, taints, required affinity and admission enforce processing
scope. Tolerations alone are not authorisation. Same-cluster placement is an
explicit optional adapter, never a silent fallback onto spare system capacity.

Only the control adapter gets a narrowly scoped workload-cluster credential.
Ingestion/operator TokenReview uses the engine cluster. Separate cluster UIDs
are independently verified; display names and HTTP metadata are not authority.
Neither architecture protects against a compromised source or subscription admin.

## Delivery and state

The network broker's private Unix socket is same-host: an AKS Pod cannot simply
mount its path or share its replay database. A bridge runs beside it and forwards
bounded batches over verified TLS and audience-bound authentication, commonly
through an explicit identity-checked loopback port-forward.

Network replay and native memory-only memberships have different lifetimes.
Native adapters inspect installed capture policy, retain its revision and report
re-attachment gaps. `--drain-only` delivers retained journal work without opening
a replacement capture.

Raw evidence is retained before the atomic PostgreSQL receipt/outbox transaction.
Kafka delivery is at least once with stable identities; duplicate receipts are
safe, conflicting contents are errors. There is no distributed transaction across
storage, PostgreSQL and Kafka. Pending accepted work is not evicted to fake capacity.
ClickHouse acknowledgement and query receipts precede offset commits.

Preserve native, observed and ingestion times separately. Unknown attribution,
partial HTTP, missing chunks and every loss stage remain explicit.
Payload equality is not packet identity. Correlation adds interpretation without
rewriting original evidence.

## Detection and response

The current Flink rule detects five distinct denied network attempts within a
60-second window. This is a narrow rule, not general intent detection.
The deterministic judge always requires human review.

```text
suspected -> pause requested -> paused -> review -> explicit own-hold release
                 |                         |
                 -> failed / unknown       -> retain hold
```

Commit action intent and incident state together, with stable operation names.
Timeouts reconcile the same operation rather than creating replacements.
Revalidate exact Pod/runtime identity, policy and current revisions before acting.
An accepted request or old `Succeeded` receipt is not fresh containment proof.

The controller owns durable holds. Release means **release this actor's named
hold**; another incident/manual hold can keep the sandbox paused. Unknown state
blocks release. Holds never expire on engine failure, judge timeout or evidence
retention. Replay is investigation-only and cannot authorise live actions.

Response is asynchronous: it cannot undo already-sent requests, remote work or
host Envoy activity. Missing observations never establish benign behaviour.

## Storage, dashboards and scaling

PostgreSQL owns transactional state; evidence storage owns raw objects;
ClickHouse is a projection. Grafana receives aggregate-only views and no raw-event
or private metric-index permission. Retention and sensitive access require
explicit budgets/audit. [Dashboard boundaries](GRAFANA.md).

AKS autoscaling responds to unschedulable Pod requests, not Kafka lag. Adding a
node does not replicate stateful services or create HA. Preserve live-count
ownership, persistent-volume topology, checkpoints, disruption budgets and
outboxes on scale-in. Single-node services have downtime.

## Dependencies and future work

The self-hosted stack uses Apache Flink/Kafka, PostgreSQL, ClickHouse Server and
Grafana OSS. Preserve exact-image and transitive licences; Grafana OSS is
AGPL-3.0, not a silently interchangeable hosted/Enterprise product. Azure hosting
is neither open source nor free.

OTLP, richer detectors, SBOM enrichment, policy proposals and model-assisted
adjudication remain future work. Any hosted model adapter needs separate consent,
licence, identity, residency, evidence-minimisation and cost review. This release
sends no evidence to Foundry or another hosted judge.
