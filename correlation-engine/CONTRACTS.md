# Engine interfaces and staged state contracts

The first implementation supports network-broker batches, durable receipts and
outboxes, the denied-network Flink rule, incidents, deterministic review,
explicit human decisions and controller protocol-1 holds. See [README.md](README.md)
and [E2E.md](E2E.md) for precise implemented scope and deployment gates.
The bounded native adapter adds guest/Sentry SDK, Tetragon and application logs.
OTLP adapters, additional rules, model-assisted automatic release,
streaming UI updates and policy-proposal export remain staged requirements,
not callable features. The existing source protocol is unchanged.

## Common rules

The engine defaults to its own AKS cluster/project/state. `cluster_uid` in an
event or finding always identifies the **workload/source cluster**, never the
hosting cluster. Release configuration separately records `engine_cluster_uid`;
equal identities require explicit co-location. Ingestion/operator TokenReview
uses the engine cluster. Only the control adapter receives a scoped workload
credential, with `requestedBy` bound to that cluster's authenticated consumer.
Core controllers accept multiple independently authorized consumers and do not
depend on this application, its namespace, or the companion.

Every public message carries a schema version. Reject unsupported major
versions, malformed types, non-finite numbers and conflicting identity.
Allow only explicitly defined additive extensions; executable expressions,
commands, paths and arbitrary Kubernetes resources are never message fields.
Publish JSON Schema/typed bindings and compatibility fixtures during
implementation, before accepting live input.

Use opaque IDs and decimal strings for nanosecond timestamps and 64-bit source
counters crossing JavaScript boundaries. No global sequence or clock ordering
exists. IDs correlate/deduplicate; transport authentication and authorization
grant access. Never use a caller-supplied owner/namespace/trace ID as proof.

All interfaces have configured message, queue, concurrency, timeout and
retention limits. Reject over-limit input visibly; never silently truncate core
evidence. Presentation may abbreviate content only with explicit indicators.

## 1. Source positions and canonical events

Network source identity is `(broker_id, source, sequence)`, with cluster UID
validated independently. Agent epoch and capture ID remain provenance, not
substitutes for the durable replay position. An unexpected broker ID requires
explicit re-enrollment; it never resets a cursor silently.

gVisor producer identity is `(agent_epoch, session_id, sequence)`. Its memory
replay and membership lifecycle remain separate. Client-generated loss/state
records with no producer sequence require an adapter-generated durable ID.
Inspect the installed guest policy before subscribing and preserve its revision.
Policy invalidation closes the capture: record the gap and inspect again before
an explicitly permitted new subscription. Do not select or replace native rules.
The native bridge retains original position metadata in `source_position.native`
and the complete envelope in `facts.origin` and raw evidence. Its transport
identity is `(journal_id, source, sequence)`,
tagged `kind: adapter`, never falsely tagged as network-broker replay.
The enrollment's `broker_id` is this stable private journal ID; replacing its
database requires a new enrollment. Positioned SDK observations are deduplicated
within that journal, including after process restart. Unpositioned state/loss
gets a journal position without pretending it has a native producer sequence.
Tetragon/application origins preserve node, Pod UID, container ID/restart count,
stream ID, reader sequence and Kubernetes timestamp. Those log readers start
without historical tail. Transport EOF can reconnect up to three consecutive
times only after exact Pod/container identity revalidation, using `sinceTime`
and duplicate counts at the inclusive timestamp boundary. Timestamp precision,
rotation and initial attachment-clock uncertainty remain explicit gaps, not
lossless replay claims. Replacement, regression or malformed output fails
visibly; a host process name never supplies guest Pod authority.
Pending journal work is retained until ingress acknowledgement.
Bounds are 128 MiB / 200,000 pending records and 200,000 native deduplication
positions; exhaustion fails visibly. Collection startup always records unknown
pre-attachment coverage. No source adapter invokes sandbox lifecycle controls.
`native-bridge --drain-only` requires an existing identity-bound journal and only
the engine connection. It neither contacts an unavailable workload cluster nor
subscribes to a same-named replacement Pod.
OTLP has no universal reliable event cursor: assign an ingestion ID and retain
transport delivery provenance without claiming upstream exactly-once capture.

A canonical event has these fields:

| Field | Contract |
| --- | --- |
| `schema_version` | Engine event major version, initially `1` |
| `event_id` | Deterministic identity for positioned source records; assigned once for unpositioned input |
| `cluster_uid` | Verified cluster identity, never just display name |
| `signal` | Distinct `network`, `dns`, `http`, `packet`, `guest_syscall`, `runtime_diagnostic`, `log`, `metric`, `span`, `coverage`, `control` |
| `source_position` | Tagged source-specific position, including original schema/source identity |
| `capture_id`, `agent_epoch` | Nullable native provenance; absence is not fabricated |
| `capture_policy` | Optional observed installed policy/profile/revision, never a viewer-selected rule set |
| `source_time_ns`, `observed_time_ns`, `ingested_time_ns` | Separate nullable source/receipt times and required ingress time |
| `entities` | Namespace, Pod name/UID, container/image/runtime references with attribution basis |
| `trace_context` | Optional native trace/span IDs with origin and trust classification |
| `facts` | Bounded source-specific projection, not a generic lossy message string |
| `raw_ref` | Immutable evidence object reference or an explicit unavailable reason |
| `completeness` | Complete/partial/unknown plus loss, truncation and attribution reasons |
| `mode` | `live` or `replay`; replay cannot authorize actions |

Derive positioned `event_id` from a version-tagged canonical encoding of the
source identity tuple, not payload content. Re-delivery with the same ID and
different content is an integrity conflict, not a new event. Preserve native
Hubble UUIDs but do not assume they provide cross-source deduplication.
Identical packet bytes may represent distinct real packets.

Entity attribution records `verified`, `source_reported`, `inferred` or
`unattributed`, plus supporting evidence. Only freshly revalidated controller
identity permits a lifecycle action. A flow's destination must not be paused
merely because an attacking source contacted it.

Derived correlations contain their own ID, algorithm/rule version, relation,
input event IDs, time basis, confidence and uncertainty reasons. They do not
rewrite original observations or manufacture attested causal edges.

## 2. Ingestion and durable acknowledgement

Private endpoint: `POST /v1/ingest/batches`.

Each bounded batch names one enrolled producer/source, its stable batch ID,
expected cluster/broker identity, previous committed cursor and records.
Gaps must be represented explicitly. A synthetic source `replay-loss` is
persisted with its inclusive missing range before acknowledging progress past
that range; null sequence does not mean the loss record can be discarded.

The source bridge must:

1. Subscribe through the existing SDK, using its saved source cursor and expected
   broker identity; independently renew membership while awaiting downstream work.
2. Submit original records, including HTTP chunks and health/loss records.
3. Advance its durable local cursor only after durable ingress acknowledgement.
4. Retry ambiguous requests with the same batch/event identities.
5. Reconnect without taking over source collection; surface retention gaps and
   permanent identity errors rather than retrying them as ordinary transport loss.

The network bridge groups at most 32 records and approximately 256 KiB, flushing
within 200 ms after the first available record. A single larger valid record
retains the source contract's bound. Grouping preserves explicit replay gaps,
positions and pending-batch identity; it does not change source collection.

Ingestion must persist referenced raw objects first, then atomically commit
event receipts, accepted source progress and Kafka-publish outbox entries in
PostgreSQL. A response reports the highest durably accepted position, not just
socket receipt. If any object or transaction fails, acknowledge no uncommitted
progress. Duplicate batches return the original result.

Raw records may share a bounded immutable pack (maximum 64 objects / 4 MiB).
Each `raw_ref` remains the individual object's SHA-256, not the pack hash.
Legacy individual files remain readable; new locators identify the pack, byte
offset and length, and reads verify the individual digest. Pack publication is
fsynced before durable locator registration and the receipt/outbox transaction.
The byte-reservation ledger is seeded from existing files once and commits
independently of ingress: failed transactions cannot leave unaccounted files.
Reservations/orphan packs are not automatically reclaimed or silently pruned.
This is additive storage metadata, not a rewrite of retained evidence.

The outbox publishes at least once to Kafka and marks completion only after
every broker acknowledgement for a bounded 128-record / 4 MiB group. Publication
uses source-stable partition keys and one transactional completion update;
partial failure retains the entire group. Crash-after-publish may duplicate an event; stable
IDs make that safe. An object written before a failed transaction is an
unreferenced object eligible for bounded orphan cleanup, not missing evidence.
Do not claim a distributed transaction across PostgreSQL, storage and Kafka.

Outbox capacity exhaustion stops durable acceptance and produces operational
failure. It does not stop upstream collection or guarantee its bounded replay
will survive the outage. Pending accepted records are never evicted to pretend
the outbox has capacity.

Status endpoint: `GET /v1/ingest/producers/{id}/checkpoint`, restricted
to that producer. It reports committed source progress, pending delivery,
identity and gaps, not global source health.

The query consumer coalesces at most 128 Kafka records / 4 MiB within two
seconds. It acknowledges partition offsets only after ClickHouse accepts all
valid projection rows and PostgreSQL commits their receipts. Invalid input is
durably quarantined first. Auto-offset storage is disabled, so a record held
for the next byte-bounded batch cannot be committed accidentally.

## 3. Processing topics and findings

Initial versioned topic families:

| Topic | Producer -> consumer | Ordering/key |
| --- | --- | --- |
| `sj.observations.v1` | Ingress -> normalizers/Flink/query writers | Producer/source position |
| `sj.features.v1` | Versioned feature extractors -> Flink | Cluster + Pod UID when verified |
| `sj.findings.v1` | Flink -> coordinator | Cluster + subject Pod UID |
| `sj.incidents.v1` | Coordinator outbox -> UI projections/alerts | Incident ID + revision |
| `sj.judge.requests.v1` | Coordinator outbox -> judge workers | Assessment ID |
| `sj.judge.results.v1` | Judge workers -> coordinator | Assessment ID |

A topic is not a tenant authorization boundary by itself. Use separate service
identities and explicit topic ACLs. Engine-created resource names do not derive
from hostile source strings. Partition-count changes and upgrades must preserve
the application's declared ordering/state migration contract.

Observations may project to more than one subject; derived records retain the
original event ID and role. Flink state/deduplication is bounded by explicit
retention. Older replay remains investigation-only unless a separately reviewed
live response policy explicitly admits the event age.

A finding contains:

```json
{
  "schema_version": 1,
  "finding_id": "stable-rule-instance-id",
  "cluster_uid": "verified-cluster-uid",
  "subject": {"namespace": "default", "pod_uid": "exact-pod-uid"},
  "rule": {"id": "reviewed-rule", "version": "1.0.0"},
  "severity": "high",
  "confidence": "supported",
  "evidence_ids": ["source-event-id"],
  "coverage": {"complete": false, "reasons": ["http-message-in-progress"]},
  "recommended_action": "consider-pause",
  "mode": "live"
}
```

Use a deterministic finding identity based on rule version, subject, matched
event identities and a deterministic rule-instance/window discriminator.
Severity, confidence, coverage and authorization are separate. Flink
recommendations are not action permissions.

Malformed input is quarantined with an explicit bounded error record, not
successfully interpreted as benign data. Coverage events participate in rules;
a response policy may flag degraded visibility, but no universal automatic
pause-on-any-gap behavior is assumed.

## 4. Incident coordinator and action outbox

The coordinator is the sole writer of incident/action state. Its authoritative
store is PostgreSQL, not Kafka offsets, ClickHouse projections or UI state.

Each incident records an immutable subject binding; evidence and policy
versions; findings; a monotonically increasing revision; containment state;
hold identity; assessments; human decisions; and an append-only transition
audit. Mutations use expected revisions. Concurrent/stale changes return a
conflict and require re-evaluation.

```text
observing -> suspected -> pause_requested -> paused -> adjudicating
                              |                          |
                              +-> pause_failed/unknown   +-> held_for_review
                                                         +-> release_requested
                                                               |
                                            released_still_held / resumed / unknown
```

Incident resolution and sandbox state are separate. A benign case may close
while another hold keeps the sandbox paused. A malicious/uncertain assessment,
failed judge, operator veto or missing required evidence keeps this hold.
Alert acknowledgement has no containment effect.

For each action, commit a stable decision ID, operation name, exact request,
expected identities/revisions, authorizing policy version and outbox entry in
the same transaction as the incident transition. On timeout, read/reconcile
that operation; do not create an unbounded stream of replacement operations.
An operation name collision with different spec/ownership is an error.

An expired decision cannot be executed merely because it remains queued.
Revalidate current policy, target, incident revision and competing holds.
`Succeeded` alone is not enough: require the matching fresh native runtime
observation and expected effect. A crash or uncertain action result does not
implicitly authorize its inverse.

## Pause-hold control contract

**Implemented in the controller-owned capability**, not an engine-only
convention or direct runsc endpoint. Follow the exact capability-discovery,
field and failure rules in
[the controller guide](../docs/sandbox-controller.md#controller-owned-pause-holds-protocol-1).
The deployed controller must be upgraded and verified before using the fields.

Introduce a controller-owned, durable namespaced `SandboxControl` ledger for
an exact Pod UID/runtime binding. Its status includes a monotonic revision,
binding generation, node/sandbox identity, active holds and fresh observed
runtime state. Only the controller writes this ledger; protect deletion and
unauthorized changes. Loss of the ledger is unknown ownership, not permission
to resume. Discovery/enrollment initializes the binding without claiming an
unobserved sandbox is running.

Keep `SandboxOperation` actions `pause`, `resume`, `snapshot`. Propose an
additive, explicitly versioned `spec.coordination` contract:

| Field | Meaning |
| --- | --- |
| `protocolVersion` | Ownership protocol version, initially `1` |
| `controlUID`, `bindingGeneration` | Expected ledger and runtime binding |
| `expectedRevision` | Optimistic hold-ledger revision |
| `decisionID`, `incidentID` | Stable decision and case correlation |
| `requestedBy` | Authenticated requester binding, validated at admission |
| `releaseHoldID` | Required for coordinated `resume`; absent for `pause` |

`requestedBy` must match authenticated Kubernetes admission `request.userInfo`;
it must not be trusted because a client supplied it. Enforce this with reviewed
admission/RBAC and protect operation specs from modification. Hold IDs and
ownerReferences are not authentication. Define narrow coordinator permissions;
Flink, source adapters, judge workers and query services cannot submit actions.

Coordinated `pause` acquires a hold whose immutable identity is derived from
the accepted operation UID. Persist the hold/intent before executing the native
pause, then reconcile until the matching runtime is observed paused or a
failure/unknown state is reported. A repeated decision reconciles the same hold.

Coordinated `resume` means **release this named hold**, not "resume regardless".
Verify actor ownership, binding, expected revision and current native identity.
Serialize ledger transitions and native actions under controller ownership:

- Other active or unresolved holds: release only this hold and keep paused.
- Last authorized hold: issue an explicit native resume and confirm running.
- Stale binding, unknown external pause, lost ledger or unmatched actor:
  reject; do not infer authority from a benign verdict.
- Resume failure: retain an explicit unresolved action/ownership state that
  cannot be mistaken for successful running.

Report `status.effect` as `hold-acquired`, `hold-released-still-paused`,
`resumed`, `failed` or `unknown`, alongside ledger revision, hold ID and
`status.runtime`. Operation completion is not necessarily a running sandbox.
Native state must continue to be revalidated independently of operation history.

Legacy/manual pauses must be represented as manual/unknown holds that the
engine cannot release. A legacy unqualified resume must fail visibly when
protected holds exist; it must not bypass the new contract. Preserve ordinary
manual behavior where no protected hold exists. Update companion lifecycle
controls to display holders and explain refusal before enabling ownership mode.
An operator override is a separate explicitly authorized, reasoned and audited
decision against a current revision, never an implicit timeout escape.

Holds do not expire. Judge deadlines, membership leases, controller restarts,
engine restarts, evidence expiry and deleting an incident do not release them.
Controller recovery must reconcile persistent intent without auto-resume.
Different nodes/controllers need ownership fencing, not only an in-process
mutex. A new runtime binding requires fresh enrollment rather than inherited
authority over a replacement sandbox.

Require protocol capability discovery and negative compatibility tests.
Existing `v1alpha1` action support is not evidence of hold support. Until the
controller and all relevant clients implement the contract, the engine must
refuse automated release rather than fall back to unqualified `resume`.

## 5. Judge interface

A request names `assessment_id`, incident ID/revision, exact subject/binding,
response-policy version, evidence manifest/digest, permitted evidence scope,
deadline, model/prompt configuration digest and input/output budgets.
The worker receives read access only to that evidence, never authority to
choose new subjects or retrieve arbitrary cluster resources.

The result names the same assessment/input digest and reports:

| Field | Meaning |
| --- | --- |
| `verdict` | `benign`, `malicious` or `uncertain` |
| `evidence_ids` | Existing evidence supporting the assessment |
| `explanation` | Bounded explanation, not executable instructions |
| `limitations` | Missing/partial observations or interpretation uncertainty |
| `judge_identity` | Runtime/model/prompt/configuration versions |
| `completion` | Completed, timed out, failed or invalid output |

Only a completed, validated result can enter adjudication policy. Invalid
output, unknown references or incomplete required evidence cannot authorize
release. Do not convert an exception into `benign`.

Model calls may be retried within explicit budgets using the same assessment
identity. Record attempts and conflicting outputs; do not silently pick the
most permissive answer. The coordinator accepts a result only for its still
current incident/evidence revision, and rechecks human vetoes/other holds.
New evidence invalidates a stale permissive decision when policy requires it.

A judge never directly resumes. Approved benign adjudication creates an
explicit coordinator decision and ownership-checked release operation.
Timers only mark an assessment overdue and escalate; they never release holds.

## 6. Evidence and operator APIs

An immutable evidence object records content digest, size, media type, source
identity, capture/receipt times, encoding, access classification, completeness
and retention deadline. Object paths are generated internally; APIs take IDs,
not filesystem paths or arbitrary fetch URLs.

An incident manifest references immutable objects, source ranges/gaps, entity
bindings, rule/policy versions, correlations, actions, judge exchanges and
digest-bound SBOM artifacts when available. Publish a manifest revision only
after its referenced objects are retained. Missing objects remain explicitly
missing; hashes prove integrity against a recorded digest, not source honesty.

Preservation requests are idempotent and bounded. Pin/copy the relevant
pre-incident window and later linked observations subject to explicit incident
budgets. Report preservation lag, exhausted quota and missing ranges. Human
retention extension requires an audited decision, never an unbounded silent
legal hold. No automatic snapshot of a paused sandbox is supported by the
existing controller.

Private operator endpoints (future rows are explicitly marked):

| Endpoint | Behavior |
| --- | --- |
| `GET /v1/incidents` and `/{id}` | Bounded case lists and authoritative incident state |
| `GET /v1/incidents/{id}/timeline` and `/graph` | Versioned projections with provenance/uncertainty |
| `GET /v1/incidents/{id}/evidence` | Authorized metadata, not automatic raw-content reveal |
| `POST /v1/incidents/{id}/decisions` | Implemented acknowledgement, retention veto and explicit own-hold release; policy-proposal action remains future work |
| `GET /v1/incidents/{id}/projections` | Reports which referenced events have acknowledged ClickHouse projections |
| `GET /v1/updates` | Future bounded reconnectable updates; current UI uses explicit refresh |

Decision requests include an idempotency key and expected incident revision.
Authenticate the actor server-side; never accept an arbitrary `actor` as
authorization. Acknowledgement does not resume. No generic command, rule-eval,
SQL, URL-fetch or Kubernetes-write endpoint exists.

UI clients display fresh control state separately from event-time history.
An unavailable projection does not become an empty graph implying no activity.
Body/hex previews are bounded; clipping never alters stored raw evidence.
Escape hostile content; never render captured HTML or treat source links as
approved navigation.

## 7. Preventive-policy proposals

A proposal records incident/evidence provenance, target native technology,
intended scope, proposed policy text, assumptions, expected protections,
possible collateral effects and regression fixtures. It has no deployment
authority. Malformed or overly broad generated policies fail validation.

Use the existing native catalog/profile review process for versioning,
validation, server-side dry-run and explicit apply approval. Do not invent a
parallel universal policy language or automatically weaken a safeguard to
make a proposed policy pass.

## 8. Required failure and conformance cases

| Scenario | Required outcome |
| --- | --- |
| Companion or one bridge reader stops | Other consumers and source collection continue |
| Ingress commits but reply is lost | Retry same IDs; no lost cursor or duplicate decision |
| Kafka publish succeeds before outbox update | Duplicate record permitted; stable downstream identity |
| Broker database replaced / source replay evicted | Identity reset / explicit missing range, never silent continuation |
| Incomplete HTTP message or untrusted attribution | Preserve partial facts; no invented body or control identity |
| Flink or judge restarts | Restore state/reconcile attempts; no duplicate live action |
| Two incidents and a human pause coexist | One benign verdict cannot release the other holds |
| Pod/sandbox replaced | Refuse stale action; report lost/unknown containment |
| Pause fails or controller disappears | Never label the workload contained |
| Judge timeout/error/stale benign result | Retain hold and alert for review |
| Evidence storage or budgets exhausted | Visible failure; do not acknowledge nonexistent durable evidence |
| Replay/backtest executed | No live action capability, even for historical malicious records |
| Processing node lost | Expose detection outage; retained holds remain, never auto-resume |
| Legacy client submits unqualified resume | Cannot bypass protected holds |
| Model output contains commands or injected instructions | Reject as authority; only validated verdict data is consumed |

Select actual throughput/latency/retention budgets and pin FOSS dependencies
before declaring the first implementation deployable. Passing fixtures proves
these contracts, not complete source visibility or live enforcement.
