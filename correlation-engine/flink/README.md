# Flink denied-network detector

This is a Java Kafka streaming job, not an in-process Python substitute.
It uses Apache Flink **2.2.1**, the compatible Apache Kafka connector
**5.0.0-2.2**, Java **17**, and the tools pinned in `../mise.toml`.
It has no controller or workload-action credentials. With Kubernetes HA enabled,
the Flink runtime uses only the deployment's narrowly scoped ConfigMap identity;
the detection application does not make Kubernetes API calls.

## Build and image

From `correlation-engine/`:

```sh
mise install java maven
mise exec -- mvn -B -f flink/pom.xml test package
docker build -t YOUR_REGISTRY/straightjacket-detector:0.1.0 flink
```

Artifact: `flink/target/straightjacket-detector-0.1.0.jar`.
Main class: `io.straightjacket.correlation.DetectionJob`.
The shaded jar contains the Kafka connector/client, connector base and relocated
Jackson dependencies; Flink runtime libraries are provided by the official image.
The Dockerfile copies it to
`/opt/flink/usrlib/straightjacket-detector-0.1.0.jar`.
Run the official image's `standalone-job` command with
`--job-classname io.straightjacket.correlation.DetectionJob`, and run TaskManagers
using that same image. This is a build recipe, not a published application image.
The image remaps the existing Flink user/group to **10001:10001**, prepares
`conf`, `log`, `run`, `plugins`, `usrlib` and the home/cache directories at build
time, and runs as `USER 10001:10001`. It does not chown anything at runtime.
Mount writable `emptyDir` volumes at `/opt/flink/log` and `/tmp`, and give the
persistent checkpoint mount matching write permissions. The official entrypoint
rewrites `/opt/flink/conf/config.yaml`; that build-owned directory must remain
writable, not be hidden behind a read-only ConfigMap mount.

Base image:
`flink:2.2.1-scala_2.12-java17@sha256:f0aa6be1ea6979e0c0c29d02bb1a41eee0bc1a350b86a39056351db165f9f3ff`.
The Java 17 tag was verified against Docker's official-images Flink manifest
and its multi-architecture digest resolved from Docker Hub. Notices from shaded
dependencies and the existing repository license are retained.

## Required environment

| Variable | Requirement |
| --- | --- |
| `SJ_KAFKA_BOOTSTRAP_SERVERS` | Private broker endpoints |
| `SJ_KAFKA_GROUP_ID` | Dedicated consumer group; use a separate group/job for replay |
| `SJ_KAFKA_SECURITY_PROTOCOL` | `SSL` or `SASL_SSL`; plaintext is rejected |
| `SJ_FLINK_CHECKPOINT_URI` | Durable shared mounted `file:///…` directory, or a URI supported by an explicitly installed Flink filesystem plugin |
| `SJ_FLINK_CHECKPOINT_STORAGE_DURABLE` | Exactly `true`: operator acknowledgement that storage survives process/node replacement |
| `SJ_FLINK_PARALLELISM` | Optional integer 1–32, default 1 |

Use the same checkpoint mount/URI from JobManager and every TaskManager.
The acknowledgement does **not** establish that a mount is persistent:
deployment must supply persistent shared storage with tested node-replacement
and restore behavior. An ephemeral container directory is not sufficient.
Checkpoint every 30 seconds; retain three checkpoints and retain externalized
checkpoints on cancellation. Checkpoint failures fail the job rather than
silently switching to memory-only processing. Restart/redeployment must restore
the latest completed checkpoint (or an explicitly selected savepoint); a new
job starting from committed Kafka offsets alone does not reconstruct rule state.
The deployment owner must retain durable Flink HA metadata as well as checkpoint
files for automatic JobManager recovery. This jar alone does not provide HA.

### Supported standalone Kubernetes HA

The official Flink 2.2.1 distribution's `flink-dist` jar
[bundles `flink-kubernetes`](https://github.com/apache/flink/blob/release-2.2.1/flink-dist/pom.xml).
The Maven dependency is `provided`, not duplicated inside the application jar.
The startup check resolves its Kubernetes HA factory without calling the API.
[Flink's Kubernetes HA services](https://nightlies.apache.org/flink/flink-docs-release-2.2/docs/deployment/ha/kubernetes_ha/)
explicitly support standalone Kubernetes deployments; native dynamic Pod
allocation is not required.

Use the following `FLINK_PROPERTIES` alongside the ordinary JobManager address,
slot/memory limits and checkpoint environment variables:

```yaml
high-availability.type: kubernetes
high-availability.storageDir: file:///checkpoints/recovery
kubernetes.cluster-id: sj-engine-detector
kubernetes.namespace: straightjacket-processing
```

Mount the **same persistent AzureFiles share** at `/checkpoints` in JobManager
and TaskManager Pods. Use a separate checkpoint subdirectory such as
`SJ_FLINK_CHECKPOINT_URI=file:///checkpoints/checkpoints`. Keep the Kubernetes
cluster ID, namespace, standalone `--job-id` if supplied, and operator UIDs
stable across restarts. Do not delete the HA ConfigMaps during a restart.
HA recovery needs those pointers **and** the referenced filesystem metadata:
checkpoint files alone do not automatically select a restore point.
Loss of either requires stopping and an explicit recovery decision, not an
empty-state deployment presented as healthy.

HA job graphs serialize `Observation`, not just operator state. Preserve its
original `serialVersionUID` and POJO layout on compatible upgrades; changing a
field can break recovery even when same-build checkpoint tests pass. The
compatibility test reads an object produced by the original class definition.
The JobManager has a REST readiness probe, but live acceptance must also verify
the recovered job and completed checkpoints. Never remove state to make an
incompatible image start.

The service account needs namespace-only ConfigMap get/list/watch/create/update/
patch/delete as required by the HA implementation. Restrict its writes with
admission to the `sj-engine-detector*` names; permit API-server egress only as
needed. It must not get Pod creation, workload lifecycle, Secret reads, generic
Kubernetes administration or controller permissions. The runtime verifies the
API server with the mounted service-account CA. Do not disable TLS validation.
These settings validate configuration/class availability, not actual HA
restoration; test JobManager replacement against the deployed storage/API policy.

### Fail-closed manual fallback

Without Kubernetes HA, the Java entrypoint uses a persistent bootstrap marker
`.straightjacket-restore-required` inside the checkpoint directory. Only a new,
empty shared mounted directory may start without a restore path. Subsequent
JobManager starts stop before job submission unless Flink received an explicit
[`--fromSavepoint`](https://nightlies.apache.org/flink/flink-docs-release-2.2/docs/deployment/resource-providers/standalone/docker/#jobmanager-additional-command-line-arguments)
pointing to readable checkpoint/savepoint metadata:

```text
standalone-job --job-classname io.straightjacket.correlation.DetectionJob
  --fromSavepoint file:///checkpoints/checkpoints/<job-id>/chk-<id>/_metadata
```

Choose the latest completed, compatible checkpoint deliberately; the guard does
not guess a checkpoint from directory ordering. Missing/unreadable metadata or
`--allowNonRestoredState` fails closed. Flink validates metadata contents and
restores source offsets and rule state together. Never remove the marker to
silently reset state; even a bootstrap failure requires an explicit reviewed
rebootstrap if no completed checkpoint exists. The marker is not a leader lock.
This manual fallback currently requires a shared mounted `file:///…` directory;
remote filesystem checkpoints need the explicitly configured HA path.

Optional Kafka TLS settings:

- `SJ_KAFKA_SSL_TRUSTSTORE_LOCATION`, `SJ_KAFKA_SSL_TRUSTSTORE_TYPE`
- `SJ_KAFKA_SSL_KEYSTORE_LOCATION`, `SJ_KAFKA_SSL_KEYSTORE_TYPE`
- `SJ_KAFKA_SSL_TRUSTSTORE_PASSWORD`, `SJ_KAFKA_SSL_KEYSTORE_PASSWORD`,
  `SJ_KAFKA_SSL_KEY_PASSWORD`

For SASL, also require `SJ_KAFKA_SASL_MECHANISM` (`PLAIN`, `SCRAM-SHA-256`
or `SCRAM-SHA-512`) and `SJ_KAFKA_SASL_JAAS_CONFIG`.
Every password and the JAAS setting may instead use its `_FILE` suffix, pointing
to a mounted secret file (maximum 16 KiB). Never set both forms.
No credentials are embedded in the jar or image. Mount stores/keys and inject
credentials through the deployment's secret mechanism. TLS hostname verification
is mandatory, with TLS 1.2/1.3 only. With no custom truststore, JVM system trust is
used. Restrict Kafka ACLs to read observations and write findings/errors.

## Processing and exact output contract

`KafkaSource(sj.observations.v1)` → validation → keyed source integrity/coverage
→ keyed denied-network rule → `KafkaSink(sj.findings.v1)`.
All validation, identity, capacity, lateness and coverage errors go to a separate
at-least-once `KafkaSink(sj.errors.v1)`.

The canonical input is schema version 1 as specified in `../CONTRACTS.md`.
The parser accepts `source_position.kind=network`, with broker ID,
source and decimal-string sequence. Native replay-loss coverage is the explicit
exception: `signal=coverage`, `source_position.sequence=null`, and
`facts={kind:"replay-loss",first:<integer>,last:<integer>}` with an inclusive
nonnegative uint64 range. Its ingress-assigned broker/source/range `event_id`
is preserved; no fake sequence is invented. These records taint open subject
windows even with an empty entity list. The bounded native journal is tagged
`kind=adapter`, with `activity`, `runtime`, `tetragon` or `application` sources
and mandatory original provenance in `source_position.native`. Its sequence is
the durable journal position, not a fabricated native sequence. These records
are retained/projected but do not count as denied-network attempts. Other
source kinds are quarantined. Canonical records are bounded to 512 KiB,
accommodating the source contract's 300,000-byte raw envelope plus normalization.
The fields
`source_time_ns` and `observed_time_ns` may be null; ingress time is mandatory.
Only `signal=network` with `facts.verdict=DROPPED` or
`facts.flow.verdict=DROPPED` counts toward the initial rule.
`pod_name` is not used. Exactly one distinct namespace/Pod UID with
`source_reported` or `verified` attribution is required; absent, inferred-only
or ambiguous subjects produce coverage errors, never findings. The source
adapter must identify the source workload, not destination peers.

Finding JSON has exactly these fields:

```json
{
  "schema_version": 1,
  "finding_id": "<sha256>",
  "cluster_uid": "<exact cluster>",
  "subject": {"namespace": "<namespace>", "pod_uid": "<exact UID>"},
  "rule": {"id": "repeated-denied-network", "version": "1.0.0"},
  "severity": "high",
  "confidence": "supported",
  "evidence_ids": ["<five distinct, sorted event IDs>"],
  "coverage": {"complete": false, "reasons": ["<uncertainty>"]},
  "recommended_action": "consider-pause",
  "mode": "live"
}
```

The state key includes exact cluster, namespace, Pod UID **and mode**.
No live/replay or cluster identities are combined. Recommendations are never
action authority; source-reported identity does not authorize lifecycle control.
Incomplete/unknown coverage still produces supported findings; it cannot
authorize a benign release.

## Time, bounded state and delivery guarantees

- Rule time is the **persisted ingress nanosecond timestamp rounded down to
  milliseconds**, not execution wall-clock time or untrusted source time.
  Windows slide: five unique denials whose last–first time is at most 60 seconds
  form a finding **immediately on accepting the fifth denial**, before another
  record, watermark or timer. Those five are consumed; another group of five is needed for
  another finding. Boundary-crossing groups are not lost to tumbling windows.
- Ordering is accepted Kafka source order with persisted ingress time, not
  watermark scheduling. Publish observations keyed by cluster/broker/source,
  preserving each source's partition order. Equal-time observations retain that
  order. The per-subject maximum accepted ingress time drives retention and
  lateness; other subjects, clusters, replay lanes and framework watermarks
  cannot advance it. There are no synthetic observations or heartbeats.
- An observation up to ten seconds behind that subject's maximum ingress time
  is accepted with `out_of_order_ingress` uncertainty and an explicit
  `out_of_order_observation` error. Older observations are quarantined as
  `late_observation`. Neither condition is interpreted as benign.
- Every fast-path finding has `coverage.complete=false` and reason
  `fast_path_unfinalized_window`: five positive observations support detection,
  but unseen gaps or late evidence may still arrive. Detection does not wait
  for those; this intentionally cannot authorize a benign release.
- Finding ID hashes rule/version, the full identity/mode key, final ingress
  millisecond and sorted evidence IDs. It is stable for retries/checkpoint
  recovery with the same accepted source order and evidence. The same five
  evidence IDs produce the same finding ID even with accepted out-of-order
  arrivals. Different interleavings of independent Kafka source partitions
  can select different groups of five; no globally ordered stream or
  order-independent grouping is claimed.
- Per cluster/mode/broker: at most 10,000 event fingerprints, ten-minute
  processing-time TTL. Canonically identical retries are ignored; conflicting
  payloads under one ID are quarantined. Older replay is subject to the same
  retention/lateness bounds, never unbounded deduplication.
- At most 1,024 recently seen subjects per source allow gap propagation into
  already-open rule windows. This registry also expires after ten minutes.
  Exceeding it rejects the new subject with an explicit capacity error.
- Per subject: at most four unmatched denials; there is no watermark buffer.
  An additional 10,000-entry, ten-minute fingerprint map prevents a repeated
  event identity from counting twice across different brokers.
  Ten minutes idle clears state and emits an explicit expiry error when it
  discards unmatched evidence. Capacity rejection and late arrivals
  are explicit errors and degrade subsequent window completeness.
- Coverage records, incomplete observations and identity/integrity errors
  conservatively taint later observations from the same broker/cluster/mode
  for 60 seconds of ingress time. Findings preserve event coverage reasons.
  A later gap cannot retroactively rewrite an already emitted finding.
- All state is checkpointed. Internal exactly-once checkpoint consistency
  **does not** make outputs or actions exactly once: Kafka sinks are
  **at least once**. Downstream consumers must deduplicate stable finding and
  error IDs. Kafka broker replication, bounded topic retention and ingress
  durable outbox are deployment responsibilities.
- Fast-path rule snapshots use format version 2. Restoring an older buffered
  prototype snapshot fails explicitly rather than silently dropping its state.

Error records contain schema version, deterministic `error_id`, fixed error
`code`, Kafka topic/partition/decimal-string offset, payload SHA-256, nullable
event/cluster/mode identities, and `coverage={complete:false,reasons:[code]}`.
They do not contain raw telemetry, credential-like values or parser exception
text. Original evidence remains in the ingress evidence store; topic/offset and
hash identify malformed records while Kafka retention permits investigation.
The coordinator/monitoring path must consume errors; absence of findings is not
proof of benign behavior.

Tests use actual Flink operator/timer/checkpoint harnesses and build the real
Kafka topology. They cover deduplication/conflicts, identity/mode isolation,
recovery-stable findings, five denials followed by silence, malformed quarantine,
TTL/capacity, out-of-order and late events, recovery guards and coverage.
They do not prove live Kafka TLS connectivity, node replacement,
operator restoration or deployed network enforcement.
