# Grafana dashboards

The processing companion's **Open Grafana** action opens the existing private
Grafana service. Its home page is **Straightjacket / System overview**, with a
dashboard picker linking to the other five views. All panels use real retained
engine data; the bootstrap does not generate sample traffic or fake metrics.

| Dashboard | Questions it answers |
|---|---|
| System overview | What has the engine received? Which sources have payloads? What is still waiting? When was the last receipt? |
| Telemetry delivery | How quickly do records become queryable? Is delay before acceptance or after it? How much traffic is health/lifecycle metadata rather than payloads? |
| Collection coverage | Which gaps, loss reports or collection errors were recorded? What do the separate native, packet and HTTP counters actually report? |
| Detection & review | How many incidents need review, what assessments are recorded, and were action intents created? Which retained processing reports are coverage or attribution notices? |
| Network destinations | Which DNS names, destination IPs and TCP/UDP ports appear most often? Which have explicit policy-drop observations? |
| Node resources | What CPU and working-set memory did both clusters report? Are nodes ready or under pressure, and are the measurements still fresh? |

## Reading the data

- **Recorded telemetry** is selected by default. **Test replays** is a separate
  mode; synthetic replay fixtures never inflate live-source charts.
- Dashboards start at **Last 7 days**, so previous verification runs remain
  visible after a stopped cluster restarts. Select a shorter range when watching
  a live run. Refresh is bounded to one minute or slower.
- **Received / Ready to query / Waiting** on the overview are current retained
  totals, independent of the selected time range. Other charts explicitly use the
  time range. The latest receipt's timestamp exposes idle history rather than
  claiming that collection is active.
- Payloads exclude health, lifecycle and coverage records. HTTP payload records
  are chunks, not requests; Hubble flows are not raw packets.
- Latency starts at collector receipt, not original source-event time.
  Delivery series show the **worst one-minute P95** inside each displayed interval.
  They are not averaged percentiles or a whole-window P95. Negative clock
  differences are excluded from the affected stage and counted as anomalies.
- Gap/coverage report counts are not lost-event totals. Counter tables show the
  **largest reported cumulative counter**, not a sum across samples or sessions.
  Missing samples mean **not reported**, never zero. Even zero observed counters
  do not prove pre-attachment coverage or guaranteed-lossless collection.
- Queue panels are current state across live and replay data. Processing reports
  also include both modes because the stored error records have no mode field.
  Historical coverage/attribution reports are not presented as current failures.
- Incident panels show current state for incidents **created in the selected
  range**, not a transition timeline. Recorded holds and action intents are not
  fresh proof of successful containment. Nothing here issues a workload action.

Network rankings count observations, not unique connection attempts or HTTP
requests. DNS responses are excluded; only explicit `DROPPED` DNS requests count
as blocked domains. NXDOMAIN and other DNS errors are not automatically policy
denials. IP/port rankings use Cilium egress observations, excluding identified
replies; dropped flows often have no reply flag. Different capture points can
report the same attempt. TCP and UDP ports are separate, and destination IPs may
be DNS servers/proxies. No reverse-DNS guess attributes an IP drop to a domain.

Node resources has a one-hour default window. Its current tables expire usage
and conditions after three minutes and expose poll failures, missing measurements
and snapshot-only collection. Percentages use Kubernetes **allocatable** resources;
memory is the metrics-server working set, not total committed memory. Pressure
conditions are not disk utilization or PID counts. One snapshot is one real point,
not manufactured history. Successful polls prune samples older than seven days
and enforce a 150,000-row cap. A stopped sampler does not run retention cleanup.

Kafka consumer lag, live source memberships, VM disk/network throughput and live
Flink checkpoint metrics are not collected into this datasource. Use the processing
companion's network readiness notice and explicit Flink UI for their actual checks.

## Data boundary and performance

`src/straightjacket_engine/grafana_access.sql` installs aggregate-only views.
The `grafana` database role cannot read raw events, evidence references, broker
or Pod identities, case payloads, raw errors or the internal metric indexes.
The requested aggregate network views deliberately expose validated DNS names,
destination IPs and ports; the node views expose node names/pools and measurements.
They do not expose event IDs, Pod UIDs, URLs, headers, bodies or credentials.
Source/mode/category values are bounded; arbitrary report text is never exposed.
Datasource queries run with verified PostgreSQL TLS, a two-connection pool,
a 15-second database statement timeout and a read-only role default.

The compact `engine_metric_events` index stores only the fixed scalar fields
needed for aggregation. It is backfilled from existing immutable events once;
fixed trigger functions update new events, publication acknowledgements and
query receipts within the writers' own transactions. Duplicate events do not
double count. Deleting a query receipt clears its derived state, and deleting an
event cascades to its metric row. The index is not authoritative evidence and is
not granted to Grafana. Network dimensions use a similarly private, transactional
index with event-deletion cascading; they never reparse raw JSON on each dashboard
refresh. Neither index starts a collector or manufactures series.

This avoids repeatedly decompressing large raw JSON records for every panel.
The backfill is additive: it does not rewrite observations or reset queues.
Future ingestion carries the small transactional metric-update cost; scale and
retention qualification remain separate.

## Provisioning and upgrades

Dashboard models and queries live in `src/straightjacket_engine/grafana.py`.
The existing release renderer emits:

- `engine-grafana-dashboards`: six stable-UID JSON dashboard models.
- `engine-grafana-provisioning`: the file provider for the **Straightjacket** folder.
- `engine-grafana-schema`: the reviewed SQL asset for a bounded database upgrade.

Grafana mounts the provider and dashboards read-only. File polling picks up
dashboard changes; home-page/provider mount changes need a reviewed Grafana
rollout. The provider has `disableDeletion: true` and `allowUiUpdates: false`:
unrelated dashboards are untouched, and repository-owned models are updated
through source rather than silently diverging in the UI. Save personal copies
under different UIDs if desired.

Fresh engine initialization installs the same SQL through `initialize_database`.
For an existing deployment, use its existing credentials for a bounded,
fixed-schema migration, preserving all data and grants outside the Grafana role.
Preview and apply only the three ConfigMaps, Grafana's provisioning settings and
the datasource's connection-pool settings. Retain the current anonymous Viewer
flag, verified TLS, admin credentials, datasource UID and persistent volume.
Do **not** run `bootstrap-secrets`, rerun completed initializer Jobs, replace
clusters, reset Grafana's database or apply an unrelated full release for this.

Validation uses real temporary PostgreSQL, including backfill/duplicate/receipt
behavior, privilege denial, loss-counter semantics and every generated SQL query.
Live acceptance additionally checks datasource responses and rendered dashboards.

## Empty dashboards after deployment or rebuild

Grafana does not start collection or forward the workload companion's streams.
A healthy datasource with only replay-producer enrollment has no **Recorded
telemetry** to show. Selecting **Test replays** shows only retained replay
fixtures; changing the time range cannot create live data.

Start the independent broker with the reviewed sources, enroll its exact
workload-cluster/broker identity in the current engine, and run the authenticated
bridge as described in [the source connection guide](E2E.md#6-connect-the-independent-source-broker).
For metadata-only operation, select `network,dns` in `sj collect` and
`--sources network dns` in the engine bridge. Forwarding retained broker records
can populate historical charts before new observations arrive; verify source
timestamps and fresh traffic separately. HTTP, packets and native telemetry
remain separate opt-ins, not prerequisites for these two sources.

**Node resources** needs the independent sampler below, including its scoped
credential in the current database. An old local configuration or a previous
cluster's credential is not proof of setup after a rebuild. Keep the collector,
ingress tunnel, bridge and sampler running independently of both companion apps.
Restart them explicitly after host/cluster shutdown and revalidate identities;
never reset journals or enable workload control to fill dashboards.

## Independent node sampler

`src/straightjacket_engine/node_metrics.py` reads only node inventory,
`metrics.k8s.io` node usage and cluster identity, with pinned kubectl and two
explicit isolated kubeconfigs. Both clusters' system and user pools are included.
It writes compact gauge samples directly to PostgreSQL, separate from the
eight-source Kafka/evidence stream. It neither imports companion code nor starts
from a browser subscription. No Azure monitoring bill, privileged node agent,
cluster write permission or workload credential inside the engine cluster is added.

Prepare an ignored private configuration, for example `.data/node-metrics.json`
under `correlation-engine/`, with `engine` and `workload` objects. Each contains
`context`, `kubeconfig` and `cluster_uid`; paths are relative to that file.
Use actual verified identities, not the terminal's default context. Do not put
passwords in the configuration.

After explicit approval, the following creates only the dedicated database role
and its engine Kubernetes Secret. The dashboard schema must already be migrated.
The writer can read/write its own two metric tables, not raw events or cases.
Existing credentials are never reset; partial setup is visible and can be resumed.

```sh
mise run engine-node-metrics -- --config correlation-engine/.data/node-metrics.json --provision --confirm
mise run engine-node-metrics -- --config correlation-engine/.data/node-metrics.json
```

The second command samples every minute until Ctrl+C. `--once` records a labelled
snapshot instead. Database access uses a fixed temporary loopback PostgreSQL tunnel,
password authentication and full engine-CA TLS verification. The credential stays
in memory; only the public CA uses a temporary file. Each tunnel is closed after
the poll. Anyone else on the local OS can reach the temporary port but still needs
valid PostgreSQL credentials. No browser acknowledgment substitutes for reviewing
this independent collector's setup.
The collector is a separate host process: neither companion app owns it or needs
to remain open. The host and its Kubernetes credentials still need to remain
available; stopping/suspending the host stops collection, not the processing engine.

Collection failures are logged and recorded as unavailable, not zero usage.
Database/tunnel failures stop the sampler visibly; old dashboard readings expire.
Wrong cluster identities stop collection rather than retrying another context.
Stop this process before an approved overnight cluster shutdown. A one-time
bootstrap snapshot does **not** mean continuous collection has been enabled.
