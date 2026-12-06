# Correlation and response engine

Optional independent processing for Straightjacket telemetry:

```text
source bridges -> evidence + PostgreSQL receipts/outbox -> Kafka
  -> Java Flink -> incidents -> deterministic human review
  -> ClickHouse projections / operator APIs / aggregate Grafana dashboards
```

The default is a **separate AKS cluster and Pulumi state** under `infra/`.
The lab, collectors and other consumers do not depend on it.
The [processing companion](../companions/processing/README.md) is another independent localhost
app, not part of the workload companion.

## Build and deploy

From the repository root:

```sh
mise run engine-setup
mise run engine-tools
mise -C correlation-engine install java maven
mise run engine-check
mise run engine-build
```

These commands do not deploy. Follow [infrastructure setup](infra/README.md),
then the [service deployment and E2E runbook](E2E.md).
Build recipes are not published images; deploy reviewed image **digests**.
Preserve existing service Secrets and retained storage during upgrades.

## Current scope

Network and native bridges preserve provenance, durable pending work and explicit
gaps. Flink detects five distinct denied network attempts within 60 seconds.
Other sources are retained/projected, not automatically understood as malicious.
The deterministic judge retains uncertainty for **human review**.

The authorised control adapter can acquire/release its own controller-owned hold.
It cannot release manual/other-incident holds. Errors, restarts and timeouts never
resume workloads. Replay cannot authorise live actions.

Grafana queries aggregate-only views, not raw evidence. Services remain private
and authenticated. Only the control adapter receives workload-cluster credentials;
ingestion/operator authentication belongs to the engine cluster.

Node autoscaling is not service HA. Source implementation, a successful build or
Ready Pods do not prove live collection, detection or containment.
OTLP, richer rules, model adjudication, automatic benign release and policy
proposals remain roadmap work. No evidence is sent to a hosted judge.

[Architecture](ARCHITECTURE.md) · [Contracts](CONTRACTS.md) ·
[Grafana](GRAFANA.md) · [Roadmap](../ROADMAP.md)
