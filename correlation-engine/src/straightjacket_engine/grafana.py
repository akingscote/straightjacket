"""Curated Grafana models; SQL reads only reviewed aggregate views."""

import json
from typing import Any

DATASOURCE = {"type": "grafana-postgresql-datasource", "uid": "engine-postgres"}
FOLDER_UID = "straightjacket"
SOURCES = {
    "activity": ("gVisor guest syscalls", "#5794F2"),
    "runtime": ("Sentry diagnostics", "#8F3BB8"),
    "tetragon": ("Tetragon node events", "#73BF69"),
    "application": ("Application logs", "#FF9830"),
    "network": ("Cilium / Hubble flows", "#F2CC0C"),
    "dns": ("Cilium DNS", "#56A64B"),
    "http": ("Inspected HTTP chunks", "#F2495C"),
    "packets": ("Raw packets", "#B877D9"),
}
LABEL = (
    "CASE source "
    + " ".join(f"WHEN '{source}' THEN '{label}'" for source, (label, _) in SOURCES.items())
    + " ELSE 'Unrecognized source' END"
)
MODE = "mode = ${mode:sqlstring}"
WINDOW = "$__timeFilter(bucket)"
SELECTED = "source IN (${source:sqlstring})"
COUNTER_LABEL = (
    "CASE counter WHEN 'native_upstream_dropped' THEN 'Native upstream drops' "
    "WHEN 'native_collector_dropped' THEN 'Native collector drops' "
    "WHEN 'packet_socket_drops' THEN 'Packet socket drops' "
    "WHEN 'packet_collector_dropped' THEN 'Packet collector drops' "
    "WHEN 'packet_truncated' THEN 'Truncated packets' "
    "WHEN 'http_collector_dropped' THEN 'HTTP collector drops' END"
)


def target(query: str, *, series: bool = False) -> dict[str, Any]:
    return {
        "refId": "A",
        "datasource": DATASOURCE,
        "rawSql": query,
        "rawQuery": True,
        "editorMode": "code",
        "format": "time_series" if series else "table",
    }


def panel(
    identifier: int,
    title: str,
    kind: str,
    query: str,
    x: int,
    y: int,
    width: int,
    height: int,
    description: str,
    *,
    unit: str = "short",
    no_value: str = "Not reported",
) -> dict[str, Any]:
    options: dict[str, Any]
    defaults: dict[str, Any] = {
        "unit": "locale" if unit == "short" and kind in ("stat", "table") else unit,
        "decimals": 0 if unit == "short" else 2,
        "noValue": no_value,
        "color": {"mode": "palette-classic"},
    }
    if kind == "stat":
        options = {
            "reduceOptions": {"values": False, "calcs": ["lastNotNull"], "fields": ""},
            "orientation": "horizontal",
            "textMode": "auto",
            "colorMode": "none",
            "graphMode": "none",
            "justifyMode": "auto",
            "wideLayout": True,
        }
    elif kind == "timeseries":
        defaults["custom"] = {
            "drawStyle": "bars",
            "lineInterpolation": "linear",
            "lineWidth": 1,
            "fillOpacity": 35,
            "spanNulls": False,
            "showPoints": "never",
            "axisLabel": "",
            "axisPlacement": "auto",
        }
        options = {
            "legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
            "tooltip": {"mode": "multi", "sort": "desc"},
        }
    elif kind == "barchart":
        options = {
            "orientation": "horizontal",
            "showValue": "always",
            "stacking": "none",
            "groupWidth": 0.7,
            "barWidth": 0.8,
            "legend": {"showLegend": False},
            "tooltip": {"mode": "single"},
            "xTickLabelRotation": 0,
        }
    else:
        options = {"showHeader": True, "cellHeight": "md", "footer": {"show": False}}
    return {
        "id": identifier,
        "title": title,
        "type": kind,
        "description": description,
        "gridPos": {"x": x, "y": y, "w": width, "h": height},
        "datasource": DATASOURCE,
        "targets": [target(query, series=kind == "timeseries")],
        "fieldConfig": {
            "defaults": defaults,
            "overrides": [
                {
                    "matcher": {"id": "byType", "options": "time"},
                    "properties": [{"id": "unit", "value": "dateTimeAsIso"}],
                },
                *[
                    {
                        "matcher": {"id": "byName", "options": label},
                        "properties": [
                            {"id": "color", "value": {"mode": "fixed", "fixedColor": color}}
                        ],
                    }
                    for label, color in SOURCES.values()
                ],
            ],
        },
        "options": options,
    }


def text(identifier: int, title: str, content: str, y: int, height: int = 3) -> dict[str, Any]:
    return {
        "id": identifier,
        "title": title,
        "type": "text",
        "gridPos": {"x": 0, "y": y, "w": 24, "h": height},
        "options": {"mode": "markdown", "content": content},
    }


def dashboard(uid: str, title: str, description: str, *, sources: bool = False) -> dict[str, Any]:
    variables: list[dict[str, Any]] = [
        {
            "name": "mode",
            "label": "Data",
            "type": "custom",
            "query": "Recorded telemetry : live,Test replays : replay",
            "current": {"text": "Recorded telemetry", "value": "live"},
            "options": [
                {"text": "Recorded telemetry", "value": "live", "selected": True},
                {"text": "Test replays", "value": "replay", "selected": False},
            ],
            "includeAll": False,
            "multi": False,
        }
    ]
    if sources:
        variables.append(
            {
                "name": "source",
                "label": "Sources",
                "type": "custom",
                "query": ",".join(f"{label} : {key}" for key, (label, _) in SOURCES.items()),
                "current": {"text": ["All"], "value": ["$__all"]},
                "options": [
                    {"text": label, "value": key, "selected": False}
                    for key, (label, _) in SOURCES.items()
                ],
                "includeAll": True,
                "multi": True,
            }
        )
    return {
        "id": None,
        "uid": uid,
        "title": title,
        "description": description,
        "schemaVersion": 41,
        "version": 1,
        "editable": False,
        "tags": ["straightjacket", "engine", "provisioned"],
        "timezone": "browser",
        "time": {"from": "now-7d", "to": "now"},
        "refresh": "1m",
        "timepicker": {"refresh_intervals": ["1m", "5m", "15m", "1h"]},
        "templating": {"list": variables},
        "annotations": {"list": []},
        "links": [
            {
                "type": "dashboards",
                "tags": ["straightjacket"],
                "asDropdown": True,
                "title": "Straightjacket dashboards",
                "includeVars": True,
                "keepTime": True,
            },
            {
                "type": "link",
                "title": "Processing companion",
                "url": "http://127.0.0.1:8001",
                "targetBlank": True,
            },
            {
                "type": "link",
                "title": "Workload companion",
                "url": "http://127.0.0.1:8000",
                "targetBlank": True,
            },
        ],
        "panels": [],
    }


def dashboards() -> dict[str, dict[str, Any]]:
    overview = dashboard(
        "sj-overview",
        "Straightjacket / System overview",
        "Real retained telemetry and current work queues. No synthetic data or raw evidence.",
    )
    overview["panels"] = [
        text(
            1,
            "From sandbox to searchable evidence",
            "**Workload lab → independent collectors → engine → query storage.** "
            "Use the Data selector to keep real telemetry separate from test replays. "
            "Retained totals survive shutdowns; an old receipt means idle history, not active "
            "capture.",
            0,
        ),
        panel(
            2,
            "Retained records",
            "stat",
            f'SELECT coalesce(sum(received),0) AS "Received", coalesce(sum(queryable),0) AS '
            f'"Ready to query", '
            f'coalesce(sum(waiting),0) AS "Waiting" FROM engine_grafana_sources WHERE {MODE}',
            0,
            3,
            16,
            5,
            "Current totals across retained history, not just the selected time range. "
            "Includes health and lifecycle records.",
        ),
        panel(
            3,
            "Latest received record",
            "stat",
            f'SELECT extract(epoch FROM max(latest_received_at))*1000 AS "Last received" FROM '
            f"engine_grafana_sources WHERE {MODE}",
            16,
            3,
            8,
            5,
            "Timestamp of the latest stored record. An old timestamp is not a live connection.",
            unit="dateTimeAsIso",
        ),
        panel(
            4,
            "Payload records received",
            "timeseries",
            f"SELECT $__timeGroupAlias(bucket,$__interval), {LABEL} AS metric, "
            f"sum(payload_records)::double precision AS value "
            f"FROM engine_grafana_signal_minutes WHERE {WINDOW} AND {MODE} GROUP BY 1,2 ORDER BY 1",
            0,
            8,
            14,
            9,
            "Actual payloads per displayed interval. Excludes health, lifecycle and coverage "
            "records. Empty periods are not filled with invented samples.",
        ),
        panel(
            5,
            "Retained payloads by source",
            "barchart",
            f'SELECT {LABEL} AS "Source", payload_records AS "Payload records" FROM '
            f"engine_grafana_sources WHERE {MODE} ORDER BY payload_records DESC",
            14,
            8,
            10,
            9,
            "Current retained payload totals. HTTP records are chunks, not requests; flows are "
            "not packets.",
        ),
        panel(
            6,
            "Current work queues · all data",
            "table",
            'SELECT stage AS "Stage", pending AS "Waiting", '
            'round(extract(epoch FROM now()-oldest_pending_at)) AS "Oldest waiting (seconds)" '
            "FROM engine_grafana_pipeline ORDER BY stage",
            0,
            29,
            24,
            6,
            "Current pending work across live and replay data. Empty queues do not prove "
            "collectors are running. No queue-history series is collected.",
            no_value="None waiting",
        ),
        panel(
            7,
            "Source progress · retained history",
            "table",
            f'SELECT {LABEL} AS "Source", received AS "Received", queryable AS "Ready to '
            f'query", waiting AS "Waiting", '
            f'payload_records AS "Payloads", latest_received_at AS "Last received" FROM '
            f"engine_grafana_sources WHERE {MODE} ORDER BY source",
            0,
            17,
            24,
            12,
            "A source absent from this table has no retained records in this mode. Query "
            "readiness is not a guarantee of upstream delivery.",
        ),
        text(
            8,
            "What this view does not measure",
            "These dashboards read **aggregate PostgreSQL receipts and state**, not raw log "
            "messages. "
            "Node resources has separate measured CPU/memory data. These panels do not measure "
            "Kafka consumer lag, live collector membership or Calico enforcement. "
            "Use the processing companion's network notice and the Flink UI for their actual "
            "checks. "
            "No dashboard starts capture or changes workload controls.",
            35,
            4,
        ),
    ]

    delivery = dashboard(
        "sj-delivery",
        "Straightjacket / Telemetry delivery",
        "Receipt throughput, searchable output and measured delivery delays.",
        sources=True,
    )
    scope = f"{WINDOW} AND {MODE} AND {SELECTED}"
    delivery["panels"] = [
        text(
            1,
            "Where time is spent",
            "Latency starts at **collector receipt**, not the original syscall or packet time. "
            "P95 series show the **worst one-minute P95** inside each displayed interval; "
            "they are not an average of percentiles or a whole-window P95. Missing samples "
            "stay unknown.",
            0,
            4,
        ),
        panel(
            2,
            "Records received",
            "timeseries",
            f"SELECT $__timeGroupAlias(bucket,$__interval), {LABEL} AS metric, "
            f"sum(received)::double precision AS value "
            f"FROM engine_grafana_signal_minutes WHERE {scope} GROUP BY 1,2 ORDER BY 1",
            0,
            4,
            12,
            8,
            "Records grouped by engine acceptance time, including source health and lifecycle "
            "messages.",
        ),
        panel(
            3,
            "Records made queryable",
            "timeseries",
            f"SELECT $__timeGroupAlias(bucket,$__interval), {LABEL} AS metric, "
            f"sum(queryable)::double precision AS value "
            f"FROM engine_grafana_projection_minutes WHERE {scope} GROUP BY 1,2 ORDER BY 1",
            12,
            4,
            12,
            8,
            "Records grouped by their actual query-receipt timestamp, not their acceptance bucket.",
        ),
        panel(
            4,
            "Collector receipt → query storage",
            "timeseries",
            f"SELECT $__timeGroupAlias(bucket,$__interval), {LABEL} AS metric, "
            f"max(query_p95_seconds)::double precision AS value "
            f"FROM engine_grafana_signal_minutes WHERE {scope} GROUP BY 1,2 ORDER BY 1",
            0,
            12,
            12,
            8,
            "Worst one-minute P95, grouped by engine acceptance cohort. Negative clock "
            "differences are excluded and counted below.",
            unit="s",
        ),
        panel(
            5,
            "Collector receipt → engine acceptance",
            "timeseries",
            f"SELECT $__timeGroupAlias(bucket,$__interval), {LABEL} AS metric, "
            f"max(ingress_p95_seconds)::double precision AS value "
            f"FROM engine_grafana_signal_minutes WHERE {scope} GROUP BY 1,2 ORDER BY 1",
            12,
            12,
            12,
            8,
            "Worst one-minute P95 before durable acceptance. Includes source queue and "
            "transport delay, not source-event time.",
            unit="s",
        ),
        panel(
            6,
            "Engine acceptance → query storage",
            "timeseries",
            f"SELECT $__timeGroupAlias(bucket,$__interval), {LABEL} AS metric, "
            f"max(processing_p95_seconds)::double precision AS value "
            f"FROM engine_grafana_signal_minutes WHERE {scope} GROUP BY 1,2 ORDER BY 1",
            0,
            20,
            24,
            8,
            "Worst one-minute P95 through outbox, Kafka and query projection. Does not isolate "
            "Kafka or Flink stage latency.",
            unit="s",
        ),
        panel(
            7,
            "Record mix in this time range",
            "table",
            f'SELECT {LABEL} AS "Source", sum(payload_records)::bigint AS "Payloads", '
            f'sum(health_records)::bigint AS "Health", sum(lifecycle_records)::bigint AS '
            f'"Lifecycle", '
            f'sum(coverage_records)::bigint AS "Coverage", sum(latency_samples)::bigint AS '
            f'"Latency samples", '
            f'sum(clock_anomalies)::bigint AS "Clock anomalies" FROM engine_grafana_signal_minutes '
            f"WHERE {scope} GROUP BY source ORDER BY source",
            0,
            28,
            24,
            12,
            "Distinguish useful payloads from health/lifecycle traffic. Clock anomalies are "
            "negative receipt/acceptance/projection differences, not dropped events.",
        ),
    ]

    coverage = dashboard(
        "sj-coverage",
        "Straightjacket / Collection coverage",
        "Explicit gaps and separately reported loss counters; never a losslessness claim.",
        sources=True,
    )
    coverage["panels"] = [
        text(
            1,
            "Gaps are not dropped-event totals",
            "A **gap** may mean collection started after the workload, or a reconnect could "
            "not prove continuity. "
            "Upstream, collector and replay loss are separate. Counter panels show the "
            "**largest reported cumulative counter**, "
            "not sums across sessions. No sample means **not reported**, never zero.",
            0,
            4,
        ),
        panel(
            2,
            "Coverage and loss reports",
            "timeseries",
            f"SELECT $__timeGroupAlias(bucket,$__interval), notice AS metric, "
            f"sum(reports)::double precision AS value "
            f"FROM engine_grafana_notice_minutes WHERE {scope} GROUP BY 1,2 ORDER BY 1",
            0,
            4,
            14,
            9,
            "Counts of report records by kind. One report is not necessarily one lost event.",
        ),
        panel(
            3,
            "Reports by source and kind",
            "table",
            f'SELECT {LABEL} AS "Source", notice AS "Report kind", sum(reports)::bigint AS '
            f'"Reports" '
            f"FROM engine_grafana_notice_minutes WHERE {scope} GROUP BY source,notice ORDER BY "
            f"source,notice",
            14,
            4,
            10,
            9,
            "Actual recorded notices in the selected range. Generic coverage includes normal "
            "stop records; it is not automatically an error.",
        ),
        panel(
            4,
            "Native runtime and guest counters",
            "table",
            f'SELECT {LABEL} AS "Source", {COUNTER_LABEL} AS "Counter", '
            f'max(largest_reported_counter) AS "Peak counter", '
            f'sum(samples)::bigint AS "Samples", max(bucket) AS "Last sampled minute" FROM '
            f"engine_grafana_counter_minutes "
            f"WHERE {scope} AND counter IN ('native_upstream_dropped','native_collector_dropped') "
            f"GROUP BY source,counter ORDER BY source,counter",
            0,
            13,
            24,
            7,
            "Native upstream loss and bridge collector loss are separate cumulative counters. "
            "Zero observed counters do not attest pre-attachment coverage.",
        ),
        panel(
            5,
            "Packet and HTTP counters",
            "table",
            f'SELECT {LABEL} AS "Source", {COUNTER_LABEL} AS "Counter", '
            f'max(largest_reported_counter) AS "Peak counter", '
            f'sum(samples)::bigint AS "Samples", max(bucket) AS "Last sampled minute" FROM '
            f"engine_grafana_counter_minutes "
            f"WHERE {scope} AND counter IN "
            "('packet_socket_drops','packet_collector_dropped',"
            "'packet_truncated','http_collector_dropped') "
            f"GROUP BY source,counter ORDER BY source,counter",
            0,
            20,
            24,
            8,
            "AF_PACKET socket drops, packet output-queue drops, truncation and HTTP collector "
            "drops are different measurements.",
        ),
        text(
            6,
            "Limits of this view",
            "This is retained coverage evidence, not a live capture controller. Kubernetes "
            "log-follow cannot attest lossless history. "
            "Packet socket counters do not cover every earlier network drop point. HTTP chunks "
            "are inspected HTTP, not arbitrary TLS decryption. "
            "Counters can reset with a new capture; the largest value is not a fleet-wide loss "
            "total.",
            28,
            4,
        ),
    ]

    review = dashboard(
        "sj-review",
        "Straightjacket / Detection & review",
        "Aggregate detection and human-review state without case payloads or control buttons.",
    )
    review["panels"] = [
        text(
            1,
            "Observations are not verdicts",
            "The current detector looks for repeated denied network attempts. A finding is a "
            "candidate for review, not proof of malicious activity. "
            "The deterministic judge retains uncertainty; **nothing here authorizes pause or "
            "resume**. "
            "State charts show current state for incidents created in the selected range, not "
            "a historical transition timeline.",
            0,
            4,
        ),
        panel(
            2,
            "Incidents created in range",
            "stat",
            f'SELECT coalesce(sum(incidents),0) AS "Incidents", coalesce(sum(acknowledged),0) '
            f'AS "Acknowledged", '
            f'coalesce(sum(recorded_holds),0) AS "Recorded holds" FROM '
            f"engine_grafana_incident_minutes WHERE {WINDOW} AND {MODE}",
            0,
            4,
            14,
            5,
            "Recorded hold metadata is not a fresh controller confirmation. Zero actions or "
            "holds does not prove automatic control is disabled.",
        ),
        panel(
            3,
            "Action intents created in range",
            "stat",
            f'SELECT coalesce(sum(actions),0) AS "Action intents" FROM '
            f"engine_grafana_action_minutes WHERE {WINDOW} AND {MODE}",
            14,
            4,
            10,
            5,
            "Stored intents, not proof of successful containment. Mode follows the incident; "
            "no action controls are offered.",
        ),
        panel(
            4,
            "Current review states",
            "table",
            f'SELECT state AS "State", severity AS "Severity", verdict AS "Assessment", '
            f'sum(incidents)::bigint AS "Incidents", sum(complete_evidence)::bigint AS '
            f'"Complete evidence" '
            f"FROM engine_grafana_incident_minutes WHERE {WINDOW} AND {MODE} GROUP BY "
            f"state,severity,verdict ORDER BY state,severity",
            0,
            9,
            24,
            6,
            "Complete evidence is the incident's recorded assessment, not guaranteed "
            "completeness of upstream collection.",
        ),
        panel(
            5,
            "Action states",
            "table",
            f'SELECT kind AS "Action", state AS "State", sum(actions)::bigint AS "Intents" '
            f"FROM engine_grafana_action_minutes WHERE {WINDOW} AND {MODE} GROUP BY kind,state "
            f"ORDER BY kind,state",
            0,
            15,
            24,
            5,
            "Empty results mean no recorded intents in this range. They are not a "
            "controller-health check.",
            no_value="No action intents in this time range",
        ),
        panel(
            6,
            "Processing reports · all data",
            "timeseries",
            f"SELECT $__timeGroupAlias(bucket,$__interval), category AS metric, "
            f"sum(reports)::double precision AS value "
            f"FROM engine_grafana_report_minutes WHERE {WINDOW} GROUP BY 1,2 ORDER BY 1",
            0,
            20,
            14,
            9,
            "Retained reports from the errors table include coverage, attribution and timing "
            "notices. Mode is not recorded on those reports, so this panel includes live and "
            "replay data.",
        ),
        panel(
            7,
            "Report categories · all data",
            "table",
            f'SELECT component AS "Component", category AS "Category", sum(reports)::bigint AS '
            f'"Reports" '
            f"FROM engine_grafana_report_minutes WHERE {WINDOW} GROUP BY component,category "
            f"ORDER BY sum(reports) DESC",
            14,
            20,
            10,
            9,
            "Only fixed categories are exposed. Raw error reasons, identities, log messages "
            "and case evidence are not available to the Grafana role.",
        ),
    ]
    return {
        f"{value['uid']}.json": value
        for value in (overview, delivery, coverage, review, network_dashboard(), nodes_dashboard())
    }


def network_dashboard() -> dict[str, Any]:
    result = dashboard(
        "sj-network",
        "Straightjacket / Network destinations",
        "Top DNS names, destination IPs and ports, with separately observed policy drops.",
    )
    flows = f"{WINDOW} AND {MODE} AND direction='EGRESS' AND reply IS DISTINCT FROM true"
    dns = f"{WINDOW} AND {MODE} AND dns_type='REQUEST'"
    result["panels"] = [
        text(
            1,
            "Where workloads tried to connect",
            "**DNS requests and Cilium egress observations**, not unique connections or "
            "HTTP request counts. Known reply flows are excluded; drops often have no reply "
            "flag. One attempt can produce several observations. Blocked domains below are "
            "**observed DNS policy drops**, not guesses from an IP address.",
            0,
            4,
        ),
        panel(
            2,
            "Egress observations",
            "stat",
            'SELECT coalesce(sum(records),0) AS "Observed", '
            "coalesce(sum(records) FILTER (WHERE verdict='DROPPED'),0) AS \"Blocked\", "
            "coalesce(sum(records) FILTER (WHERE verdict='REDIRECTED'),0) AS \"Redirected\" "
            f"FROM engine_grafana_network_minutes WHERE {flows}",
            0,
            4,
            12,
            5,
            "Recorded Hubble observations. Forwarding or proxy redirection does not prove "
            "the destination accepted a connection. Different observation points can overlap.",
        ),
        panel(
            3,
            "DNS requests",
            "stat",
            'SELECT coalesce(sum(records),0) AS "Observed", '
            "coalesce(sum(records) FILTER (WHERE verdict='DROPPED'),0) AS \"Blocked\", "
            'coalesce(sum(records) FILTER (WHERE domain IS NULL),0) AS "Unusable name" '
            f"FROM engine_grafana_dns_minutes WHERE {dns}",
            12,
            4,
            12,
            5,
            "REQUEST records only; responses do not double the count. DNS caching means "
            "these counts are not web-request frequency. Missing/malformed names are not ranked.",
        ),
    ]
    for identifier, title, relation, key, label, scope, position, blocked in (
        (4, "Top domains · DNS requests", "dns", "domain", "Domain", dns, (0, 9), False),
        (5, "Top blocked domains · DNS policy", "dns", "domain", "Domain", dns, (12, 9), True),
        (
            6,
            "Top destination IPs",
            "network",
            "destination_ip",
            "Destination IP",
            flows,
            (0, 20),
            False,
        ),
        (
            7,
            "Top blocked destination IPs",
            "network",
            "destination_ip",
            "Destination IP",
            flows,
            (12, 20),
            True,
        ),
        (8, "Top destination ports", "network", "destination_port", "Port", flows, (0, 31), False),
        (
            9,
            "Top blocked destination ports",
            "network",
            "destination_port",
            "Port",
            flows,
            (12, 31),
            True,
        ),
    ):
        protocol = 'protocol AS "Protocol", ' if key == "destination_port" else ""
        group = f"{key},protocol" if protocol else key
        condition = " AND verdict='DROPPED'" if blocked else ""
        count_label = "DNS requests" if relation == "dns" else "Flow observations"
        result["panels"].append(
            panel(
                identifier,
                title,
                "table",
                f'SELECT {key} AS "{label}", {protocol}'
                f'sum(records)::bigint AS "{count_label}" '
                f"FROM engine_grafana_{relation}_minutes WHERE {scope} "
                f"AND {key} IS NOT NULL{condition} GROUP BY {group} "
                f"ORDER BY sum(records) DESC,{group} LIMIT 20",
                *position,
                12,
                11,
                "Top 20 in the selected time range and data mode. "
                + (
                    "Only explicit DROPPED verdicts; DNS errors alone are not policy blocks."
                    if blocked
                    else "Includes every observed verdict, including drops and redirects."
                ),
                no_value="No matching observations",
            )
        )
        if protocol:
            result["panels"][-1]["fieldConfig"]["overrides"].append(
                {
                    "matcher": {"id": "byName", "options": "Port"},
                    "properties": [{"id": "unit", "value": "none"}],
                }
            )
        if key == "domain":
            result["panels"][-1]["fieldConfig"]["overrides"].append(
                {
                    "matcher": {"id": "byName", "options": "Domain"},
                    "properties": [{"id": "custom.width", "value": 450}],
                }
            )
    result["panels"].append(
        text(
            10,
            "Reading the rankings",
            "Ports are grouped by transport: TCP/443 and UDP/443 are different entries. "
            "IP rankings contain observed destination addresses, which can include DNS "
            "servers or proxies. Domains are normalized DNS names; URLs, headers and bodies "
            "are never exposed. A blocked IP does not identify a blocked domain, and NXDOMAIN "
            "is not itself a policy denial.",
            42,
            4,
        )
    )
    return result


def nodes_dashboard() -> dict[str, Any]:
    result = dashboard(
        "sj-nodes",
        "Straightjacket / Node resources",
        "Measured CPU, working-set memory, allocatable capacity and node conditions "
        "for both clusters.",
    )
    result["time"] = {"from": "now-1h", "to": "now"}
    result["templating"]["list"] = [
        {
            "name": "cluster",
            "label": "Clusters",
            "type": "custom",
            "query": "Workload lab : workload,Processing engine : engine",
            "current": {"text": ["All"], "value": ["$__all"]},
            "options": [
                {"text": "Workload lab", "value": "workload", "selected": False},
                {"text": "Processing engine", "value": "engine", "selected": False},
            ],
            "includeAll": True,
            "multi": True,
        }
    ]
    selected = "cluster IN (${cluster:sqlstring})"
    result["panels"] = [
        text(
            1,
            "Real node measurements",
            "**CPU usage and memory working set** come from Kubernetes metrics-server. "
            "Percentages use allocatable capacity, not VM size. Current measurements expire "
            "after three minutes; missing data is not zero. Collection below distinguishes "
            "an independent continuous sampler from a **one-time snapshot**.",
            0,
            4,
        ),
        panel(
            2,
            "Collection and freshness",
            "table",
            'SELECT cluster AS "Cluster", '
            "CASE collection WHEN 'snapshot' THEN 'Snapshot only' "
            'ELSE \'Continuous sampler\' END AS "Collection", state AS "Status", '
            'nodes AS "Nodes", measured AS "Measured", checked_at AS "Last poll", '
            'reason AS "Detail" FROM engine_grafana_node_collection '
            f"WHERE {selected} ORDER BY cluster",
            0,
            4,
            24,
            5,
            "Current collector status, independent of dashboard time range. Stale or failed "
            "polls are not healthy connections; an open browser starts no collection.",
        ),
        panel(
            3,
            "Latest node usage",
            "table",
            'SELECT cluster AS "Cluster", node_name AS "Node", pool AS "Pool", '
            'freshness AS "Freshness", cpu_cores AS "CPU cores", '
            '100*cpu_cores/cpu_allocatable AS "CPU %", '
            'memory_bytes AS "Memory", '
            '100*memory_bytes::double precision/memory_allocatable AS "Memory %", '
            'metrics_at AS "Measured at" FROM engine_grafana_nodes '
            f"WHERE {selected} ORDER BY cluster,node_name",
            0,
            9,
            24,
            11,
            "Latest inventory, not the historical time range. Unavailable/stale usage stays "
            "blank. Allocatable percentages can exceed 100% because reserved system capacity "
            "is excluded from the denominator.",
            no_value="Not fresh",
        ),
        panel(
            4,
            "Node readiness and pressure",
            "table",
            'SELECT cluster AS "Cluster",node_name AS "Node", '
            "CASE ready WHEN true THEN 'Ready' WHEN false THEN 'Not ready' "
            "ELSE 'Unknown' END AS \"Ready\", "
            + ", ".join(
                f"CASE {column} WHEN true THEN 'Pressure' WHEN false THEN 'No pressure' "
                f"ELSE 'Unknown' END AS \"{label}\""
                for column, label in (
                    ("memory_pressure", "Memory"),
                    ("disk_pressure", "Disk"),
                    ("pid_pressure", "PIDs"),
                )
            )
            + f',captured_at AS "Sample time" FROM engine_grafana_nodes WHERE {selected} '
            "ORDER BY cluster,node_name",
            0,
            20,
            24,
            10,
            "Kubernetes node conditions, not disk utilization or process counts. Conditions "
            "become Unknown when the inventory poll fails or is more than three minutes old.",
        ),
    ]
    for identifier, title, column, x in (
        (5, "CPU / allocatable over time", "cpu_percent", 0),
        (6, "Memory / allocatable over time", "memory_percent", 12),
    ):
        chart = panel(
            identifier,
            title,
            "timeseries",
            "SELECT $__timeGroupAlias(bucket,$__interval),cluster||' / '||node_name AS metric,"
            f"avg({column})::double precision AS value FROM engine_grafana_node_minutes "
            f"WHERE {WINDOW} AND {selected} GROUP BY 1,2 ORDER BY 1",
            x,
            30,
            12,
            9,
            "Mean of measured minute samples within each displayed interval. Gaps remain "
            "gaps; one snapshot does not manufacture a historical series.",
            unit="percent",
        )
        chart["fieldConfig"]["defaults"]["custom"].update(
            drawStyle="line", lineWidth=2, fillOpacity=10, showPoints="always"
        )
        result["panels"].append(chart)
    usage = result["panels"][2]
    for name, unit in (
        ("CPU cores", "none"),
        ("CPU %", "percent"),
        ("Memory", "bytes"),
        ("Memory %", "percent"),
    ):
        usage["fieldConfig"]["overrides"].append(
            {
                "matcher": {"id": "byName", "options": name},
                "properties": [{"id": "unit", "value": unit}, {"id": "decimals", "value": 2}],
            }
        )
    for name, width in (
        ("Cluster", 85),
        ("Node", 285),
        ("Pool", 85),
        ("Freshness", 100),
        ("CPU cores", 90),
        ("CPU %", 90),
        ("Memory", 130),
        ("Memory %", 95),
        ("Measured at", 175),
    ):
        usage["fieldConfig"]["overrides"].append(
            {
                "matcher": {"id": "byName", "options": name},
                "properties": [{"id": "custom.width", "value": width}],
            }
        )
    for item in result["panels"][3:4]:
        item["fieldConfig"]["overrides"].append(
            {
                "matcher": {"id": "byName", "options": "Node"},
                "properties": [{"id": "custom.width", "value": 300}],
            }
        )
    result["panels"].append(
        text(
            7,
            "Scope",
            "Both clusters include their system nodes. These are resource measurements, "
            "not gVisor syscalls, Tetragon events or application logs. No paid Azure monitoring "
            "or node agent is enabled. Node metric history is bounded to seven days and "
            "150,000 samples; VM disk/network throughput needs a separate reviewed source.",
            39,
            4,
        )
    )
    return result


def provisioning() -> dict[str, Any]:
    return {
        "apiVersion": 1,
        "providers": [
            {
                "name": "straightjacket",
                "orgId": 1,
                "folder": "Straightjacket",
                "folderUid": FOLDER_UID,
                "type": "file",
                "disableDeletion": True,
                "allowUiUpdates": False,
                "updateIntervalSeconds": 60,
                "options": {"path": "/etc/grafana/straightjacket-dashboards"},
            }
        ],
    }


def dashboard_files() -> dict[str, str]:
    return {
        name: json.dumps(value, separators=(",", ":"), ensure_ascii=True)
        for name, value in dashboards().items()
    }
