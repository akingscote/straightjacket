REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM grafana;
GRANT USAGE ON SCHEMA public TO grafana;
CREATE OR REPLACE VIEW engine_operational_metrics WITH (security_barrier=true) AS
  SELECT 'incidents'::text AS metric, count(*)::bigint AS value FROM incidents
  UNION ALL
  SELECT 'pending_outbox', count(*) FROM outbox WHERE published_at IS NULL
  UNION ALL
  SELECT 'pipeline_errors', count(*) FROM errors
  UNION ALL
  SELECT 'pending_actions', count(*) FROM actions WHERE state = 'pending'
  UNION ALL
  SELECT 'query_projections', count(*) FROM query_receipts;
GRANT SELECT ON engine_operational_metrics TO grafana;

-- Only aggregate outputs below are granted. No raw fields or record identifiers
-- cross the Grafana boundary, including through arbitrary datasource queries.
CREATE TABLE IF NOT EXISTS engine_metric_events (
  event_id text PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
  received_at timestamptz NOT NULL,
  projected_at timestamptz,
  published_at timestamptz,
  source text NOT NULL,
  mode text NOT NULL,
  record_class text NOT NULL,
  notice text,
  collector_received_seconds numeric,
  counters jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS engine_metric_events_received ON engine_metric_events(received_at);
CREATE INDEX IF NOT EXISTS engine_metric_events_projected ON engine_metric_events(projected_at)
  WHERE projected_at IS NOT NULL;

CREATE OR REPLACE VIEW engine_grafana_event_projection AS
SELECT e.id AS event_id,
       e.created_at AS received_at,
       q.projected_at,
       o.published_at,
       CASE WHEN e.data->'source_position'->>'source' IN
         ('activity','runtime','tetragon','application','network','dns','http','packets')
         THEN e.data->'source_position'->>'source' ELSE 'unknown' END AS source,
       CASE WHEN e.data->>'mode' IN ('live','replay') THEN e.data->>'mode'
         ELSE 'unknown' END AS mode,
       CASE WHEN e.data->'facts'->>'kind' IN
         ('guest-syscall','runtime-log','tetragon-event','application-log',
          'flow','dns','packet','record-chunk') THEN 'payload'
         WHEN e.data->>'signal'='coverage' THEN 'coverage'
         WHEN e.data->'facts'->>'kind'='health' THEN 'health'
         ELSE 'lifecycle' END AS record_class,
       CASE WHEN e.data->'facts'->>'kind' IN
         ('upstream-loss','collector-loss','replay-loss','gap','error','control-error','reconnect')
         THEN e.data->'facts'->>'kind'
         WHEN e.data->>'signal'='coverage' THEN 'coverage'
         ELSE NULL END AS notice,
       CASE WHEN e.data->>'observed_time_ns' ~ '^[0-9]{1,19}$'
         THEN (e.data->>'observed_time_ns')::numeric / 1000000000
         ELSE NULL END AS collector_received_seconds,
       jsonb_strip_nulls(jsonb_build_object(
         'native_upstream_dropped',e.data#>>'{facts,origin,details,upstream_dropped_total}',
         'native_collector_dropped',e.data#>>'{facts,origin,details,collector_dropped}',
         'packet_socket_drops',CASE WHEN e.data#>>'{source_position,source}'='packets'
           THEN e.data#>>'{facts,kernel_socket_drops}' END,
         'packet_collector_dropped',CASE WHEN e.data#>>'{source_position,source}'='packets'
           THEN e.data#>>'{facts,collector_dropped}' END,
         'packet_truncated',CASE WHEN e.data#>>'{source_position,source}'='packets'
           THEN e.data#>>'{facts,truncated_packets}' END,
         'http_collector_dropped',CASE WHEN e.data#>>'{source_position,source}'='http'
           THEN e.data#>>'{facts,dropped}' END
       )) AS counters
FROM events e
LEFT JOIN query_receipts q ON q.event_id=e.id
LEFT JOIN outbox o ON o.topic='sj.observations.v1' AND o.key=e.id;

CREATE OR REPLACE FUNCTION engine_metric_event_insert() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
  INSERT INTO public.engine_metric_events
    SELECT * FROM public.engine_grafana_event_projection WHERE event_id=NEW.id
    ON CONFLICT(event_id) DO NOTHING;
  RETURN NEW;
END $$;
CREATE OR REPLACE FUNCTION engine_metric_query_receipt() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
  IF TG_OP='DELETE' THEN
    UPDATE public.engine_metric_events SET projected_at=NULL WHERE event_id=OLD.event_id;
    RETURN OLD;
  END IF;
  UPDATE public.engine_metric_events SET projected_at=NEW.projected_at WHERE event_id=NEW.event_id;
  RETURN NEW;
END $$;
CREATE OR REPLACE FUNCTION engine_metric_publication() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
  UPDATE public.engine_metric_events SET published_at=NEW.published_at WHERE event_id=NEW.key;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION engine_metric_event_insert(),engine_metric_query_receipt(),
  engine_metric_publication() FROM PUBLIC,grafana;
CREATE OR REPLACE TRIGGER engine_metric_event_insert AFTER INSERT ON events
  FOR EACH ROW EXECUTE FUNCTION engine_metric_event_insert();
CREATE OR REPLACE TRIGGER engine_metric_query_receipt AFTER INSERT OR UPDATE OR DELETE ON query_receipts
  FOR EACH ROW EXECUTE FUNCTION engine_metric_query_receipt();
CREATE OR REPLACE TRIGGER engine_metric_publication AFTER UPDATE OF published_at ON outbox
  FOR EACH ROW WHEN (NEW.topic='sj.observations.v1')
  EXECUTE FUNCTION engine_metric_publication();

-- Backfill missing immutable events once; later receipts/publications stay in the
-- writers' own transactions. No scheduler or synthetic metrics are introduced.
INSERT INTO engine_metric_events
SELECT p.* FROM engine_grafana_event_projection p
WHERE NOT EXISTS(SELECT 1 FROM engine_metric_events m WHERE m.event_id=p.event_id)
ON CONFLICT(event_id) DO NOTHING;
REVOKE ALL ON engine_metric_events,engine_grafana_event_projection FROM PUBLIC,grafana;

CREATE OR REPLACE VIEW engine_grafana_observations AS
SELECT event_id AS id,received_at,projected_at,published_at,source,mode,record_class,notice,
       collector_received_seconds FROM engine_metric_events;

CREATE OR REPLACE VIEW engine_grafana_sources WITH (security_barrier=true) AS
SELECT source, mode, count(*)::bigint AS received,
       count(projected_at)::bigint AS queryable,
       count(*) FILTER (WHERE record_class='payload')::bigint AS payload_records,
       count(*) FILTER (WHERE record_class='coverage')::bigint AS coverage_records,
       count(*) FILTER (WHERE projected_at IS NULL)::bigint AS waiting,
       count(*) FILTER (WHERE published_at IS NULL)::bigint AS unpublished,
       max(received_at) AS latest_received_at,
       max(projected_at) AS latest_projected_at,
       min(received_at) FILTER (WHERE projected_at IS NULL) AS oldest_waiting_at
FROM engine_grafana_observations GROUP BY source,mode;

CREATE OR REPLACE VIEW engine_grafana_signal_minutes WITH (security_barrier=true) AS
SELECT date_trunc('minute',received_at) AS bucket, source, mode,
       count(*)::bigint AS received,
       count(*) FILTER (WHERE record_class='payload')::bigint AS payload_records,
       count(*) FILTER (WHERE record_class='health')::bigint AS health_records,
       count(*) FILTER (WHERE record_class='lifecycle')::bigint AS lifecycle_records,
       count(*) FILTER (WHERE record_class='coverage')::bigint AS coverage_records,
       count(projected_at)::bigint AS queryable,
       count(*) FILTER (WHERE projected_at IS NOT NULL AND collector_received_seconds IS NOT NULL
         AND extract(epoch FROM projected_at)>=collector_received_seconds)::bigint AS latency_samples,
       count(*) FILTER (WHERE collector_received_seconds IS NOT NULL AND
         (extract(epoch FROM received_at)<collector_received_seconds OR
          extract(epoch FROM projected_at)<collector_received_seconds))::bigint AS clock_anomalies,
       percentile_cont(0.5) WITHIN GROUP (
         ORDER BY extract(epoch FROM projected_at)-collector_received_seconds)
         FILTER (WHERE projected_at IS NOT NULL AND collector_received_seconds IS NOT NULL
           AND extract(epoch FROM projected_at)>=collector_received_seconds) AS query_p50_seconds,
       percentile_cont(0.95) WITHIN GROUP (
         ORDER BY extract(epoch FROM projected_at)-collector_received_seconds)
         FILTER (WHERE projected_at IS NOT NULL AND collector_received_seconds IS NOT NULL
           AND extract(epoch FROM projected_at)>=collector_received_seconds) AS query_p95_seconds,
       percentile_cont(0.95) WITHIN GROUP (
         ORDER BY extract(epoch FROM received_at)-collector_received_seconds)
         FILTER (WHERE collector_received_seconds IS NOT NULL
           AND extract(epoch FROM received_at)>=collector_received_seconds) AS ingress_p95_seconds,
       percentile_cont(0.95) WITHIN GROUP (
         ORDER BY extract(epoch FROM projected_at-received_at))
         FILTER (WHERE projected_at>=received_at) AS processing_p95_seconds
FROM engine_grafana_observations GROUP BY 1,2,3;

CREATE OR REPLACE VIEW engine_grafana_projection_minutes WITH (security_barrier=true) AS
SELECT date_trunc('minute',projected_at) AS bucket, source, mode,
       count(*)::bigint AS queryable
FROM engine_grafana_observations WHERE projected_at IS NOT NULL GROUP BY 1,2,3;

CREATE OR REPLACE VIEW engine_grafana_notice_minutes WITH (security_barrier=true) AS
SELECT date_trunc('minute',received_at) AS bucket, source, mode, notice,
       count(*)::bigint AS reports
FROM engine_grafana_observations WHERE notice IS NOT NULL GROUP BY 1,2,3,4;

CREATE OR REPLACE VIEW engine_grafana_counter_minutes WITH (security_barrier=true) AS
SELECT date_trunc('minute',e.received_at) AS bucket,
       e.source, e.mode, counter.name AS counter,
       count(*)::bigint AS samples, max(counter.value::numeric) AS largest_reported_counter
FROM engine_metric_events e CROSS JOIN LATERAL jsonb_each_text(e.counters) AS counter(name,value)
WHERE counter.value ~ '^[0-9]{1,19}$'
  AND e.source IN
    ('activity','runtime','tetragon','application','network','dns','http','packets')
  AND e.mode IN ('live','replay')
GROUP BY 1,2,3,4;

CREATE OR REPLACE VIEW engine_grafana_pipeline WITH (security_barrier=true) AS
SELECT 'Kafka publication'::text AS stage, count(*)::bigint AS pending,
       min(created_at) AS oldest_pending_at
FROM outbox WHERE published_at IS NULL
UNION ALL
SELECT 'Query projection', count(*)::bigint, min(e.created_at)
FROM events e LEFT JOIN query_receipts q ON q.event_id=e.id WHERE q.event_id IS NULL
UNION ALL
SELECT 'Workload actions', count(*)::bigint, min(created_at)
FROM actions WHERE state='pending';

CREATE OR REPLACE VIEW engine_grafana_report_minutes WITH (security_barrier=true) AS
SELECT date_trunc('minute',created_at) AS bucket,
       CASE WHEN component IN ('flink','coordinator','judge','ingress','operator','query','control')
         THEN component ELSE 'other' END AS component,
       CASE
         WHEN reason='Flink report: source_coverage_event.' THEN 'Source coverage'
         WHEN reason IN ('Flink report: missing_subject_identity.',
                         'Flink report: ambiguous_subject_identity.') THEN 'Unattributed source'
         WHEN reason IN ('Flink report: late_observation.',
                         'Flink report: out_of_order_observation.') THEN 'Timing / ordering'
         WHEN reason='Flink report: idle_rule_state_expired.' THEN 'Idle rule-state expiry'
         WHEN reason IN ('Flink report: source_dedup_capacity.',
                         'Flink report: source_subject_capacity.',
                         'Flink report: subject_dedup_capacity.') THEN 'Rule-state capacity'
         WHEN reason IN ('Flink report: event_identity_conflict.',
                         'Flink report: subject_event_identity_conflict.') THEN 'Identity conflict'
         WHEN reason='Malformed/conflicting input quarantined; no action.' THEN 'Quarantined input'
         ELSE 'Other retained report' END AS category,
       count(*)::bigint AS reports
FROM errors GROUP BY 1,2,3;

CREATE OR REPLACE VIEW engine_grafana_incident_minutes WITH (security_barrier=true) AS
SELECT date_trunc('minute',created_at) AS bucket,
       CASE WHEN data->>'mode' IN ('live','replay') THEN data->>'mode' ELSE 'unknown' END AS mode,
       CASE WHEN state IN ('observing','pause_requested','paused','held_for_review',
         'release_requested','released','control_uncertain','control_failed')
         THEN state ELSE 'other' END AS state,
       CASE WHEN data#>>'{finding,severity}' IN ('low','medium','high','critical')
         THEN data#>>'{finding,severity}' ELSE 'unknown' END AS severity,
       CASE WHEN data#>>'{assessment,verdict}' IN ('benign','malicious','uncertain')
         THEN data#>>'{assessment,verdict}' ELSE 'not_assessed' END AS verdict,
       count(*)::bigint AS incidents,
       count(*) FILTER(WHERE data->>'evidence_complete'='true')::bigint AS complete_evidence,
       count(*) FILTER(WHERE data->>'acknowledged'='true')::bigint AS acknowledged,
       count(*) FILTER(WHERE data->'hold' IS NOT NULL AND data->'hold'<>'null'::jsonb)::bigint AS recorded_holds
FROM incidents GROUP BY 1,2,3,4,5;

CREATE OR REPLACE VIEW engine_grafana_action_minutes WITH (security_barrier=true) AS
SELECT date_trunc('minute',a.created_at) AS bucket,
       CASE WHEN i.data->>'mode' IN ('live','replay') THEN i.data->>'mode'
         ELSE 'unknown' END AS mode,
       a.kind,
       CASE WHEN a.state IN ('pending','confirmed','failed','superseded','uncertain','completed')
         THEN a.state ELSE 'other' END AS state,
       count(*)::bigint AS actions
FROM actions a JOIN incidents i ON i.id=a.incident_id GROUP BY 1,2,3,4;

REVOKE ALL ON engine_grafana_observations,engine_grafana_sources,
  engine_grafana_signal_minutes,engine_grafana_projection_minutes,
  engine_grafana_notice_minutes,engine_grafana_counter_minutes,
  engine_grafana_pipeline,engine_grafana_report_minutes,
  engine_grafana_incident_minutes,engine_grafana_action_minutes FROM PUBLIC;
REVOKE ALL ON engine_grafana_observations FROM grafana;
GRANT SELECT ON engine_grafana_sources,engine_grafana_signal_minutes,
  engine_grafana_projection_minutes,engine_grafana_notice_minutes,
  engine_grafana_counter_minutes,engine_grafana_pipeline,
  engine_grafana_report_minutes,engine_grafana_incident_minutes,
  engine_grafana_action_minutes TO grafana;
ALTER ROLE grafana SET statement_timeout='15s';
ALTER ROLE grafana SET default_transaction_read_only=on;

CREATE TABLE IF NOT EXISTS engine_network_metrics (
  event_id text PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
  received_at timestamptz NOT NULL,
  mode text NOT NULL,
  source text NOT NULL,
  verdict text NOT NULL,
  direction text NOT NULL,
  reply boolean,
  protocol text NOT NULL,
  destination_ip inet,
  destination_port integer,
  domain text,
  dns_type text NOT NULL
);
CREATE INDEX IF NOT EXISTS engine_network_metrics_received ON engine_network_metrics(received_at);

CREATE OR REPLACE VIEW engine_network_metric_projection AS
WITH fields AS (
  SELECT e.id, e.created_at, e.data->>'mode' AS mode,
    e.data#>>'{source_position,source}' AS source,
    e.data#>>'{facts,details,verdict}' AS verdict,
    e.data#>>'{facts,details,traffic_direction}' AS direction,
    e.data#>>'{facts,details,is_reply}' AS reply,
    e.data#>'{facts,details,l4}' AS l4,
    e.data#>>'{facts,details,IP,destination}' AS ip,
    coalesce(e.data#>>'{facts,details,l4,TCP,destination_port}',
      e.data#>>'{facts,details,l4,UDP,destination_port}',
      e.data#>>'{facts,details,l4,SCTP,destination_port}') AS port,
    lower(regexp_replace(e.data#>>'{facts,details,dns,query}','\.$','')) AS domain,
    e.data#>>'{facts,details,event_type}' AS dns_type
  FROM events e WHERE
    (e.data#>>'{source_position,source}'='network' AND e.data#>>'{facts,kind}'='flow')
    OR (e.data#>>'{source_position,source}'='dns' AND e.data#>>'{facts,kind}'='dns')
)
SELECT id AS event_id,created_at AS received_at,
  CASE WHEN mode IN ('live','replay') THEN mode ELSE 'unknown' END AS mode,
  source,
  CASE WHEN verdict IN ('FORWARDED','DROPPED','REDIRECTED','ERROR','AUDIT')
    THEN verdict ELSE 'UNKNOWN' END AS verdict,
  CASE WHEN direction IN ('INGRESS','EGRESS') THEN direction ELSE 'UNKNOWN' END AS direction,
  CASE WHEN reply IN ('true','false') THEN reply::boolean END AS reply,
  CASE WHEN l4 ? 'TCP' THEN 'TCP' WHEN l4 ? 'UDP' THEN 'UDP'
    WHEN l4 ? 'SCTP' THEN 'SCTP' WHEN l4 ? 'ICMPv4' THEN 'ICMPv4'
    WHEN l4 ? 'ICMPv6' THEN 'ICMPv6' ELSE 'Other' END AS protocol,
  CASE WHEN length(ip)<=45 AND ip !~ '[/%]' AND pg_input_is_valid(ip,'inet')
    THEN ip::inet END AS destination_ip,
  CASE WHEN port ~ '^[0-9]{1,5}$' THEN
    CASE WHEN port::integer<=65535 THEN port::integer END END AS destination_port,
  CASE WHEN length(domain)<=253 AND domain ~
    '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$'
    THEN domain END AS domain,
  CASE WHEN dns_type IN ('REQUEST','RESPONSE') THEN dns_type ELSE 'UNKNOWN' END AS dns_type
FROM fields;

CREATE OR REPLACE FUNCTION engine_network_metric_insert() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
  INSERT INTO public.engine_network_metrics
    SELECT * FROM public.engine_network_metric_projection WHERE event_id=NEW.id
    ON CONFLICT(event_id) DO NOTHING;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION engine_network_metric_insert() FROM PUBLIC,grafana;
CREATE OR REPLACE TRIGGER engine_network_metric_insert AFTER INSERT ON events
  FOR EACH ROW WHEN (NEW.data#>>'{source_position,source}' IN ('network','dns'))
  EXECUTE FUNCTION engine_network_metric_insert();
INSERT INTO engine_network_metrics
SELECT p.* FROM engine_network_metric_projection p
WHERE NOT EXISTS(SELECT 1 FROM engine_network_metrics m WHERE m.event_id=p.event_id)
ON CONFLICT(event_id) DO NOTHING;
REVOKE ALL ON engine_network_metrics,engine_network_metric_projection FROM PUBLIC,grafana;

CREATE OR REPLACE VIEW engine_grafana_network_minutes WITH (security_barrier=true) AS
SELECT date_trunc('minute',received_at) AS bucket,mode,verdict,direction,reply,
  protocol,host(destination_ip) AS destination_ip,destination_port,count(*)::bigint AS records
FROM engine_network_metrics WHERE source='network'
GROUP BY 1,2,3,4,5,6,7,8;
CREATE OR REPLACE VIEW engine_grafana_dns_minutes WITH (security_barrier=true) AS
SELECT date_trunc('minute',received_at) AS bucket,mode,verdict,dns_type,domain,
  count(*)::bigint AS records
FROM engine_network_metrics WHERE source='dns' GROUP BY 1,2,3,4,5;
REVOKE ALL ON engine_grafana_network_minutes,engine_grafana_dns_minutes FROM PUBLIC;
GRANT SELECT ON engine_grafana_network_minutes,engine_grafana_dns_minutes TO grafana;

CREATE TABLE IF NOT EXISTS engine_node_samples (
  cluster text NOT NULL CHECK(cluster IN ('engine','workload')),
  node_uid text NOT NULL,
  captured_at timestamptz NOT NULL,
  node_name text NOT NULL CHECK(length(node_name) BETWEEN 1 AND 253),
  pool text NOT NULL CHECK(length(pool) BETWEEN 1 AND 63),
  metrics_at timestamptz,
  window_seconds double precision CHECK(window_seconds>0 AND window_seconds<=3600),
  cpu_cores double precision CHECK(cpu_cores>=0 AND cpu_cores<=65536),
  memory_bytes bigint CHECK(memory_bytes>=0),
  cpu_allocatable double precision NOT NULL CHECK(cpu_allocatable>0 AND cpu_allocatable<=65536),
  memory_allocatable bigint NOT NULL CHECK(memory_allocatable>0),
  ready boolean,
  memory_pressure boolean,
  disk_pressure boolean,
  pid_pressure boolean,
  PRIMARY KEY(cluster,node_uid,captured_at)
);
CREATE INDEX IF NOT EXISTS engine_node_samples_time ON engine_node_samples(captured_at);
CREATE TABLE IF NOT EXISTS engine_node_polls (
  cluster text PRIMARY KEY CHECK(cluster IN ('engine','workload')),
  checked_at timestamptz NOT NULL,
  last_success_at timestamptz,
  collection text NOT NULL CHECK(collection IN ('continuous','snapshot')),
  state text NOT NULL CHECK(state IN ('ready','partial','unavailable')),
  reason text NOT NULL CHECK(reason IN ('none','missing-metrics','collection-failed')),
  nodes integer NOT NULL CHECK(nodes BETWEEN 0 AND 128),
  measured integer NOT NULL CHECK(measured BETWEEN 0 AND nodes)
);
REVOKE ALL ON engine_node_samples,engine_node_polls FROM PUBLIC,grafana;

CREATE OR REPLACE VIEW engine_grafana_node_collection WITH (security_barrier=true) AS
SELECT cluster,collection,checked_at,last_success_at,nodes,measured,reason,
  CASE WHEN checked_at<now()-interval '3 minutes' THEN 'stale' ELSE state END AS state
FROM engine_node_polls;
CREATE OR REPLACE VIEW engine_grafana_nodes WITH (security_barrier=true) AS
SELECT s.cluster,s.node_name,s.pool,s.captured_at,s.metrics_at,
  p.collection,
  CASE WHEN p.state='unavailable' THEN 'unavailable'
    WHEN s.captured_at<now()-interval '3 minutes'
      OR s.metrics_at<now()-interval '3 minutes' THEN 'stale'
    WHEN s.metrics_at IS NULL THEN 'not reported' ELSE 'fresh' END AS freshness,
  CASE WHEN p.state<>'unavailable' AND s.metrics_at>=now()-interval '3 minutes'
    AND s.captured_at>=now()-interval '3 minutes' THEN s.cpu_cores END AS cpu_cores,
  CASE WHEN p.state<>'unavailable' AND s.metrics_at>=now()-interval '3 minutes'
    AND s.captured_at>=now()-interval '3 minutes' THEN s.memory_bytes END AS memory_bytes,
  s.cpu_allocatable,s.memory_allocatable,
  CASE WHEN p.state<>'unavailable' AND s.captured_at>=now()-interval '3 minutes'
    THEN s.ready END AS ready,
  CASE WHEN p.state<>'unavailable' AND s.captured_at>=now()-interval '3 minutes'
    THEN s.memory_pressure END AS memory_pressure,
  CASE WHEN p.state<>'unavailable' AND s.captured_at>=now()-interval '3 minutes'
    THEN s.disk_pressure END AS disk_pressure,
  CASE WHEN p.state<>'unavailable' AND s.captured_at>=now()-interval '3 minutes'
    THEN s.pid_pressure END AS pid_pressure
FROM engine_node_samples s JOIN engine_node_polls p
  ON p.cluster=s.cluster AND p.last_success_at=s.captured_at;
CREATE OR REPLACE VIEW engine_grafana_node_minutes WITH (security_barrier=true) AS
SELECT date_trunc('minute',captured_at) AS bucket,cluster,node_name,pool,
  avg(cpu_cores) AS cpu_cores,avg(memory_bytes) AS memory_bytes,
  avg(100*cpu_cores/cpu_allocatable) AS cpu_percent,
  avg(100*memory_bytes::double precision/memory_allocatable) AS memory_percent,
  count(*)::bigint AS samples
FROM engine_node_samples
WHERE metrics_at BETWEEN captured_at-interval '3 minutes' AND captured_at+interval '30 seconds'
GROUP BY 1,2,3,4;
REVOKE ALL ON engine_grafana_node_collection,engine_grafana_nodes,
  engine_grafana_node_minutes FROM PUBLIC;
GRANT SELECT ON engine_grafana_node_collection,engine_grafana_nodes,
  engine_grafana_node_minutes TO grafana;
