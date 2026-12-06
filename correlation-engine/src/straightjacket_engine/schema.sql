CREATE TABLE IF NOT EXISTS engine_schema (version integer PRIMARY KEY CHECK (version = 1));
INSERT INTO engine_schema VALUES (1) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS evidence_objects (
  reference text PRIMARY KEY, bytes bigint NOT NULL CHECK (bytes >= 0)
);
CREATE TABLE IF NOT EXISTS evidence_usage (
  singleton boolean PRIMARY KEY CHECK (singleton),
  bytes bigint NOT NULL CHECK (bytes >= 0)
);
CREATE TABLE IF NOT EXISTS evidence_locations (
  reference text PRIMARY KEY, blob text NOT NULL REFERENCES evidence_objects(reference),
  position bigint NOT NULL CHECK (position >= 0),
  bytes integer NOT NULL CHECK (bytes >= 0 AND bytes <= 4194304)
);
CREATE TABLE IF NOT EXISTS checkpoints (
  producer_id text NOT NULL, source text NOT NULL, broker_id text NOT NULL,
  cluster_uid text NOT NULL, mode text NOT NULL, sequence numeric(20,0) NOT NULL,
  PRIMARY KEY (producer_id, source)
);
CREATE TABLE IF NOT EXISTS batches (
  id text PRIMARY KEY, digest text NOT NULL, producer_id text NOT NULL,
  result jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS events (
  id text PRIMARY KEY, source_digest text NOT NULL, data jsonb NOT NULL,
  raw_ref text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE events
  ADD COLUMN IF NOT EXISTS telemetry_source text
    GENERATED ALWAYS AS (data#>>'{source_position,source}') STORED,
  ADD COLUMN IF NOT EXISTS telemetry_broker_id text
    GENERATED ALWAYS AS (data#>>'{source_position,broker_id}') STORED,
  ADD COLUMN IF NOT EXISTS telemetry_mode text
    GENERATED ALWAYS AS (data->>'mode') STORED,
  ADD COLUMN IF NOT EXISTS telemetry_coverage boolean
    GENERATED ALWAYS AS (data->>'signal'='coverage') STORED;
CREATE INDEX IF NOT EXISTS events_telemetry ON events
  (telemetry_source,telemetry_broker_id,telemetry_mode)
  INCLUDE (id,created_at,telemetry_coverage);
CREATE TABLE IF NOT EXISTS outbox (
  id bigserial PRIMARY KEY, key text NOT NULL, topic text NOT NULL, data jsonb NOT NULL,
  published_at timestamptz, created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(topic, key)
);
CREATE INDEX IF NOT EXISTS outbox_pending ON outbox(id) WHERE published_at IS NULL;
CREATE TABLE IF NOT EXISTS incidents (
  id text PRIMARY KEY, revision integer NOT NULL CHECK (revision > 0),
  state text NOT NULL, data jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS transitions (
  id bigserial PRIMARY KEY, incident_id text NOT NULL REFERENCES incidents(id),
  revision integer NOT NULL, actor text NOT NULL, kind text NOT NULL,
  data jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(incident_id, revision)
);
CREATE TABLE IF NOT EXISTS decisions (
  id text PRIMARY KEY, digest text NOT NULL, incident_id text NOT NULL REFERENCES incidents(id),
  result jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS actions (
  id text PRIMARY KEY, incident_id text NOT NULL REFERENCES incidents(id),
  kind text NOT NULL CHECK (kind IN ('pause', 'resume')), data jsonb NOT NULL,
  state text NOT NULL DEFAULT 'pending', result jsonb,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS assessments (
  id text PRIMARY KEY, incident_id text NOT NULL REFERENCES incidents(id),
  request jsonb NOT NULL, result jsonb
);
CREATE TABLE IF NOT EXISTS errors (
  id text PRIMARY KEY, component text NOT NULL, reason text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS query_receipts (
  event_id text PRIMARY KEY REFERENCES events(id),
  projected_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS http_messages (
  id text PRIMARY KEY, broker text NOT NULL, capture text NOT NULL, trace text NOT NULL,
  message text NOT NULL, parts integer NOT NULL, chunks jsonb NOT NULL,
  state text NOT NULL, reason text, raw_ref text,
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS control_observations (
  incident_id text PRIMARY KEY REFERENCES incidents(id), data jsonb NOT NULL,
  checked_at timestamptz NOT NULL DEFAULT now()
);
CREATE OR REPLACE VIEW engine_telemetry_metrics AS
SELECT e.telemetry_source AS source,
       e.telemetry_broker_id AS broker_id,
       e.telemetry_mode AS mode,
       count(*) AS accepted,
       count(q.event_id) AS projected,
       count(*) FILTER(WHERE e.telemetry_coverage) AS coverage_records,
       max(e.created_at) AS latest_acceptance,
       max(q.projected_at) AS latest_projection
FROM events e LEFT JOIN query_receipts q ON q.event_id=e.id
GROUP BY 1,2,3;
