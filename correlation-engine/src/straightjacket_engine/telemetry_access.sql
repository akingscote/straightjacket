REVOKE ALL ON engine_telemetry_metrics FROM PUBLIC;
GRANT SELECT ON engine_telemetry_metrics TO "engine-operator", "engine-ingress";
