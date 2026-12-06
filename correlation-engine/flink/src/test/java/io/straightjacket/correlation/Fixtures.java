package io.straightjacket.correlation;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

final class Fixtures {
    private Fixtures() {}

    static ObjectNode json(String id, long milliseconds) {
        return Json.MAPPER.valueToTree(Map.ofEntries(
                Map.entry("schema_version", 1),
                Map.entry("event_id", id),
                Map.entry("cluster_uid", "cluster-a"),
                Map.entry("signal", "network"),
                Map.entry("source_position", Map.of(
                        "kind", "network", "broker_id", "broker-a", "source", "hubble", "sequence", "1")),
                Map.entry("source_time_ns", "1000000"),
                Map.entry("observed_time_ns", "1000000"),
                Map.entry("ingested_time_ns", Long.toString(milliseconds * 1_000_000)),
                Map.entry("entities", List.of(Map.of(
                        "namespace", "workload", "pod_name", "demo", "pod_uid", "pod-a",
                        "attribution", "source_reported"))),
                Map.entry("facts", Map.of("verdict", "DROPPED")),
                Map.entry("raw_ref", "sha256:example"),
                Map.entry("completeness", Map.of("state", "complete", "reasons", List.of())),
                Map.entry("mode", "live")));
    }

    static RawRecord raw(String json) {
        return new RawRecord(json.getBytes(StandardCharsets.UTF_8), DetectionJob.OBSERVATIONS, 0, 7);
    }

    static Observation event(String id, long milliseconds) throws Exception {
        return ParseObservation.parse(raw(json(id, milliseconds).toString()));
    }

    static Observation event(String id, long milliseconds, String cluster, String mode, String pod) throws Exception {
        ObjectNode node = json(id, milliseconds);
        node.put("cluster_uid", cluster);
        node.put("mode", mode);
        ((ObjectNode) node.path("entities").get(0)).put("pod_uid", pod);
        return ParseObservation.parse(raw(node.toString()));
    }
}
