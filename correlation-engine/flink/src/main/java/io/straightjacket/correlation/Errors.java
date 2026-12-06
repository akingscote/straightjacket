package io.straightjacket.correlation;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.apache.flink.util.OutputTag;

final class Errors {
    static final OutputTag<String> OUTPUT = new OutputTag<String>("quarantine-v1") {};

    private Errors() {}

    static String record(String code, RawRecord raw, Observation event) {
        String topic = event != null ? event.topic : raw.topic;
        int partition = event != null ? event.partition : raw.partition;
        long offset = event != null ? event.offset : raw.offset;
        String hash = event != null ? event.rawHash : Json.hash(raw.value == null ? new byte[0] : raw.value);
        Map<String, Object> output = new LinkedHashMap<>();
        output.put("schema_version", 1);
        output.put("error_id", Json.hash(Json.encode(List.of("error-v1", topic, partition, offset, code, hash))));
        output.put("code", code);
        output.put("topic", topic);
        output.put("partition", partition);
        output.put("offset", Long.toString(offset));
        output.put("payload_sha256", hash);
        output.put("event_id", event == null ? null : event.eventId);
        output.put("cluster_uid", event == null ? null : event.clusterUid);
        output.put("mode", event == null ? null : event.mode);
        output.put("coverage", Map.of("complete", false, "reasons", List.of(code)));
        // Raw observations remain in the ingress evidence store, never duplicated into errors.
        return Json.encode(output);
    }
}
