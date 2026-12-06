package io.straightjacket.correlation;

import com.fasterxml.jackson.databind.JsonNode;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;
import org.apache.flink.streaming.api.functions.ProcessFunction;
import org.apache.flink.util.Collector;

public final class ParseObservation extends ProcessFunction<RawRecord, Observation> {
    static final int MAX_BYTES = 524288;
    private static final Set<String> SIGNALS = Set.of(
            "network", "dns", "http", "packet", "coverage", "guest_syscall",
            "runtime_diagnostic", "log", "metric", "span", "control");
    private static final Set<String> ATTRIBUTIONS = Set.of(
            "verified", "source_reported", "inferred", "unattributed");

    @Override
    public void processElement(RawRecord raw, Context ctx, Collector<Observation> out) {
        try {
            out.collect(parse(raw));
        } catch (InvalidEvent e) {
            ctx.output(Errors.OUTPUT, Errors.record(e.code, raw, null));
        }
    }

    static Observation parse(RawRecord raw) throws InvalidEvent {
        if (raw.value == null || raw.value.length == 0) throw new InvalidEvent("empty_payload");
        if (raw.value.length > MAX_BYTES) throw new InvalidEvent("payload_too_large");
        JsonNode node;
        try {
            String text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(raw.value)).toString();
            try (var parser = Json.MAPPER.createParser(text)) {
                node = Json.MAPPER.readTree(parser);
                if (parser.nextToken() != null) throw new InvalidEvent("malformed_json");
            }
        } catch (InvalidEvent e) {
            throw e;
        } catch (Exception e) {
            throw new InvalidEvent("malformed_json");
        }
        if (node == null || !node.isObject()) throw new InvalidEvent("invalid_envelope");
        if (!node.path("schema_version").isInt() || node.path("schema_version").intValue() != 1)
            throw new InvalidEvent("unsupported_schema");
        Observation event = new Observation();
        event.eventId = text(node, "event_id", 256);
        event.clusterUid = text(node, "cluster_uid", 256);
        event.mode = oneOf(node, "mode", Set.of("live", "replay"));
        event.signal = oneOf(node, "signal", SIGNALS);
        JsonNode position = node.path("source_position");
        if (!position.isObject()) throw new InvalidEvent("invalid_source_position");
        String kind = text(position, "kind", 64);
        if (!Set.of("network", "adapter").contains(kind))
            throw new InvalidEvent("unsupported_source_kind");
        event.brokerId = text(position, "broker_id", 256);
        String source = text(position, "source", 128);
        if (kind.equals("adapter") && (
                !Set.of("activity", "runtime", "tetragon", "application").contains(source)
                || !position.path("native").isObject()))
            throw new InvalidEvent("invalid_adapter_position");
        event.ingressMs = decimal(node, "ingested_time_ns", false) / 1_000_000;
        decimal(node, "source_time_ns", true);
        decimal(node, "observed_time_ns", true);
        text(node, "raw_ref", 2048);
        JsonNode facts = node.path("facts");
        if (!facts.isObject()) throw new InvalidEvent("invalid_facts");
        requireFinite(facts);
        if (position.path("sequence").isNull() && event.signal.equals("coverage")
                && facts.path("kind").asText().equals("replay-loss")) {
            JsonNode first = facts.path("first");
            JsonNode last = facts.path("last");
            if (!first.isIntegralNumber() || !last.isIntegralNumber()
                    || first.bigIntegerValue().signum() < 0 || last.bigIntegerValue().bitLength() > 64
                    || last.bigIntegerValue().compareTo(first.bigIntegerValue()) < 0)
                throw new InvalidEvent("invalid_replay_loss_range");
        } else {
            String sequence = text(position, "sequence", 20);
            if (!sequence.matches("0|[1-9][0-9]{0,19}")
                    || new java.math.BigInteger(sequence).bitLength() > 64)
                throw new InvalidEvent("invalid_sequence");
        }
        if (event.signal.equals("network")) {
            JsonNode verdict = facts.path("verdict");
            JsonNode nestedVerdict = facts.path("flow").path("verdict");
            if ((!verdict.isMissingNode() && !verdict.isTextual())
                    || (!nestedVerdict.isMissingNode() && !nestedVerdict.isTextual()))
                throw new InvalidEvent("invalid_network_verdict");
            if ((!verdict.isTextual() || verdict.textValue().isBlank())
                    && (!nestedVerdict.isTextual() || nestedVerdict.textValue().isBlank()))
                throw new InvalidEvent("missing_network_verdict");
        }
        JsonNode completeness = node.path("completeness");
        if (!completeness.isObject()) throw new InvalidEvent("invalid_completeness");
        event.complete = oneOf(completeness, "state", Set.of("complete", "partial", "unknown"))
                .equals("complete");
        JsonNode reasons = completeness.path("reasons");
        if (!reasons.isArray() || reasons.size() > 32) throw new InvalidEvent("invalid_completeness");
        for (JsonNode reason : reasons) {
            if (!reason.isTextual() || reason.textValue().isBlank() || reason.textValue().length() > 256)
                throw new InvalidEvent("invalid_completeness");
            event.reasons.add(reason.textValue());
        }
        if (!event.reasons.isEmpty()) event.complete = false;
        if (!event.complete && event.reasons.isEmpty()) event.reasons.add("source_completeness_unknown");
        event.coverage = event.signal.equals("coverage");
        if (event.coverage) {
            event.complete = false;
            event.reasons.add("source_coverage_event");
        }
        event.denied = event.signal.equals("network") && (
                facts.path("verdict").asText().equals("DROPPED")
                || facts.path("flow").path("verdict").asText().equals("DROPPED"));
        JsonNode entities = node.path("entities");
        if (!entities.isArray() || entities.size() > 32) throw new InvalidEvent("invalid_entities");
        Set<String> subjects = new HashSet<>();
        for (JsonNode entity : entities) {
            if (!entity.isObject()) throw new InvalidEvent("invalid_entities");
            String attribution = oneOf(entity, "attribution", ATTRIBUTIONS);
            if (!Set.of("verified", "source_reported").contains(attribution)) continue;
            String namespace = entity.path("namespace").asText("");
            String uid = entity.path("pod_uid").asText("");
            if (!entity.path("namespace").isTextual() || !entity.path("pod_uid").isTextual()
                    || !namespace.matches("[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?")
                    || !uid.matches("[A-Za-z0-9][A-Za-z0-9._:-]{0,255}")) continue;
            subjects.add(Json.encode(java.util.List.of(namespace, uid)));
            event.namespace = namespace;
            event.podUid = uid;
        }
        if (subjects.size() != 1) {
            event.namespace = null;
            event.podUid = null;
            event.identityError = subjects.isEmpty() ? "missing_subject_identity" : "ambiguous_subject_identity";
        }
        event.fingerprint = Json.hash(Json.encode(Json.canonical(node)));
        event.rawHash = Json.hash(raw.value);
        event.topic = raw.topic;
        event.partition = raw.partition;
        event.offset = raw.offset;
        return event;
    }

    private static void requireFinite(JsonNode node) throws InvalidEvent {
        if (node.isFloatingPointNumber() && !Double.isFinite(node.doubleValue()))
            throw new InvalidEvent("non_finite_number");
        if (node.isContainerNode())
            for (JsonNode child : node) requireFinite(child);
    }

    private static String text(JsonNode node, String field, int maximum) throws InvalidEvent {
        JsonNode value = node.path(field);
        if (!value.isTextual() || value.textValue().isBlank() || value.textValue().length() > maximum)
            throw new InvalidEvent("invalid_" + field);
        return value.textValue();
    }

    private static String oneOf(JsonNode node, String field, Set<String> choices) throws InvalidEvent {
        String value = text(node, field, 64);
        if (!choices.contains(value)) throw new InvalidEvent("invalid_" + field);
        return value;
    }

    private static long decimal(JsonNode node, String field, boolean nullable) throws InvalidEvent {
        JsonNode value = node.path(field);
        if (nullable && value.isNull()) return 0;
        if (!value.isTextual() || !value.textValue().matches("0|[1-9][0-9]{0,18}"))
            throw new InvalidEvent("invalid_" + field);
        try {
            return Long.parseLong(value.textValue());
        } catch (NumberFormatException e) {
            throw new InvalidEvent("invalid_" + field);
        }
    }

    static final class InvalidEvent extends Exception {
        final String code;

        InvalidEvent(String code) {
            super(code);
            this.code = code;
        }
    }
}
