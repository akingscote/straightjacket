package io.straightjacket.correlation;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.List;
import org.apache.flink.streaming.api.operators.ProcessOperator;
import org.apache.flink.streaming.runtime.streamrecord.StreamRecord;
import org.apache.flink.streaming.util.OneInputStreamOperatorTestHarness;
import org.junit.jupiter.api.Test;

class ParseObservationTest {
    @Test
    void nativeAdaptersPreserveProvenanceWithoutBecomingNetworkDenials() throws Exception {
        for (String source : List.of("activity", "runtime", "tetragon", "application")) {
            ObjectNode node = Fixtures.json("native-" + source, 1000);
            node.put("signal", source.equals("activity") ? "guest_syscall" :
                    source.equals("runtime") ? "runtime_diagnostic" : "log");
            ObjectNode position = (ObjectNode) node.path("source_position");
            position.put("kind", "adapter").put("source", source);
            position.set("native", Json.MAPPER.valueToTree(java.util.Map.of(
                    "stream_id", "original-capture", "sequence", "42")));
            Observation parsed = ParseObservation.parse(Fixtures.raw(node.toString()));
            assertFalse(parsed.denied);
            position.remove("native");
            assertThrows(ParseObservation.InvalidEvent.class,
                    () -> ParseObservation.parse(Fixtures.raw(node.toString())));
        }
    }

    @Test
    void malformedAndOversizedInputsProduceExplicitSafeQuarantine() throws Exception {
        try (var harness = new OneInputStreamOperatorTestHarness<RawRecord, Observation>(
                new ProcessOperator<>(new ParseObservation()))) {
            harness.open();
            harness.processElement(new StreamRecord<>(Fixtures.raw("{\"private\":\"do-not-log\"")));
            harness.processElement(new StreamRecord<>(Fixtures.raw("x".repeat(ParseObservation.MAX_BYTES + 1))));
            harness.processElement(new StreamRecord<>(new RawRecord(
                    new byte[] {(byte) 0xc3, (byte) 0x28}, DetectionJob.OBSERVATIONS, 0, 8)));
            assertTrue(harness.extractOutputValues().isEmpty());
            var errors = harness.getSideOutput(Errors.OUTPUT);
            assertEquals(3, errors.size());
            for (var error : errors) {
                var json = Json.MAPPER.readTree(error.getValue());
                assertFalse(json.path("coverage").path("complete").asBoolean());
                assertFalse(error.getValue().contains("do-not-log"));
                assertEquals(64, json.path("payload_sha256").asText().length());
            }
        }
    }

    @Test
    void duplicateFieldsTrailingObjectsWrongTypesAndUnsupportedVersionsAreRejected() {
        for (String text : List.of(
                "{\"schema_version\":1,\"schema_version\":1}",
                Fixtures.json("event-1", 1000) + "{}",
                Fixtures.json("event-1", 1000).put("schema_version", 2).toString(),
                Fixtures.json("event-1", 1000).put("ingested_time_ns", 1000).toString(),
                Fixtures.json("event-1", 1000).put("mode", "preview").toString())) {
            assertThrows(ParseObservation.InvalidEvent.class, () -> ParseObservation.parse(Fixtures.raw(text)));
        }
    }

    @Test
    void missingOrAmbiguousPodIdentitiesCannotBecomeSubjects() throws Exception {
        ObjectNode missing = Fixtures.json("no-pod", 1000);
        ((ObjectNode) missing.path("entities").get(0)).putNull("pod_uid");
        Observation event = ParseObservation.parse(Fixtures.raw(missing.toString()));
        assertNull(event.podUid);
        assertEquals("missing_subject_identity", event.identityError);

        ObjectNode ambiguous = Fixtures.json("two-pods", 1000);
        ((com.fasterxml.jackson.databind.node.ArrayNode) ambiguous.path("entities")).add(
                Json.MAPPER.valueToTree(java.util.Map.of(
                        "namespace", "workload", "pod_uid", "destination", "attribution", "source_reported")));
        assertEquals("ambiguous_subject_identity",
                ParseObservation.parse(Fixtures.raw(ambiguous.toString())).identityError);

        ObjectNode inferred = Fixtures.json("inferred", 1000);
        ((ObjectNode) inferred.path("entities").get(0)).put("attribution", "inferred");
        assertNull(ParseObservation.parse(Fixtures.raw(inferred.toString())).podUid);
    }

    @Test
    void nestedVerdictAndNullSourceTimesAreAcceptedWithoutInventingTimestamps() throws Exception {
        ObjectNode node = Fixtures.json("nested", 1000);
        node.putNull("source_time_ns");
        node.putNull("observed_time_ns");
        node.set("facts", Json.MAPPER.valueToTree(java.util.Map.of("flow", java.util.Map.of("verdict", "DROPPED"))));
        Observation event = ParseObservation.parse(Fixtures.raw(node.toString()));
        assertTrue(event.denied);
        assertEquals(1000, event.ingressMs);
    }

    @Test
    void unsignedSourceCounterPreservesFullRangeAndNonFiniteFactsAreRejected() throws Exception {
        ObjectNode node = Fixtures.json("unsigned", 1000);
        ((ObjectNode) node.path("source_position")).put("sequence", "18446744073709551615");
        assertNotNull(ParseObservation.parse(Fixtures.raw(node.toString())));
        ((ObjectNode) node.path("source_position")).put("sequence", "18446744073709551616");
        assertThrows(ParseObservation.InvalidEvent.class, () -> ParseObservation.parse(Fixtures.raw(node.toString())));
        String overflow = Fixtures.json("number-overflow", 1000).toString()
                .replace("\"verdict\":\"DROPPED\"", "\"value\":1e500");
        assertThrows(ParseObservation.InvalidEvent.class, () -> ParseObservation.parse(Fixtures.raw(overflow)));
    }

    @Test
    void malformedOrMissingNetworkVerdictIsNotInterpretedAsAllowed() {
        for (String facts : List.of("{}", "{\"verdict\":null}", "{\"verdict\":{\"value\":\"DROPPED\"}}")) {
            ObjectNode node = Fixtures.json("invalid-verdict", 1000);
            assertThrows(ParseObservation.InvalidEvent.class, () -> {
                node.set("facts", Json.MAPPER.readTree(facts));
                ParseObservation.parse(Fixtures.raw(node.toString()));
            });
        }
    }

    @Test
    void nullSequenceIsOnlyAllowedForWellFormedNativeReplayLoss() throws Exception {
        ObjectNode node = Fixtures.json("gap", 1000);
        ((ObjectNode) node.path("source_position")).putNull("sequence");
        assertThrows(ParseObservation.InvalidEvent.class, () -> ParseObservation.parse(Fixtures.raw(node.toString())));
        node.put("signal", "coverage");
        node.set("facts", Json.MAPPER.valueToTree(java.util.Map.of("kind", "replay-loss", "first", 14, "last", 10)));
        assertThrows(ParseObservation.InvalidEvent.class, () -> ParseObservation.parse(Fixtures.raw(node.toString())));
        ((ObjectNode) node.path("facts")).put("first", -1);
        assertThrows(ParseObservation.InvalidEvent.class, () -> ParseObservation.parse(Fixtures.raw(node.toString())));
        ((ObjectNode) node.path("facts")).put("first", 10);
        assertTrue(ParseObservation.parse(Fixtures.raw(node.toString())).coverage);
    }
}
