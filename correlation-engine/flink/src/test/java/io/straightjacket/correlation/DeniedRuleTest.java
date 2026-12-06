package io.straightjacket.correlation;

import static org.junit.jupiter.api.Assertions.*;

import java.util.ArrayList;
import java.util.List;
import org.apache.flink.api.common.typeinfo.Types;
import org.apache.flink.runtime.checkpoint.OperatorSubtaskState;
import org.apache.flink.streaming.api.operators.KeyedProcessOperator;
import org.apache.flink.streaming.api.watermark.Watermark;
import org.apache.flink.streaming.runtime.streamrecord.StreamRecord;
import org.apache.flink.streaming.util.KeyedOneInputStreamOperatorTestHarness;
import org.junit.jupiter.api.Test;

class DeniedRuleTest {
    static KeyedOneInputStreamOperatorTestHarness<String, Observation, String> harness() throws Exception {
        var result = unopened();
        result.open();
        return result;
    }

    static KeyedOneInputStreamOperatorTestHarness<String, Observation, String> unopened() throws Exception {
        return new KeyedOneInputStreamOperatorTestHarness<>(
                new KeyedProcessOperator<>(new DeniedRule()), Observation::subjectKey, Types.STRING);
    }

    @Test
    void fiveDistinctDenialsProduceCanonicalFindingAndRetryDoesNotCount() throws Exception {
        try (var guard = SourceGuardTest.harness(); var rule = harness()) {
            for (int i = 0; i < 5; i++) {
                guard.processElement(new StreamRecord<>(Fixtures.event("event-" + i, 1000 + i)));
                guard.processElement(new StreamRecord<>(Fixtures.event("event-" + i, 1000 + i)));
            }
            for (Observation event : guard.extractOutputValues())
                rule.processElement(new StreamRecord<>(event));
            assertEquals(1, rule.extractOutputValues().size(),
                    "The fifth denial must emit before another record, watermark or timer");
            rule.processWatermark(new Watermark(2000));
            List<String> findings = rule.extractOutputValues();
            assertEquals(1, findings.size());
            var finding = Json.MAPPER.readTree(findings.get(0));
            assertEquals("repeated-denied-network", finding.path("rule").path("id").asText());
            assertEquals("1.0.0", finding.path("rule").path("version").asText());
            assertEquals(5, finding.path("evidence_ids").size());
            assertEquals("pod-a", finding.path("subject").path("pod_uid").asText());
            assertEquals("consider-pause", finding.path("recommended_action").asText());
            assertFalse(finding.path("coverage").path("complete").asBoolean());
            assertTrue(finding.path("coverage").path("reasons").toString().contains("fast_path_unfinalized_window"));
        }
    }

    @Test
    void arrivalOrderAndCheckpointRecoveryProduceStableFindingId() throws Exception {
        String reference;
        try (var rule = harness()) {
            for (int i = 0; i < 5; i++)
                rule.processElement(new StreamRecord<>(Fixtures.event("event-" + i, 1000 + i)));
            reference = rule.extractOutputValues().get(0);
        }
        OperatorSubtaskState snapshot;
        try (var rule = harness()) {
            for (int i = 0; i < 3; i++)
                rule.processElement(new StreamRecord<>(Fixtures.event("event-" + i, 1000 + i)));
            snapshot = rule.snapshot(1, 1500);
        }
        try (var restored = unopened()) {
            restored.initializeState(snapshot);
            restored.open();
            for (int i = 3; i < 5; i++)
                restored.processElement(new StreamRecord<>(Fixtures.event("event-" + i, 1000 + i)));
            assertEquals(reference, restored.extractOutputValues().get(0));
            restored.processElement(new StreamRecord<>(Fixtures.event("event-4", 1004)));
            assertEquals(1, restored.extractOutputValues().size());
        }
    }

    @Test
    void clusterModeAndPodKeysNeverCombine() throws Exception {
        try (var rule = harness()) {
            for (int i = 0; i < 4; i++)
                rule.processElement(new StreamRecord<>(Fixtures.event("a-" + i, 1000 + i)));
            rule.processElement(new StreamRecord<>(Fixtures.event("b", 1005, "cluster-b", "live", "pod-a")));
            rule.processElement(new StreamRecord<>(Fixtures.event("r", 1005, "cluster-a", "replay", "pod-a")));
            rule.processElement(new StreamRecord<>(Fixtures.event("p", 1005, "cluster-a", "live", "pod-b")));
            rule.processWatermark(new Watermark(2000));
            assertTrue(rule.extractOutputValues().isEmpty());
            rule.processElement(new StreamRecord<>(Fixtures.event("a-4", 3000)));
            rule.processWatermark(new Watermark(4000));
            assertEquals(1, rule.extractOutputValues().size());
        }
    }

    @Test
    void replayFindingsRemainReplayAndHaveDifferentIdentity() throws Exception {
        List<String> results = new ArrayList<>();
        try (var rule = harness()) {
            for (String mode : List.of("live", "replay"))
                for (int i = 0; i < 5; i++)
                    rule.processElement(new StreamRecord<>(Fixtures.event("event-" + i, 1000 + i, "cluster-a", mode, "pod-a")));
            rule.processWatermark(new Watermark(2000));
            results.addAll(rule.extractOutputValues());
        }
        assertEquals(2, results.size());
        var first = Json.MAPPER.readTree(results.get(0));
        var second = Json.MAPPER.readTree(results.get(1));
        assertNotEquals(first.path("mode"), second.path("mode"));
        assertNotEquals(first.path("finding_id"), second.path("finding_id"));
    }

    @Test
    void slidingWindowExpiresEvidenceAndRejectsLateEventsExplicitly() throws Exception {
        try (var rule = harness()) {
            for (int i = 0; i < 4; i++)
                rule.processElement(new StreamRecord<>(Fixtures.event("old-" + i, 1000)));
            rule.processWatermark(new Watermark(2000));
            rule.processElement(new StreamRecord<>(Fixtures.event("new", 61001)));
            rule.processWatermark(new Watermark(62000));
            assertTrue(rule.extractOutputValues().isEmpty());
            rule.processElement(new StreamRecord<>(Fixtures.event("late", 1001)));
            assertTrue(rule.getSideOutput(Errors.OUTPUT).peek().getValue().contains("late_observation"));
            for (int i = 0; i < 4; i++)
                rule.processElement(new StreamRecord<>(Fixtures.event("later-" + i, 63000 + i)));
            rule.processWatermark(new Watermark(64000));
            var finding = Json.MAPPER.readTree(rule.extractOutputValues().get(0));
            assertFalse(finding.path("coverage").path("complete").asBoolean());
        }
    }

    @Test
    void fingerprintCapacityAndIdleExpiryAreExplicitNotBenign() throws Exception {
        try (var rule = harness()) {
            rule.setStateTtlProcessingTime(0);
            for (int i = 0; i <= SourceGuard.MAX_DEDUP; i++) {
                Observation event = Fixtures.event("queued-" + i, 1000 + i);
                event.denied = i == 0;
                rule.processElement(new StreamRecord<>(event));
            }
            assertTrue(rule.getSideOutput(Errors.OUTPUT).peek().getValue().contains("subject_dedup_capacity"));
            rule.setProcessingTime(DeniedRule.IDLE_TTL_MS + 1);
            assertEquals(2, rule.getSideOutput(Errors.OUTPUT).size());
            assertTrue(rule.getSideOutput(Errors.OUTPUT).stream()
                    .anyMatch(record -> record.getValue().contains("idle_rule_state_expired")));
            rule.processWatermark(new Watermark(100000));
            assertTrue(rule.extractOutputValues().isEmpty());
        }
    }

    @Test
    void sourceGapIsCarriedIntoFindingCoverage() throws Exception {
        try (var guard = SourceGuardTest.harness(); var rule = harness()) {
            Observation gap = Fixtures.event("gap", 1000);
            gap.coverage = true;
            gap.signal = "coverage";
            guard.processElement(new StreamRecord<>(gap));
            for (int i = 0; i < 5; i++)
                guard.processElement(new StreamRecord<>(Fixtures.event("event-" + i, 1001 + i)));
            for (Observation event : guard.extractOutputValues())
                rule.processElement(new StreamRecord<>(event));
            rule.processWatermark(new Watermark(2000));
            var finding = Json.MAPPER.readTree(rule.extractOutputValues().get(0));
            assertFalse(finding.path("coverage").path("complete").asBoolean());
            assertTrue(finding.path("coverage").path("reasons").toString().contains("source_gap"));
        }
    }

    @Test
    void fastFindingAlreadyCarriesUncertaintyBeforeALaterGapArrives() throws Exception {
        try (var guard = SourceGuardTest.harness(); var rule = harness()) {
            for (int i = 0; i < 5; i++)
                guard.processElement(new StreamRecord<>(Fixtures.event("event-" + i, 1000)));
            Observation gap = Fixtures.event("z-gap", 1000);
            gap.coverage = true;
            gap.signal = "coverage";
            gap.podUid = null;
            gap.namespace = null;
            guard.processElement(new StreamRecord<>(gap));
            for (Observation event : guard.extractOutputValues())
                rule.processElement(new StreamRecord<>(event));
            var finding = Json.MAPPER.readTree(rule.extractOutputValues().get(0));
            assertFalse(finding.path("coverage").path("complete").asBoolean());
            assertTrue(finding.path("coverage").path("reasons").toString().contains("fast_path_unfinalized_window"));
        }
    }

    @Test
    void duplicateIdentityFromDifferentBrokerCannotCountTwice() throws Exception {
        try (var rule = harness()) {
            for (int i = 0; i < 4; i++)
                rule.processElement(new StreamRecord<>(Fixtures.event("event-" + i, 1000)));
            Observation duplicate = Fixtures.event("event-0", 1000);
            duplicate.brokerId = "other-broker";
            duplicate.fingerprint = "different-source-position";
            rule.processElement(new StreamRecord<>(duplicate));
            rule.processWatermark(new Watermark(2000));
            assertTrue(rule.extractOutputValues().isEmpty());
            assertTrue(rule.getSideOutput(Errors.OUTPUT).peek().getValue().contains("subject_event_identity_conflict"));
        }
    }

    @Test
    void outOfOrderEvidenceIsPromptButExplicitlyUncertainAndIdentityStable() throws Exception {
        String ordered;
        try (var rule = harness()) {
            for (int i = 0; i < 5; i++)
                rule.processElement(new StreamRecord<>(Fixtures.event("event-" + i, 1000 + i)));
            ordered = rule.extractOutputValues().get(0);
        }
        try (var rule = harness()) {
            for (int i = 4; i >= 0; i--)
                rule.processElement(new StreamRecord<>(Fixtures.event("event-" + i, 1000 + i)));
            assertEquals(1, rule.extractOutputValues().size());
            var finding = Json.MAPPER.readTree(rule.extractOutputValues().get(0));
            assertEquals(Json.MAPPER.readTree(ordered).path("finding_id"), finding.path("finding_id"));
            assertTrue(finding.path("coverage").path("reasons").toString().contains("out_of_order_ingress"));
            assertEquals(4, rule.getSideOutput(Errors.OUTPUT).size());
        }
    }

    @Test
    void watermarkTimingCannotChangeAcceptanceOrFindingIdentity() throws Exception {
        try (var rule = harness()) {
            rule.processWatermark(new Watermark(9_000_000));
            for (int i = 0; i < 5; i++)
                rule.processElement(new StreamRecord<>(Fixtures.event("event-" + i, 1000 + i)));
            assertEquals(1, rule.extractOutputValues().size());
            assertTrue(rule.getSideOutput(Errors.OUTPUT) == null || rule.getSideOutput(Errors.OUTPUT).isEmpty());
        }
    }

    @Test
    void checkpointAfterFindingRetainsDeduplicationDuringSilentRecovery() throws Exception {
        OperatorSubtaskState snapshot;
        try (var rule = harness()) {
            for (int i = 0; i < 5; i++)
                rule.processElement(new StreamRecord<>(Fixtures.event("event-" + i, 1000 + i)));
            assertEquals(1, rule.extractOutputValues().size());
            snapshot = rule.snapshot(2, 2000);
        }
        try (var restored = unopened()) {
            restored.initializeState(snapshot);
            restored.open();
            for (int i = 0; i < 5; i++)
                restored.processElement(new StreamRecord<>(Fixtures.event("event-" + i, 1000 + i)));
            assertTrue(restored.extractOutputValues().isEmpty());
        }
    }

    @Test
    void nativeReplayLossWithNullSequenceTaintsTheOpenSubjectWindow() throws Exception {
        try (var guard = SourceGuardTest.harness(); var rule = harness()) {
            for (int i = 0; i < 4; i++)
                guard.processElement(new StreamRecord<>(Fixtures.event("event-" + i, 1000 + i)));
            var rawGap = Fixtures.json("broker-source-loss-10-14", 1004);
            rawGap.put("signal", "coverage");
            ((com.fasterxml.jackson.databind.node.ObjectNode) rawGap.path("source_position"))
                    .putNull("sequence");
            rawGap.set("facts", Json.MAPPER.valueToTree(java.util.Map.of(
                    "kind", "replay-loss", "first", 10, "last", 14)));
            rawGap.set("entities", Json.MAPPER.createArrayNode());
            Observation gap = ParseObservation.parse(Fixtures.raw(rawGap.toString()));
            guard.processElement(new StreamRecord<>(gap));
            guard.processElement(new StreamRecord<>(Fixtures.event("event-4", 1005)));
            for (Observation event : guard.extractOutputValues())
                rule.processElement(new StreamRecord<>(event));
            assertEquals(1, rule.extractOutputValues().size());
            var finding = Json.MAPPER.readTree(rule.extractOutputValues().get(0));
            assertTrue(finding.path("coverage").path("reasons").toString().contains("source_gap"));
            assertFalse(finding.path("evidence_ids").toString().contains("loss-10-14"));
            assertTrue(guard.getSideOutput(Errors.OUTPUT).peek().getValue().contains("source_coverage_event"));
        }
    }
}
