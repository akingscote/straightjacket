package io.straightjacket.correlation;

import static org.junit.jupiter.api.Assertions.*;

import org.apache.flink.api.common.typeinfo.Types;
import org.apache.flink.streaming.api.operators.KeyedProcessOperator;
import org.apache.flink.streaming.runtime.streamrecord.StreamRecord;
import org.apache.flink.streaming.util.KeyedOneInputStreamOperatorTestHarness;
import org.junit.jupiter.api.Test;

class SourceGuardTest {
    static KeyedOneInputStreamOperatorTestHarness<String, Observation, Observation> harness() throws Exception {
        var result = new KeyedOneInputStreamOperatorTestHarness<>(
                new KeyedProcessOperator<>(new SourceGuard()), Observation::sourceKey, Types.STRING);
        result.open();
        return result;
    }

    @Test
    void nativeVolumeDoesNotConsumeNetworkRuleStateAndLossRemainsVisible() throws Exception {
        try (var guard = harness()) {
            for (int i = 0; i <= SourceGuard.MAX_DEDUP; i++) {
                Observation event = Fixtures.event("guest-" + i, 1000);
                event.signal = "guest_syscall";
                event.denied = false;
                guard.processElement(new StreamRecord<>(event));
            }
            assertTrue(guard.extractOutputValues().isEmpty());
            assertNull(guard.getSideOutput(Errors.OUTPUT));
            Observation gap = Fixtures.event("guest-loss", 1001);
            gap.coverage = true;
            gap.signal = "coverage";
            guard.processElement(new StreamRecord<>(gap));
            assertEquals(1, guard.getSideOutput(Errors.OUTPUT).size());
            guard.processElement(new StreamRecord<>(Fixtures.event("network", 1002)));
            assertEquals(1, guard.extractOutputValues().size());
        }
    }

    @Test
    void retriesDeduplicateAndConflictingPayloadIsNotBenign() throws Exception {
        try (var guard = harness()) {
            Observation first = Fixtures.event("same", 1000);
            guard.processElement(new StreamRecord<>(first));
            guard.processElement(new StreamRecord<>(Fixtures.event("same", 1000)));
            assertEquals(1, guard.extractOutputValues().size());
            guard.processElement(new StreamRecord<>(Fixtures.event("same", 2000)));
            assertEquals(1, guard.getSideOutput(Errors.OUTPUT).size());
            assertTrue(guard.getSideOutput(Errors.OUTPUT).peek().getValue().contains("event_identity_conflict"));
            guard.processElement(new StreamRecord<>(Fixtures.event("next", 3000)));
            assertFalse(guard.extractOutputValues().get(1).complete);
        }
    }

    @Test
    void coverageAndMissingIdentityAreVisibleAndDegradeLaterEvidence() throws Exception {
        try (var guard = harness()) {
            Observation gap = Fixtures.event("gap", 1000);
            gap.coverage = true;
            gap.signal = "coverage";
            gap.namespace = null;
            gap.podUid = null;
            guard.processElement(new StreamRecord<>(gap));
            Observation missing = Fixtures.event("missing", 1001);
            missing.identityError = "missing_subject_identity";
            missing.podUid = null;
            guard.processElement(new StreamRecord<>(missing));
            assertTrue(guard.extractOutputValues().isEmpty());
            assertEquals(2, guard.getSideOutput(Errors.OUTPUT).size());
            guard.processElement(new StreamRecord<>(Fixtures.event("next", 2000)));
            assertFalse(guard.extractOutputValues().get(0).complete);
            guard.processElement(new StreamRecord<>(Fixtures.event("future", 62000)));
            assertTrue(guard.extractOutputValues().get(1).complete);
        }
    }

    @Test
    void sameEventIdentityInAnotherClusterOrReplayIsIndependent() throws Exception {
        try (var guard = harness()) {
            guard.processElement(new StreamRecord<>(Fixtures.event("same", 1000)));
            guard.processElement(new StreamRecord<>(Fixtures.event("same", 1000, "cluster-b", "live", "pod-a")));
            guard.processElement(new StreamRecord<>(Fixtures.event("same", 1000, "cluster-a", "replay", "pod-a")));
            assertEquals(3, guard.extractOutputValues().size());
        }
    }

    @Test
    void dedupHasExplicitCapacityAndExpiry() throws Exception {
        try (var guard = harness()) {
            guard.setStateTtlProcessingTime(0);
            for (int i = 0; i < SourceGuard.MAX_DEDUP; i++) {
                Observation event = Fixtures.event("event-" + i, 1000);
                guard.processElement(new StreamRecord<>(event));
                guard.getOutput().clear();
            }
            guard.processElement(new StreamRecord<>(Fixtures.event("over-limit", 1001)));
            assertTrue(guard.extractOutputValues().stream().allMatch(event -> event.coverage && !event.denied));
            assertTrue(guard.getSideOutput(Errors.OUTPUT).peek().getValue().contains("source_dedup_capacity"));
            guard.getOutput().clear();
            guard.setStateTtlProcessingTime(SourceGuard.DEDUP_TTL.toMillis() + 1);
            guard.processElement(new StreamRecord<>(Fixtures.event("after-ttl", 62000)));
            assertEquals(1, guard.extractOutputValues().size());
        }
    }
}
