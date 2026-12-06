package io.straightjacket.correlation;

import java.time.Duration;
import org.apache.flink.api.common.functions.OpenContext;
import org.apache.flink.api.common.state.MapState;
import org.apache.flink.api.common.state.MapStateDescriptor;
import org.apache.flink.api.common.state.StateTtlConfig;
import org.apache.flink.api.common.state.ValueState;
import org.apache.flink.api.common.state.ValueStateDescriptor;
import org.apache.flink.streaming.api.functions.KeyedProcessFunction;
import org.apache.flink.util.Collector;

/** Source-local integrity and conservative gap propagation, isolated by cluster and mode. */
public final class SourceGuard extends KeyedProcessFunction<String, Observation, Observation> {
    static final int MAX_DEDUP = 10000;
    static final int MAX_SUBJECTS = 1024;
    static final Duration DEDUP_TTL = Duration.ofMinutes(10);
    private transient MapState<String, String> fingerprints;
    private transient ValueState<Integer> count;
    private transient ValueState<Long> gapThrough;
    private transient MapState<String, String> subjects;

    @Override
    public void open(OpenContext context) throws Exception {
        StateTtlConfig ttl = StateTtlConfig.newBuilder(DEDUP_TTL)
                .setUpdateType(StateTtlConfig.UpdateType.OnCreateAndWrite)
                .setStateVisibility(StateTtlConfig.StateVisibility.NeverReturnExpired)
                .cleanupIncrementally(100, true).build();
        MapStateDescriptor<String, String> seen = new MapStateDescriptor<>(
                "source-event-fingerprints-v1", String.class, String.class);
        seen.enableTimeToLive(ttl);
        fingerprints = getRuntimeContext().getMapState(seen);
        ValueStateDescriptor<Integer> size = new ValueStateDescriptor<>("source-event-count-v1", Integer.class);
        size.enableTimeToLive(ttl);
        count = getRuntimeContext().getState(size);
        ValueStateDescriptor<Long> gaps = new ValueStateDescriptor<>("source-gap-through-v1", Long.class);
        gaps.enableTimeToLive(ttl);
        gapThrough = getRuntimeContext().getState(gaps);
        MapStateDescriptor<String, String> knownSubjects = new MapStateDescriptor<>(
                "source-subjects-v1", String.class, String.class);
        knownSubjects.enableTimeToLive(ttl);
        subjects = getRuntimeContext().getMapState(knownSubjects);
    }

    @Override
    public void processElement(Observation event, Context ctx, Collector<Observation> out) throws Exception {
        // Other signals are retained/projected; only network and coverage need rule state.
        if (!event.signal.equals("network") && !event.coverage) return;
        String old = fingerprints.get(event.eventId);
        if (old != null) {
            if (!old.equals(event.fingerprint)) {
                markGap(event, out);
                ctx.output(Errors.OUTPUT, Errors.record("event_identity_conflict", null, event));
            }
            return;
        }
        int size = count.value() == null ? 0 : count.value();
        if (size >= MAX_DEDUP) {
            size = 0;
            for (String ignored : fingerprints.keys()) size++;
        }
        if (size >= MAX_DEDUP) {
            markGap(event, out);
            ctx.output(Errors.OUTPUT, Errors.record("source_dedup_capacity", null, event));
            return;
        }
        fingerprints.put(event.eventId, event.fingerprint);
        count.update(size + 1);
        if (event.coverage || !event.complete) markGap(event, out);
        if (event.coverage) {
            ctx.output(Errors.OUTPUT, Errors.record("source_coverage_event", null, event));
            return;
        }
        if (!event.signal.equals("network")) return;
        if (event.identityError != null) {
            markGap(event, out);
            ctx.output(Errors.OUTPUT, Errors.record(event.identityError, null, event));
            return;
        }
        String subject = event.subjectKey();
        if (!subjects.contains(subject)) {
            int subjectCount = 0;
            for (String ignored : subjects.keys()) subjectCount++;
            if (subjectCount >= MAX_SUBJECTS) {
                markGap(event, out);
                ctx.output(Errors.OUTPUT, Errors.record("source_subject_capacity", null, event));
                return;
            }
        }
        subjects.put(subject, Json.encode(java.util.List.of(event.namespace, event.podUid)));
        Long gap = gapThrough.value();
        if (gap != null && event.ingressMs <= gap) {
            event.complete = false;
            event.reasons.add("source_gap_or_rejected_observation");
        }
        out.collect(event);
    }

    private void markGap(Observation event, Collector<Observation> out) throws Exception {
        Long previous = gapThrough.value();
        gapThrough.update(Math.max(previous == null ? 0 : previous, event.ingressMs + DeniedRule.WINDOW_MS));
        // Send explicit gaps to already-buffered subjects, not only to future observations.
        if (!event.coverage && event.identityError == null && !event.complete) return;
        for (String value : subjects.values()) {
            var subject = Json.MAPPER.readTree(value);
            Observation gap = Json.MAPPER.readValue(Json.encode(event), Observation.class);
            gap.namespace = subject.get(0).asText();
            gap.podUid = subject.get(1).asText();
            gap.denied = false;
            gap.coverage = true;
            gap.complete = false;
            gap.reasons.add("source_gap_or_rejected_observation");
            out.collect(gap);
        }
    }
}
