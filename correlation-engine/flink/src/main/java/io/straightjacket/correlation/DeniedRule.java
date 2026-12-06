package io.straightjacket.correlation;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import org.apache.flink.api.common.functions.OpenContext;
import org.apache.flink.api.common.state.ValueState;
import org.apache.flink.api.common.state.ValueStateDescriptor;
import org.apache.flink.api.common.state.MapState;
import org.apache.flink.api.common.state.MapStateDescriptor;
import org.apache.flink.api.common.state.StateTtlConfig;
import org.apache.flink.streaming.api.functions.KeyedProcessFunction;
import org.apache.flink.util.Collector;

public final class DeniedRule extends KeyedProcessFunction<String, Observation, String> {
    static final long WINDOW_MS = 60_000;
    static final long IDLE_TTL_MS = Duration.ofMinutes(10).toMillis();
    static final long MAX_OUT_OF_ORDER_MS = 10_000;
    static final int THRESHOLD = 5;
    static final String RULE_ID = "repeated-denied-network";
    static final String RULE_VERSION = "1.0.0";
    private transient ValueState<String> state;
    private transient MapState<String, String> identities;
    private transient ValueState<Integer> identityCount;

    public static class Snapshot {
        public int formatVersion = 2;
        public List<Observation> candidates = new ArrayList<>();
        public long latestIngressMs = -1;
        public long incompleteThrough;
        public long idleTimer;
        public Observation last;

        public Snapshot() {}
    }

    @Override
    public void open(OpenContext context) throws Exception {
        state = getRuntimeContext().getState(new ValueStateDescriptor<>("denied-network-v1", String.class));
        StateTtlConfig ttl = StateTtlConfig.newBuilder(SourceGuard.DEDUP_TTL)
                .setUpdateType(StateTtlConfig.UpdateType.OnCreateAndWrite)
                .setStateVisibility(StateTtlConfig.StateVisibility.NeverReturnExpired)
                .cleanupIncrementally(100, true).build();
        MapStateDescriptor<String, String> identityDescriptor = new MapStateDescriptor<>(
                "subject-event-identities-v1", String.class, String.class);
        identityDescriptor.enableTimeToLive(ttl);
        identities = getRuntimeContext().getMapState(identityDescriptor);
        ValueStateDescriptor<Integer> countDescriptor = new ValueStateDescriptor<>(
                "subject-event-count-v1", Integer.class);
        countDescriptor.enableTimeToLive(ttl);
        identityCount = getRuntimeContext().getState(countDescriptor);
    }

    @Override
    public void processElement(Observation event, Context ctx, Collector<String> out) throws Exception {
        Snapshot current = read();
        String previous = identities.get(event.eventId);
        int count = identityCount.value() == null ? 0 : identityCount.value();
        if (previous != null && previous.equals(event.fingerprint) && !event.coverage) return;
        if (count >= SourceGuard.MAX_DEDUP) {
            count = 0;
            for (String ignored : identities.keys()) count++;
        }
        if (previous != null && !previous.equals(event.fingerprint) && !event.coverage) {
            current.incompleteThrough = Math.max(current.incompleteThrough,
                    Math.max(event.ingressMs, current.latestIngressMs) + WINDOW_MS);
            ctx.output(Errors.OUTPUT, Errors.record("subject_event_identity_conflict", null, event));
        } else if (count >= SourceGuard.MAX_DEDUP && previous == null) {
            current.incompleteThrough = Math.max(current.incompleteThrough, event.ingressMs + WINDOW_MS);
            ctx.output(Errors.OUTPUT, Errors.record("subject_dedup_capacity", null, event));
        } else if (event.ingressMs < current.latestIngressMs - MAX_OUT_OF_ORDER_MS) {
            current.incompleteThrough = Math.max(current.incompleteThrough, current.latestIngressMs + WINDOW_MS);
            ctx.output(Errors.OUTPUT, Errors.record("late_observation", null, event));
        } else {
            if (!event.coverage) {
                identities.put(event.eventId, event.fingerprint);
                if (previous == null) identityCount.update(count + 1);
            }
            if (event.ingressMs < current.latestIngressMs) {
                event.complete = false;
                event.reasons.add("out_of_order_ingress");
                ctx.output(Errors.OUTPUT, Errors.record("out_of_order_observation", null, event));
            }
            current.latestIngressMs = Math.max(current.latestIngressMs, event.ingressMs);
            current.candidates.removeIf(old -> old.ingressMs < current.latestIngressMs - WINDOW_MS);
            if (!event.complete) current.incompleteThrough = Math.max(
                    current.incompleteThrough, current.latestIngressMs + WINDOW_MS);
            if (event.denied) {
                current.candidates.add(event);
                if (current.candidates.size() == THRESHOLD) {
                    out.collect(finding(current.candidates,
                            current.latestIngressMs <= current.incompleteThrough));
                    current.candidates.clear();
                }
            }
        }
        current.last = event;
        if (current.idleTimer != 0) ctx.timerService().deleteProcessingTimeTimer(current.idleTimer);
        current.idleTimer = ctx.timerService().currentProcessingTime() + IDLE_TTL_MS;
        ctx.timerService().registerProcessingTimeTimer(current.idleTimer);
        state.update(Json.encode(current));
    }

    @Override
    public void onTimer(long timestamp, OnTimerContext ctx, Collector<String> out) throws Exception {
        if (state.value() == null) return;
        Snapshot current = read();
        if (timestamp != current.idleTimer) return;
        if (!current.candidates.isEmpty()) {
            ctx.output(Errors.OUTPUT, Errors.record("idle_rule_state_expired", null, current.last));
        }
        state.clear();
        identities.clear();
        identityCount.clear();
    }

    private Snapshot read() throws Exception {
        String value = state.value();
        if (value == null) return new Snapshot();
        if (Json.MAPPER.readTree(value).path("formatVersion").asInt() != 2)
            throw new IllegalStateException("Unsupported detector state; explicit state migration is required");
        return Json.MAPPER.readValue(value, Snapshot.class);
    }

    static String finding(List<Observation> events, boolean degraded) {
        Observation subject = events.get(0);
        List<String> evidence = events.stream().map(e -> e.eventId).sorted().toList();
        long end = events.stream().mapToLong(e -> e.ingressMs).max().orElseThrow();
        TreeSet<String> reasons = new TreeSet<>();
        reasons.add("fast_path_unfinalized_window");
        for (Observation event : events) {
            reasons.addAll(event.reasons);
            if (!event.complete) degraded = true;
        }
        if (degraded) reasons.add("incomplete_detection_window");
        List<String> boundedReasons = reasons.stream().limit(31).collect(java.util.stream.Collectors.toCollection(ArrayList::new));
        if (reasons.size() > 31) boundedReasons.add("additional_coverage_reasons_omitted");
        String id = Json.hash(Json.encode(List.of(
                "finding-v1", RULE_ID, RULE_VERSION, subject.subjectKey(), end, evidence)));
        Map<String, Object> output = new LinkedHashMap<>();
        output.put("schema_version", 1);
        output.put("finding_id", id);
        output.put("cluster_uid", subject.clusterUid);
        output.put("subject", Map.of("namespace", subject.namespace, "pod_uid", subject.podUid));
        output.put("rule", Map.of("id", RULE_ID, "version", RULE_VERSION));
        output.put("severity", "high");
        output.put("confidence", "supported");
        output.put("evidence_ids", evidence);
        output.put("coverage", Map.of("complete", false, "reasons", boundedReasons));
        output.put("recommended_action", "consider-pause");
        output.put("mode", subject.mode);
        return Json.encode(output);
    }
}
