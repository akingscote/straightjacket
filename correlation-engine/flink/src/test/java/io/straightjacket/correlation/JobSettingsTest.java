package io.straightjacket.correlation;

import static org.junit.jupiter.api.Assertions.*;

import java.util.HashMap;
import java.util.Map;
import org.apache.flink.streaming.api.environment.StreamExecutionEnvironment;
import org.junit.jupiter.api.Test;

class JobSettingsTest {
    static Map<String, String> environment() {
        return new HashMap<>(Map.of(
                "SJ_KAFKA_BOOTSTRAP_SERVERS", "kafka.invalid:9093",
                "SJ_KAFKA_GROUP_ID", "detector-v1",
                "SJ_KAFKA_SECURITY_PROTOCOL", "SSL",
                "SJ_FLINK_CHECKPOINT_URI", "file:///durable/checkpoints",
                "SJ_FLINK_CHECKPOINT_STORAGE_DURABLE", "true"));
    }

    @Test
    void plaintextAndImplicitEphemeralStateAreRejected() {
        Map<String, String> environment = environment();
        environment.remove("SJ_FLINK_CHECKPOINT_STORAGE_DURABLE");
        assertThrows(IllegalArgumentException.class, () -> new JobSettings(environment));
        environment.put("SJ_FLINK_CHECKPOINT_STORAGE_DURABLE", "true");
        environment.put("SJ_FLINK_CHECKPOINT_URI", "file:///tmp/checkpoints");
        assertThrows(IllegalArgumentException.class, () -> new JobSettings(environment));
        environment.put("SJ_FLINK_CHECKPOINT_URI", "file:///durable/checkpoints");
        environment.put("SJ_KAFKA_SECURITY_PROTOCOL", "PLAINTEXT");
        assertThrows(IllegalArgumentException.class, () -> new JobSettings(environment).kafkaProperties());
    }

    @Test
    void tlsVerificationAndCheckpointingAreMandatory() throws Exception {
        JobSettings settings = new JobSettings(environment());
        var properties = settings.kafkaProperties();
        assertEquals("https", properties.getProperty("ssl.endpoint.identification.algorithm"));
        assertEquals("TLSv1.3,TLSv1.2", properties.getProperty("ssl.enabled.protocols"));
        var env = StreamExecutionEnvironment.getExecutionEnvironment();
        DetectionJob.configure(env, settings);
        assertTrue(env.getCheckpointConfig().isCheckpointingEnabled());
        assertEquals(30_000, env.getCheckpointConfig().getCheckpointInterval());
        assertEquals(0, env.getCheckpointConfig().getTolerableCheckpointFailureNumber());
    }

    @Test
    void saslRequiresExplicitCredentialsAndRejectsAmbiguousSources() throws Exception {
        Map<String, String> environment = environment();
        environment.put("SJ_KAFKA_SECURITY_PROTOCOL", "SASL_SSL");
        environment.put("SJ_KAFKA_SASL_MECHANISM", "SCRAM-SHA-512");
        assertThrows(IllegalArgumentException.class, () -> new JobSettings(environment).kafkaProperties());
        environment.put("SJ_KAFKA_SASL_JAAS_CONFIG", "test-fixture-not-a-real-credential");
        assertNotNull(new JobSettings(environment).kafkaProperties().getProperty("sasl.jaas.config"));
        environment.put("SJ_KAFKA_SASL_JAAS_CONFIG_FILE", "unused-test-path");
        assertThrows(IllegalArgumentException.class, () -> new JobSettings(environment).kafkaProperties());
    }

    @Test
    void topologyBuildsWithActualKafkaConnector() throws Exception {
        var env = StreamExecutionEnvironment.getExecutionEnvironment();
        JobSettings settings = new JobSettings(environment());
        DetectionJob.configure(env, settings);
        var pipeline = DetectionJob.pipeline(env.fromData(Fixtures.raw(Fixtures.json("one", 1000).toString())));
        pipeline.findings().sinkTo(DetectionJob.sink(settings, DetectionJob.FINDINGS)).uid("test-findings");
        pipeline.errors().sinkTo(DetectionJob.sink(settings, DetectionJob.ERRORS)).uid("test-errors");
        String plan = env.getExecutionPlan();
        assertTrue(plan.contains("repeated-denied-network"));
        assertTrue(plan.contains("source-integrity-and-coverage"));
        assertTrue(plan.contains("live-observations"));
        assertTrue(plan.contains("replay-observations"));
    }
}
