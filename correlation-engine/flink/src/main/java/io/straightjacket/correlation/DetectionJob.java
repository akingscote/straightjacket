package io.straightjacket.correlation;

import java.io.IOException;
import java.util.Properties;
import org.apache.flink.api.common.eventtime.WatermarkStrategy;
import org.apache.flink.api.common.serialization.SimpleStringSchema;
import org.apache.flink.api.common.typeinfo.TypeInformation;
import org.apache.flink.connector.base.DeliveryGuarantee;
import org.apache.flink.connector.kafka.sink.KafkaRecordSerializationSchema;
import org.apache.flink.connector.kafka.sink.KafkaSink;
import org.apache.flink.connector.kafka.source.KafkaSource;
import org.apache.flink.connector.kafka.source.enumerator.initializer.OffsetsInitializer;
import org.apache.flink.connector.kafka.source.reader.deserializer.KafkaRecordDeserializationSchema;
import org.apache.flink.configuration.CheckpointingOptions;
import org.apache.flink.configuration.Configuration;
import org.apache.flink.configuration.ExternalizedCheckpointRetention;
import org.apache.flink.streaming.api.CheckpointingMode;
import org.apache.flink.streaming.api.datastream.DataStream;
import org.apache.flink.streaming.api.datastream.SingleOutputStreamOperator;
import org.apache.flink.streaming.api.environment.CheckpointConfig;
import org.apache.flink.streaming.api.environment.StreamExecutionEnvironment;
import org.apache.flink.util.Collector;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.OffsetResetStrategy;

public final class DetectionJob {
    public static final String OBSERVATIONS = "sj.observations.v1";
    public static final String FINDINGS = "sj.findings.v1";
    public static final String ERRORS = "sj.errors.v1";

    private DetectionJob() {}

    public static void main(String[] args) throws Exception {
        JobSettings settings = new JobSettings(System.getenv());
        StreamExecutionEnvironment env = StreamExecutionEnvironment.getExecutionEnvironment();
        configure(env, settings);
        Properties consumer = settings.kafkaProperties();
        consumer.setProperty("enable.auto.commit", "false");
        consumer.setProperty("isolation.level", "read_committed");
        consumer.setProperty("max.poll.records", "500");
        consumer.setProperty("max.partition.fetch.bytes", "1048576");
        consumer.setProperty("fetch.max.bytes", "4194304");
        KafkaSource<RawRecord> source = KafkaSource.<RawRecord>builder()
                .setBootstrapServers(settings.bootstrapServers)
                .setTopics(OBSERVATIONS)
                .setGroupId(settings.groupId)
                .setStartingOffsets(OffsetsInitializer.committedOffsets(OffsetResetStrategy.EARLIEST))
                .setProperties(consumer)
                .setDeserializer(new RawDeserializer())
                .build();
        DataStream<RawRecord> raw = env.fromSource(
                source, WatermarkStrategy.noWatermarks(), "canonical-observations")
                .uid("canonical-observations-v1");
        Pipeline pipeline = pipeline(raw);
        pipeline.findings.sinkTo(sink(settings, FINDINGS))
                .name("candidate-findings").uid("candidate-findings-v1");
        pipeline.errors.sinkTo(sink(settings, ERRORS))
                .name("quarantine-errors").uid("quarantine-errors-v1");
        RecoveryGuard.check(settings.checkpointUri, env.getConfiguration());
        env.execute("straightjacket-repeated-denied-network-v1");
    }

    static void configure(StreamExecutionEnvironment env, JobSettings settings) {
        Configuration configuration = new Configuration();
        configuration.set(CheckpointingOptions.CHECKPOINT_STORAGE, "filesystem");
        configuration.set(CheckpointingOptions.CHECKPOINTS_DIRECTORY, settings.checkpointUri);
        configuration.set(CheckpointingOptions.MAX_RETAINED_CHECKPOINTS, 3);
        env.configure(configuration);
        env.setParallelism(settings.parallelism);
        env.setMaxParallelism(128);
        env.enableCheckpointing(30_000, CheckpointingMode.EXACTLY_ONCE);
        CheckpointConfig checkpoint = env.getCheckpointConfig();
        checkpoint.setCheckpointTimeout(120_000);
        checkpoint.setMinPauseBetweenCheckpoints(10_000);
        checkpoint.setMaxConcurrentCheckpoints(1);
        checkpoint.setTolerableCheckpointFailureNumber(0);
        checkpoint.setExternalizedCheckpointRetention(
                ExternalizedCheckpointRetention.RETAIN_ON_CANCELLATION);
    }

    static Pipeline pipeline(DataStream<RawRecord> input) {
        SingleOutputStreamOperator<Observation> parsed = input.process(new ParseObservation())
                .name("validate-observation").uid("validate-observation-v1");
        Pipeline live = modePipeline(parsed, "live");
        Pipeline replay = modePipeline(parsed, "replay");
        return new Pipeline(live.findings.union(replay.findings),
                parsed.getSideOutput(Errors.OUTPUT).union(live.errors, replay.errors));
    }

    private static Pipeline modePipeline(DataStream<Observation> parsed, String mode) {
        SingleOutputStreamOperator<Observation> selected = parsed.filter(event -> event.mode.equals(mode))
                .name(mode + "-observations").uid(mode + "-observations-v1");
        SingleOutputStreamOperator<Observation> guarded = selected
                .keyBy(Observation::sourceKey).process(new SourceGuard())
                .name(mode + "-source-integrity-and-coverage").uid(mode + "-source-integrity-and-coverage-v1");
        SingleOutputStreamOperator<String> findings = guarded
                .keyBy(Observation::subjectKey).process(new DeniedRule())
                .name(mode + "-repeated-denied-network").uid(mode + "-repeated-denied-network-v1");
        DataStream<String> errors = guarded.getSideOutput(Errors.OUTPUT)
                .union(findings.getSideOutput(Errors.OUTPUT));
        return new Pipeline(findings, errors);
    }

    static KafkaSink<String> sink(JobSettings settings, String topic) throws IOException {
        Properties producer = settings.kafkaProperties();
        producer.setProperty("acks", "all");
        producer.setProperty("enable.idempotence", "true");
        producer.setProperty("max.in.flight.requests.per.connection", "5");
        producer.setProperty("delivery.timeout.ms", "120000");
        producer.setProperty("max.block.ms", "60000");
        producer.setProperty("buffer.memory", "33554432");
        producer.setProperty("max.request.size", "1048576");
        return KafkaSink.<String>builder()
                .setBootstrapServers(settings.bootstrapServers)
                .setKafkaProducerConfig(producer)
                .setDeliveryGuarantee(DeliveryGuarantee.AT_LEAST_ONCE)
                .setRecordSerializer(KafkaRecordSerializationSchema.<String>builder()
                        .setTopic(topic)
                        .setKeySerializationSchema(record -> {
                            try {
                                var node = Json.MAPPER.readTree(record);
                                if (topic.equals(FINDINGS))
                                    return Json.encode(java.util.List.of(node.path("cluster_uid").asText(),
                                            node.path("mode").asText(), node.path("subject").path("pod_uid").asText()))
                                            .getBytes(java.nio.charset.StandardCharsets.UTF_8);
                                return node.path("error_id").asText().getBytes(java.nio.charset.StandardCharsets.UTF_8);
                            } catch (IOException e) {
                                throw new IllegalArgumentException("Cannot serialize engine output", e);
                            }
                        })
                        .setValueSerializationSchema(new SimpleStringSchema()).build())
                .build();
    }

    record Pipeline(DataStream<String> findings, DataStream<String> errors) {}

    public static final class RawDeserializer implements KafkaRecordDeserializationSchema<RawRecord> {
        @Override
        public void deserialize(ConsumerRecord<byte[], byte[]> record, Collector<RawRecord> out) {
            out.collect(new RawRecord(record.value(), record.topic(), record.partition(), record.offset()));
        }

        @Override
        public TypeInformation<RawRecord> getProducedType() {
            return TypeInformation.of(RawRecord.class);
        }
    }
}
