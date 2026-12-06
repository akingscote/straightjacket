package io.straightjacket.correlation;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Properties;
import java.util.Set;

public final class JobSettings {
    public final String bootstrapServers;
    public final String groupId;
    public final String checkpointUri;
    public final int parallelism;
    private final Map<String, String> environment;

    public JobSettings(Map<String, String> environment) {
        this.environment = Map.copyOf(environment);
        bootstrapServers = required("SJ_KAFKA_BOOTSTRAP_SERVERS");
        groupId = required("SJ_KAFKA_GROUP_ID");
        checkpointUri = required("SJ_FLINK_CHECKPOINT_URI");
        URI uri = URI.create(checkpointUri);
        if (uri.getScheme() == null || uri.getPath() == null || uri.getPath().isBlank()
                || uri.getUserInfo() != null || uri.getQuery() != null || uri.getFragment() != null)
            throw new IllegalArgumentException("SJ_FLINK_CHECKPOINT_URI must be an absolute non-secret storage URI");
        if (!"true".equals(environment.get("SJ_FLINK_CHECKPOINT_STORAGE_DURABLE")))
            throw new IllegalArgumentException("Explicit durable checkpoint storage acknowledgement is required");
        if (uri.getScheme().equals("file")) {
            Path path = Path.of(uri).normalize();
            if (!path.isAbsolute() || path.getParent() == null
                    || path.startsWith("/tmp") || path.startsWith("/var/tmp"))
                throw new IllegalArgumentException("Local checkpoints require a durable mounted directory");
        }
        parallelism = Integer.parseInt(environment.getOrDefault("SJ_FLINK_PARALLELISM", "1"));
        if (parallelism < 1 || parallelism > 32)
            throw new IllegalArgumentException("SJ_FLINK_PARALLELISM must be between 1 and 32");
    }

    public Properties kafkaProperties() throws IOException {
        Properties properties = new Properties();
        String protocol = required("SJ_KAFKA_SECURITY_PROTOCOL");
        if (!Set.of("SSL", "SASL_SSL").contains(protocol))
            throw new IllegalArgumentException("Kafka transport must use SSL or SASL_SSL");
        properties.setProperty("security.protocol", protocol);
        properties.setProperty("ssl.endpoint.identification.algorithm", "https");
        properties.setProperty("ssl.enabled.protocols", "TLSv1.3,TLSv1.2");
        copy(properties, "ssl.truststore.location", "SJ_KAFKA_SSL_TRUSTSTORE_LOCATION");
        copy(properties, "ssl.truststore.type", "SJ_KAFKA_SSL_TRUSTSTORE_TYPE");
        secret(properties, "ssl.truststore.password", "SJ_KAFKA_SSL_TRUSTSTORE_PASSWORD");
        copy(properties, "ssl.keystore.location", "SJ_KAFKA_SSL_KEYSTORE_LOCATION");
        copy(properties, "ssl.keystore.type", "SJ_KAFKA_SSL_KEYSTORE_TYPE");
        secret(properties, "ssl.keystore.password", "SJ_KAFKA_SSL_KEYSTORE_PASSWORD");
        secret(properties, "ssl.key.password", "SJ_KAFKA_SSL_KEY_PASSWORD");
        if (protocol.equals("SASL_SSL")) {
            String mechanism = required("SJ_KAFKA_SASL_MECHANISM");
            if (!Set.of("PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512").contains(mechanism))
                throw new IllegalArgumentException("Unsupported SASL mechanism");
            properties.setProperty("sasl.mechanism", mechanism);
            secret(properties, "sasl.jaas.config", "SJ_KAFKA_SASL_JAAS_CONFIG");
            if (!properties.containsKey("sasl.jaas.config"))
                throw new IllegalArgumentException("SASL JAAS configuration must come from environment or mounted file");
        }
        properties.setProperty("request.timeout.ms", "30000");
        properties.setProperty("default.api.timeout.ms", "60000");
        return properties;
    }

    private String required(String key) {
        String value = environment.get(key);
        if (value == null || value.isBlank()) throw new IllegalArgumentException("Missing " + key);
        return value;
    }

    private void copy(Properties result, String property, String variable) {
        String value = environment.get(variable);
        if (value != null && !value.isBlank()) result.setProperty(property, value);
    }

    private void secret(Properties result, String property, String variable) throws IOException {
        String value = environment.get(variable);
        String file = environment.get(variable + "_FILE");
        if (value != null && file != null)
            throw new IllegalArgumentException("Configure either " + variable + " or its mounted file, not both");
        if (file != null) {
            Path path = Path.of(file);
            if (Files.size(path) > 16384) throw new IllegalArgumentException("Credential file exceeds size limit");
            value = Files.readString(path).stripTrailing();
        }
        if (value != null && !value.isBlank()) result.setProperty(property, value);
    }
}
