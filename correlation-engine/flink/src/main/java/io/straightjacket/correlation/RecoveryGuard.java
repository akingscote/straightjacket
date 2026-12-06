package io.straightjacket.correlation;

import java.io.IOException;
import java.net.URI;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.apache.flink.configuration.ReadableConfig;
import org.apache.flink.configuration.StateRecoveryOptions;
import org.apache.flink.configuration.HighAvailabilityOptions;
import org.apache.flink.kubernetes.configuration.KubernetesConfigOptions;
import org.apache.flink.kubernetes.highavailability.KubernetesHaServicesFactory;

/** Persistent bootstrap latch, not leader election or a replacement for Flink HA metadata. */
final class RecoveryGuard {
    static final String MARKER = ".straightjacket-restore-required";

    private RecoveryGuard() {}

    static void check(String checkpointUri, ReadableConfig configuration) throws IOException {
        if (configuration.get(StateRecoveryOptions.SAVEPOINT_IGNORE_UNCLAIMED_STATE))
            throw new IllegalArgumentException("Skipping unrestored detector state is forbidden");
        String ha = configuration.get(HighAvailabilityOptions.HA_MODE);
        if ("kubernetes".equalsIgnoreCase(ha)) {
            configuration.getOptional(HighAvailabilityOptions.HA_STORAGE_PATH)
                    .filter(value -> !value.isBlank())
                    .orElseThrow(() -> new IllegalArgumentException("Kubernetes HA requires persistent storageDir"));
            configuration.getOptional(KubernetesConfigOptions.CLUSTER_ID)
                    .filter(value -> !value.isBlank())
                    .orElseThrow(() -> new IllegalArgumentException("Kubernetes HA requires a stable cluster-id"));
            if (!configuration.toMap().containsKey(KubernetesConfigOptions.NAMESPACE.key())
                    || configuration.get(KubernetesConfigOptions.NAMESPACE).isBlank())
                throw new IllegalArgumentException("Kubernetes HA requires an explicit namespace");
            // Resolve the provided runtime factory without opening an API connection here.
            KubernetesHaServicesFactory.class.getName();
            return;
        }
        if (ha != null && !ha.equalsIgnoreCase("none"))
            throw new IllegalArgumentException("Only explicit Kubernetes HA or guarded manual recovery is supported");
        URI uri = URI.create(checkpointUri);
        if (!"file".equals(uri.getScheme()))
            throw new IllegalArgumentException("Manual recovery requires a durable shared mounted checkpoint directory");
        Path directory = Path.of(uri);
        String restore = configuration.get(StateRecoveryOptions.SAVEPOINT_PATH);
        boolean restoring = restore != null && !restore.isBlank();
        if (restoring) {
            URI restoreUri = URI.create(restore);
            Path restorePath = restoreUri.getScheme() == null ? Path.of(restore) : Path.of(restoreUri);
            Path metadata = Files.isDirectory(restorePath) ? restorePath.resolve("_metadata") : restorePath;
            if (!Files.isRegularFile(metadata) || !Files.isReadable(metadata))
                throw new IllegalArgumentException("Explicit restore metadata is missing or unreadable");
        }
        Files.createDirectories(directory);
        Path marker = directory.resolve(MARKER);
        if (!restoring) {
            try (var contents = Files.list(directory)) {
                if (contents.findAny().isPresent())
                    throw new IllegalStateException(
                            "Detector state directory is not new; restart requires explicit --fromSavepoint");
            }
        }
        try {
            Files.createFile(marker);
        } catch (FileAlreadyExistsException e) {
            if (!restoring)
                throw new IllegalStateException("Detector restart requires explicit --fromSavepoint", e);
        }
    }
}
