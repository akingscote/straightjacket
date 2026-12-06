package io.straightjacket.correlation;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Files;
import java.nio.file.Path;
import org.apache.flink.configuration.Configuration;
import org.apache.flink.configuration.HighAvailabilityOptions;
import org.apache.flink.configuration.StateRecoveryOptions;
import org.apache.flink.kubernetes.configuration.KubernetesConfigOptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class RecoveryGuardTest {
    @TempDir Path directory;

    @Test
    void freshManualStartLatchesAndRestartCannotSilentlyDiscardState() throws Exception {
        String checkpoint = directory.resolve("checkpoints").toUri().toString();
        Configuration configuration = new Configuration();
        RecoveryGuard.check(checkpoint, configuration);
        assertTrue(Files.isRegularFile(directory.resolve("checkpoints").resolve(RecoveryGuard.MARKER)));
        assertThrows(IllegalStateException.class, () -> RecoveryGuard.check(checkpoint, configuration));
        Path metadata = directory.resolve("checkpoint-metadata");
        Files.writeString(metadata, "Guard fixture only; Flink validates real checkpoint contents.");
        configuration.set(StateRecoveryOptions.SAVEPOINT_PATH, metadata.toUri().toString());
        assertDoesNotThrow(() -> RecoveryGuard.check(checkpoint, configuration));
    }

    @Test
    void oldCheckpointFilesWithoutLatchStillRequireExplicitRestore() throws Exception {
        Path checkpoint = Files.createDirectory(directory.resolve("checkpoints"));
        Files.createDirectory(checkpoint.resolve("existing-job"));
        assertThrows(IllegalStateException.class,
                () -> RecoveryGuard.check(checkpoint.toUri().toString(), new Configuration()));
    }

    @Test
    void missingRestoreAndSkippingStateFailClosed() throws Exception {
        String checkpoint = directory.resolve("checkpoints").toUri().toString();
        Configuration configuration = new Configuration();
        configuration.set(StateRecoveryOptions.SAVEPOINT_PATH, directory.resolve("missing").toUri().toString());
        assertThrows(IllegalArgumentException.class, () -> RecoveryGuard.check(checkpoint, configuration));
        configuration.set(StateRecoveryOptions.SAVEPOINT_IGNORE_UNCLAIMED_STATE, true);
        assertThrows(IllegalArgumentException.class, () -> RecoveryGuard.check(checkpoint, configuration));
    }

    @Test
    void kubernetesHaRequiresExplicitIdentityAndDurableMetadataConfiguration() throws Exception {
        String checkpoint = directory.resolve("checkpoints").toUri().toString();
        Configuration configuration = new Configuration();
        configuration.set(HighAvailabilityOptions.HA_MODE, "kubernetes");
        assertThrows(IllegalArgumentException.class, () -> RecoveryGuard.check(checkpoint, configuration));
        configuration.set(HighAvailabilityOptions.HA_STORAGE_PATH, directory.resolve("recovery").toUri().toString());
        configuration.set(KubernetesConfigOptions.CLUSTER_ID, "sj-engine-detector");
        assertThrows(IllegalArgumentException.class, () -> RecoveryGuard.check(checkpoint, configuration));
        configuration.set(KubernetesConfigOptions.NAMESPACE, "straightjacket-processing");
        assertDoesNotThrow(() -> RecoveryGuard.check(checkpoint, configuration));
        assertFalse(Files.exists(directory.resolve("checkpoints").resolve(RecoveryGuard.MARKER)));
    }
}
