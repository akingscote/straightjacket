package io.straightjacket.correlation;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.ObjectStreamClass;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ObservationCompatibilityTest {
    @Test
    void originalHaJobGraphObservationDeserializesWithoutClearingState(@TempDir Path directory)
            throws Exception {
        Path source = directory.resolve("Observation.java");
        Files.writeString(source, """
                package io.straightjacket.correlation;
                import java.io.Serializable;
                import java.util.ArrayList;
                import java.util.List;
                public class Observation implements Serializable {
                    public String eventId, clusterUid, brokerId, mode, namespace, podUid,
                            signal, fingerprint, rawHash, topic;
                    public int partition;
                    public long offset, ingressMs;
                    public boolean denied, coverage, complete;
                    public List<String> reasons = new ArrayList<>();
                    public String identityError;
                    public Observation() {}
                    public String sourceKey() { return ""; }
                    public String subjectKey() { return ""; }
                }
                """);
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(
                null, null, null, "-d", directory.toString(), source.toString()));
        byte[] serialized;
        try (var loader = new URLClassLoader(
                new URL[] {directory.toUri().toURL()}, ClassLoader.getPlatformClassLoader())) {
            Class<?> legacy = loader.loadClass(Observation.class.getName());
            Object value = legacy.getConstructor().newInstance();
            legacy.getField("eventId").set(value, "retained-event");
            legacy.getField("podUid").set(value, "original-pod");
            legacy.getField("denied").setBoolean(value, true);
            assertEquals(ObjectStreamClass.lookup(legacy).getSerialVersionUID(),
                    ObjectStreamClass.lookup(Observation.class).getSerialVersionUID());
            var bytes = new ByteArrayOutputStream();
            try (var stream = new ObjectOutputStream(bytes)) {
                stream.writeObject(value);
            }
            serialized = bytes.toByteArray();
        }
        try (var stream = new ObjectInputStream(new ByteArrayInputStream(serialized))) {
            Observation restored = (Observation) stream.readObject();
            assertEquals("retained-event", restored.eventId);
            assertEquals("original-pod", restored.podUid);
            assertTrue(restored.denied);
        }
    }
}
