package io.straightjacket.correlation;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;

/** Minimal, bounded projection; source facts never enter keyed rule state. */
public class Observation implements Serializable {
    // Retain the identity embedded in existing Flink HA job graphs.
    private static final long serialVersionUID = -2982629355288320668L;

    public String eventId;
    public String clusterUid;
    public String brokerId;
    public String mode;
    public String namespace;
    public String podUid;
    public String signal;
    public String fingerprint;
    public String rawHash;
    public String topic;
    public int partition;
    public long offset;
    public long ingressMs;
    public boolean denied;
    public boolean coverage;
    public boolean complete;
    public List<String> reasons = new ArrayList<>();
    public String identityError;

    public Observation() {}

    public String sourceKey() {
        return Json.encode(List.of(clusterUid, mode, brokerId));
    }

    public String subjectKey() {
        return Json.encode(List.of(clusterUid, mode, namespace, podUid));
    }
}
