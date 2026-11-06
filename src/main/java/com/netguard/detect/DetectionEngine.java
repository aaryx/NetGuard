package com.netguard.detect;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Orchestrates registered heuristic detectors, isolating individual detector failures
 * and maintaining failure metrics without leaking sensitive packet contents into logs.
 */
public final class DetectionEngine {
    private static final Logger log = LoggerFactory.getLogger(DetectionEngine.class);

    private final List<Detector> detectors = new ArrayList<>();
    private final Map<String, Boolean> enabledMap = new ConcurrentHashMap<>();
    private final Map<String, AtomicLong> failureCounts = new ConcurrentHashMap<>();

    public DetectionEngine() {
        // Register default detectors
        register(new CleartextCredentialDetector(), true);
        register(new InsecureProtocolDetector(), true);
        register(new WeakTlsDetector(), true);
        register(new PortScanDetector(), true);
        register(new ArpSpoofDetector(), true);
        register(new SynFloodDetector(), true);
        register(new DnsAnomalyDetector(), true);
        // NetGuard 2.0 Detectors
        register(new DnsFailureBurstDetector(), true);
        register(new TcpRetransmissionDetector(), true);
        register(new ExcessiveFanOutDetector(), true);
        register(new TrafficVolumeSpikeDetector(), true);
    }

    public synchronized void register(Detector detector, boolean enabled) {
        detectors.add(detector);
        enabledMap.put(detector.id(), enabled);
        failureCounts.put(detector.id(), new AtomicLong(0));
    }

    public void setEnabled(String detectorId, boolean enabled) {
        enabledMap.put(detectorId, enabled);
    }

    public boolean isEnabled(String detectorId) {
        return enabledMap.getOrDefault(detectorId, true);
    }

    public long getFailureCount(String detectorId) {
        AtomicLong count = failureCounts.get(detectorId);
        return count != null ? count.get() : 0;
    }

    /**
     * Executes all enabled detectors against the packet.
     * Catches and isolates any detector runtime failure without logging packet payload.
     */
    public List<Alert> analyze(PacketRecord packet) {
        if (packet == null) {
            return Collections.emptyList();
        }

        List<Alert> allAlerts = new ArrayList<>();

        for (Detector detector : detectors) {
            if (!isEnabled(detector.id())) {
                continue;
            }

            try {
                List<Alert> results = detector.analyze(packet);
                if (results != null && !results.isEmpty()) {
                    allAlerts.addAll(results);
                }
            } catch (Throwable t) {
                // Increment failure counter
                failureCounts.get(detector.id()).incrementAndGet();
                // CRITICAL DEFENSIVE REQUIREMENT: NEVER log packet contents or payloads when detector fails!
                log.warn("Detector '{}' encountered an internal error processing packet #{} [sessionId={}]: {}",
                        detector.id(), packet.getId(), packet.getSessionId(), t.getMessage());
            }
        }

        return allAlerts;
    }

    /**
     * Resets state for all detectors (e.g. at the start or end of a session).
     */
    public synchronized void resetAll() {
        for (Detector detector : detectors) {
            try {
                detector.reset();
            } catch (Exception e) {
                log.warn("Error resetting detector '{}': {}", detector.id(), e.getMessage());
            }
        }
    }

    public List<Detector> getDetectors() {
        return Collections.unmodifiableList(detectors);
    }
}
