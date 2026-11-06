package com.netguard.detect;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Severity;

import java.util.*;

/**
 * Passive detector for sudden traffic volume spikes exceeding rolling historical baselines.
 *
 * Explanations & Remediation:
 * Identifies sudden volumetric exfiltration, unexpected backup jobs, or volumetric surges
 * using explainable rolling statistical baselines with a mandatory warmup phase.
 */
public final class TrafficVolumeSpikeDetector implements Detector {
    public static final String ID = "traffic-volume-spike";
    public static final String NAME = "Traffic Volume Spike Detector";

    private static final long BUCKET_MS = 5_000; // 5-second buckets
    private static final int HISTORY_BUCKETS = 6; // 30 seconds total history
    private static final int MIN_WARMUP_BUCKETS = 3; // Requires at least 3 completed buckets
    private static final long MIN_SPIKE_BYTES = 500_000; // 500 KB minimum in window to avoid false positives on idle lines
    private static final double SPIKE_MULTIPLIER = 3.0; // 3x the baseline average

    private long currentBucketIndex = -1;
    private long currentBucketBytes = 0;
    private final List<Long> completedBuckets = new ArrayList<>();
    private final Set<Long> alertedBuckets = new HashSet<>();

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return NAME;
    }

    @Override
    public synchronized List<Alert> analyze(PacketRecord packet) {
        if (packet == null) return Collections.emptyList();

        long now = packet.getTimestamp().toEpochMilli();
        long bucketIndex = now / BUCKET_MS;
        int len = packet.getWireLength();

        if (currentBucketIndex < 0) {
            currentBucketIndex = bucketIndex;
            currentBucketBytes = len;
            return Collections.emptyList();
        }

        if (bucketIndex == currentBucketIndex) {
            currentBucketBytes += len;
        } else {
            // Bucket rolled over
            completedBuckets.add(currentBucketBytes);
            if (completedBuckets.size() > HISTORY_BUCKETS) {
                completedBuckets.remove(0);
            }
            currentBucketIndex = bucketIndex;
            currentBucketBytes = len;
        }

        // Check for spike against completed history
        if (completedBuckets.size() >= MIN_WARMUP_BUCKETS && currentBucketBytes >= MIN_SPIKE_BYTES) {
            double avg = completedBuckets.stream().mapToLong(Long::longValue).average().orElse(0.0);
            if (avg > 0 && currentBucketBytes >= (avg * SPIKE_MULTIPLIER)) {
                if (alertedBuckets.add(currentBucketIndex)) {
                    Alert alert = new Alert(
                            UUID.randomUUID().toString(),
                            packet.getSessionId(),
                            Severity.MEDIUM,
                            ID,
                            "Defensive Traffic Volume Spike Detected",
                            String.format("Traffic volume surged to %s in 5s (> %.1fx historical baseline average of %s).",
                                    formatBytes(currentBucketBytes), SPIKE_MULTIPLIER, formatBytes((long) avg)),
                            "Observed data transfer volume surged dramatically above the established rolling traffic baseline. This passive heuristic indicates sudden bulk file transfers, unexpected database backups, or possible unauthorized data exfiltration.",
                            "Inspect top talkers in the Dashboard to identify endpoints involved in the burst, verify data transfer authorization, and cross-reference with scheduled administrative workflows.",
                            packet.getId(),
                            packet.getTimestamp()
                    );
                    return List.of(alert);
                }
            }
        }

        return Collections.emptyList();
    }

    private static String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " B";
        int exp = (int) (Math.log(bytes) / Math.log(1024));
        char unit = "KMGTPE".charAt(exp - 1);
        return String.format("%.1f %sB", bytes / Math.pow(1024, exp), unit);
    }

    @Override
    public synchronized void reset() {
        currentBucketIndex = -1;
        currentBucketBytes = 0;
        completedBuckets.clear();
        alertedBuckets.clear();
    }
}
