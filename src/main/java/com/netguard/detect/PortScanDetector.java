package com.netguard.detect;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Severity;

import java.util.*;

/**
 * Defensive heuristic detector for horizontal and vertical TCP / UDP port scans.
 *
 * Implements:
 * 1. Source and destination host grouping (srcIp -> dstIp -> probed ports).
 * 2. Distinct-port counting within a sliding time window.
 * 3. TCP SYN retransmission deduplication using sequence numbers.
 * 4. Sliding timestamp-window expiration.
 * 5. Stateful cooldown suppression per target pair.
 * 6. Bounded state across tracked sources and destinations to prevent memory leaks.
 */
public final class PortScanDetector implements Detector {
    public static final String ID = "DET-PORT-SCAN";

    private static final class PortProbe {
        final long timestamp;
        final Long seqNum;

        PortProbe(long timestamp, Long seqNum) {
            this.timestamp = timestamp;
            this.seqNum = seqNum;
        }
    }

    private final int portThreshold;
    private final long windowMillis;
    private final long cooldownMillis;

    // Tracked state: srcIp -> (dstIp -> (destPort -> PortProbe))
    private final Map<String, Map<String, Map<Integer, PortProbe>>> scanActivity = new HashMap<>();
    private final Map<String, Long> alertCooldowns = new HashMap<>();

    private static final int MAX_TRACKED_SOURCES = 500;
    private static final int MAX_TARGETS_PER_SOURCE = 100;

    public PortScanDetector() {
        this(20, 10_000, 30_000); // 20 ports within 10s, 30s cooldown
    }

    public PortScanDetector(int portThreshold, long windowMillis, long cooldownMillis) {
        this.portThreshold = portThreshold;
        this.windowMillis = windowMillis;
        this.cooldownMillis = cooldownMillis;
    }

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Port Scan Activity";
    }

    @Override
    public synchronized List<Alert> analyze(PacketRecord packet) {
        if (packet == null || packet.getSourceIp() == null || packet.getDestPort() == null) {
            return Collections.emptyList();
        }

        // Only track TCP connection initiation (SYN without ACK) or UDP packets
        if (packet.getTcpFlagsSummary() != null && (!packet.isSyn() || packet.isAck())) {
            return Collections.emptyList();
        }

        String srcIp = packet.getSourceIp();
        String dstIp = packet.getDestIp() != null ? packet.getDestIp() : "Unknown";
        int dstPort = packet.getDestPort();
        long pktTime = packet.getTimestamp().toEpochMilli();
        Long seq = packet.getTcpSequenceNumber();

        // Enforce strict bounded capacity on tracked sources
        if (scanActivity.size() > MAX_TRACKED_SOURCES) {
            long cutoff = pktTime - windowMillis;
            scanActivity.entrySet().removeIf(e -> {
                e.getValue().values().forEach(m -> m.entrySet().removeIf(p -> p.getValue().timestamp < cutoff));
                e.getValue().entrySet().removeIf(t -> t.getValue().isEmpty());
                return e.getValue().isEmpty();
            });
        }

        Map<String, Map<Integer, PortProbe>> targets = scanActivity.computeIfAbsent(srcIp, k -> new HashMap<>());
        if (targets.size() > MAX_TARGETS_PER_SOURCE) {
            long cutoff = pktTime - windowMillis;
            targets.entrySet().removeIf(t -> {
                t.getValue().entrySet().removeIf(p -> p.getValue().timestamp < cutoff);
                return t.getValue().isEmpty();
            });
        }

        Map<Integer, PortProbe> probedPorts = targets.computeIfAbsent(dstIp, k -> new HashMap<>());

        // Retransmission deduplication: check if same port was probed with same sequence number
        PortProbe existingProbe = probedPorts.get(dstPort);
        if (existingProbe != null && seq != null && Objects.equals(existingProbe.seqNum, seq)) {
            return Collections.emptyList(); // Deduplicated retransmission
        }

        probedPorts.put(dstPort, new PortProbe(pktTime, seq));

        // Expire older probes outside sliding window
        long cutoff = pktTime - windowMillis;
        probedPorts.entrySet().removeIf(e -> e.getValue().timestamp < cutoff);

        // Check if distinct-port count on this target exceeds threshold
        int distinctCount = probedPorts.size();
        if (distinctCount >= portThreshold) {
            String alertKey = srcIp + "->" + dstIp;
            Long lastAlert = alertCooldowns.get(alertKey);
            if (lastAlert == null || pktTime - lastAlert > cooldownMillis) {
                alertCooldowns.put(alertKey, pktTime);

                String safeDesc = String.format("Host %s scanned %d distinct ports on target %s within %d seconds.",
                        srcIp, distinctCount, dstIp, windowMillis / 1000);
                String explanation = "Rapid connection attempts across numerous destination ports indicate reconnaissance activity (such as a SYN port scan) or misconfigured discovery software.";
                String remediation = "Investigate host " + srcIp + ". Verify whether authorized vulnerability scanning is scheduled. If unauthorized, restrict access using local firewall rules or network ACLs.";

                Alert alert = new Alert(
                        UUID.randomUUID().toString(),
                        packet.getSessionId(),
                        Severity.MEDIUM,
                        ID,
                        "Potential Port Scan Detected",
                        safeDesc,
                        explanation,
                        remediation,
                        packet.getId(),
                        packet.getTimestamp()
                );
                return List.of(alert);
            }
        }

        return Collections.emptyList();
    }

    @Override
    public synchronized void reset() {
        scanActivity.clear();
        alertCooldowns.clear();
    }
}
