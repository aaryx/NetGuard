package com.netguard.detect;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Severity;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Passive detector for excessive host network fan-out (contacting unusually many distinct destination IPs).
 *
 * Explanations & Remediation:
 * Identifies horizontal port scanning, worm propagation, P2P peer discovery,
 * or mass lateral reconnaissance without active probing.
 */
public final class ExcessiveFanOutDetector implements Detector {
    public static final String ID = "excessive-fan-out";
    public static final String NAME = "Excessive Fan-Out Detector";

    private static final int FAN_OUT_THRESHOLD = 15;
    private static final long WINDOW_MS = 10_000; // 10 seconds

    private static final class HostContact {
        final String destIp;
        final long timestamp;
        HostContact(String destIp, long timestamp) {
            this.destIp = destIp;
            this.timestamp = timestamp;
        }
    }

    private final Map<String, Deque<HostContact>> contactsBySource = new ConcurrentHashMap<>();
    private final Set<String> alertedSources = Collections.synchronizedSet(new HashSet<>());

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
        if (packet == null || packet.getSourceIp() == null || packet.getDestIp() == null) {
            return Collections.emptyList();
        }

        String srcIp = packet.getSourceIp();
        String dstIp = packet.getDestIp();

        // Skip self traffic
        if (srcIp.equals(dstIp)) {
            return Collections.emptyList();
        }

        long now = packet.getTimestamp().toEpochMilli();
        Deque<HostContact> queue = contactsBySource.computeIfAbsent(srcIp, k -> new ArrayDeque<>());

        // Evict contacts outside window
        long cutoff = now - WINDOW_MS;
        while (!queue.isEmpty() && queue.peekFirst().timestamp < cutoff) {
            queue.pollFirst();
        }

        queue.addLast(new HostContact(dstIp, now));

        // Count unique destination IPs in current window
        Set<String> uniqueDests = new HashSet<>();
        for (HostContact c : queue) {
            uniqueDests.add(c.destIp);
        }

        if (uniqueDests.size() >= FAN_OUT_THRESHOLD) {
            String alertKey = srcIp + ":" + (now / WINDOW_MS);
            if (alertedSources.add(alertKey)) {
                int count = uniqueDests.size();
                Severity sev = count >= 30 ? Severity.HIGH : Severity.MEDIUM;

                Alert alert = new Alert(
                        UUID.randomUUID().toString(),
                        packet.getSessionId(),
                        sev,
                        ID,
                        "Excessive Host Network Fan-Out",
                        String.format("Source %s contacted %d distinct destination IPs within 10s.", srcIp, count),
                        "A single host initiated connections to an unusually high volume of distinct destination hosts in a short time window. This pattern frequently indicates horizontal network scanning, worm propagation, P2P activity, or automated network reconnaissance.",
                        String.format("Inspect active processes and open sockets on host %s, verify if host is an authorized scanner/proxy, and inspect firewall rules for unauthorized outbound scanning.", srcIp),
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
        contactsBySource.clear();
        alertedSources.clear();
    }
}
