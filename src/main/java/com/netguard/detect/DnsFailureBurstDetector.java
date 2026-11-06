package com.netguard.detect;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.model.Severity;
import com.netguard.parser.DnsMessageParser;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Passive defensive detector for unusual bursts of DNS resolution failures (NXDOMAIN/SERVFAIL).
 *
 * Explanations & Remediation:
 * Detects domain generation algorithms (DGA), malware command-and-control beaconing,
 * or broken internal configurations without active queries or decryption.
 */
public final class DnsFailureBurstDetector implements Detector {
    public static final String ID = "dns-failure-burst";
    public static final String NAME = "DNS Failure Burst Detector";

    private static final int BURST_THRESHOLD = 5;
    private static final long WINDOW_MS = 10_000; // 10 seconds

    // Client IP -> list of failure timestamps
    private final Map<String, Deque<Long>> failureTimestamps = new ConcurrentHashMap<>();
    private final Set<String> alertedClients = Collections.synchronizedSet(new HashSet<>());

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
        if (packet == null || packet.getPayloadLength() <= 0) {
            return Collections.emptyList();
        }

        boolean isDns = (packet.getProtocol() == Protocol.DNS) ||
                (packet.getSourcePort() != null && packet.getSourcePort() == 53) ||
                (packet.getDestPort() != null && packet.getDestPort() == 53);

        if (!isDns) return Collections.emptyList();

        boolean isTcp = packet.getTcpFlagsSummary() != null;
        DnsMessageParser.DnsMessageInfo dnsInfo = DnsMessageParser.parse(packet.getPayloadBytes(), isTcp);
        if (dnsInfo == null || !dnsInfo.isResponse()) {
            return Collections.emptyList();
        }

        int rcode = dnsInfo.getRcode();
        // Check for NXDOMAIN (3) or SERVFAIL (2)
        if (rcode != 2 && rcode != 3) {
            return Collections.emptyList();
        }

        String clientIp = packet.getDestIp();
        if (clientIp == null || clientIp.isBlank()) {
            return Collections.emptyList();
        }

        long now = packet.getTimestamp().toEpochMilli();
        Deque<Long> queue = failureTimestamps.computeIfAbsent(clientIp, k -> new ArrayDeque<>());

        // Evict outside window
        long cutoff = now - WINDOW_MS;
        while (!queue.isEmpty() && queue.peekFirst() < cutoff) {
            queue.pollFirst();
        }

        queue.addLast(now);

        if (queue.size() >= BURST_THRESHOLD) {
            String alertKey = clientIp + ":" + (now / WINDOW_MS);
            if (alertedClients.add(alertKey)) {
                int count = queue.size();
                Severity sev = count >= 10 ? Severity.HIGH : Severity.MEDIUM;
                String rcodeName = dnsInfo.getRcodeName();

                Alert alert = new Alert(
                        UUID.randomUUID().toString(),
                        packet.getSessionId(),
                        sev,
                        ID,
                        "Unusual DNS Resolution Failure Burst",
                        String.format("Host %s received %d DNS failures (%s) within 10s.", clientIp, count, rcodeName),
                        "An unusually high rate of domain resolution errors was observed. This heuristic indicates potential malware Domain Generation Algorithms (DGA), command-and-control beaconing, or broken internal service configurations.",
                        String.format("Isolate host %s, check querying processes with netstat or EDR, inspect DNS query logs for pseudo-random domain names, and verify decommissioned internal endpoints.", clientIp),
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
        failureTimestamps.clear();
        alertedClients.clear();
    }
}
