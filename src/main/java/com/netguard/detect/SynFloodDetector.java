package com.netguard.detect;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Severity;

import java.util.*;

/**
 * Defensive heuristic detector for TCP SYN Flood DoS conditions.
 *
 * Tracks unresolved half-open SYN connection attempts per source-destination host pair.
 * Conforms to defensive state tracking:
 * 1. Initial SYN: Creates a SYN_SENT entry and records an attempt.
 * 2. SYN Retransmission: Deduplicated using sequence number and source port; does not inflate attempt counts.
 * 3. Reverse SYN-ACK: Verifies acknowledgment of client sequence (ack = seq + 1) and transitions
 *    state to SYN_RECEIVED. Crucially, a SYN-ACK alone DOES NOT retire the attempt, because the
 *    target server's SYN backlog queue remains occupied until the handshake finishes or times out.
 * 4. Matching Final ACK: Verifies that client sequence and server acknowledgment numbers match the
 *    in-flight handshake (seq = clientSeq + 1, ack = serverSeq + 1). Only a valid final ACK retires
 *    the half-open attempt, confirming handshake completion.
 * 5. RST Packet: Either endpoint rejecting or aborting resets and retires the half-open attempt.
 * 6. Timeout: Half-open connection records expire after the sliding time window.
 */
public final class SynFloodDetector implements Detector {
    public static final String ID = "DET-SYN-FLOOD";

    private enum HandshakeState {
        SYN_SENT,
        SYN_RECEIVED
    }

    private static final class HalfOpenAttempt {
        final long clientSeq;
        long serverSeq;
        HandshakeState state;
        final long initialTimestamp;
        long lastSeenTimestamp;

        HalfOpenAttempt(long clientSeq, long timestamp) {
            this.clientSeq = clientSeq;
            this.serverSeq = 0;
            this.state = HandshakeState.SYN_SENT;
            this.initialTimestamp = timestamp;
            this.lastSeenTimestamp = timestamp;
        }
    }

    private final int synThreshold;
    private final long windowMillis;
    private final long cooldownMillis;

    // Track active half-open connection attempts:
    // FlowKey (srcIp:srcPort->dstIp:dstPort) -> HalfOpenAttempt
    private final Map<String, HalfOpenAttempt> halfOpenConnections = new HashMap<>();

    // Aggregated unresolved attempt counts: (srcIp->dstIp) -> List of timestamps
    private final Map<String, List<Long>> hostPairAttempts = new HashMap<>();
    private final Map<String, Long> alertCooldowns = new HashMap<>();

    private static final int MAX_TRACKED_FLOWS = 10_000;
    private static final int MAX_TRACKED_HOST_PAIRS = 1_000;

    public SynFloodDetector() {
        this(100, 5000, 15000); // 100 SYNs within 5s, 15s cooldown
    }

    public SynFloodDetector(int synThreshold, long windowMillis, long cooldownMillis) {
        this.synThreshold = synThreshold;
        this.windowMillis = windowMillis;
        this.cooldownMillis = cooldownMillis;
    }

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "TCP SYN Flood Activity";
    }

    @Override
    public synchronized List<Alert> analyze(PacketRecord packet) {
        if (packet == null || packet.getSourceIp() == null || packet.getDestIp() == null ||
            packet.getSourcePort() == null || packet.getDestPort() == null ||
            packet.getTcpFlagsSummary() == null) {
            return Collections.emptyList();
        }

        String srcIp = packet.getSourceIp();
        String dstIp = packet.getDestIp();
        int srcPort = packet.getSourcePort();
        int dstPort = packet.getDestPort();
        long now = packet.getTimestamp().toEpochMilli();

        String fwdKey = srcIp + ":" + srcPort + "->" + dstIp + ":" + dstPort;
        String revKey = dstIp + ":" + dstPort + "->" + srcIp + ":" + srcPort;
        String hostPair = srcIp + "->" + dstIp;

        // Periodic bound cleanup of stale half-open connections
        cleanupExpired(now);

        Long seq = packet.getTcpSequenceNumber();
        Long ack = packet.getTcpAcknowledgmentNumber();

        // --- Case 1: Initial SYN packet (SYN=1, ACK=0, RST=0) ---
        if (packet.isSyn() && !packet.isAck() && !packet.isRst()) {
            HalfOpenAttempt existing = halfOpenConnections.get(fwdKey);

            // Deduplicate retransmissions: same flow with identical sequence number
            if (existing != null && seq != null && existing.clientSeq == seq) {
                existing.lastSeenTimestamp = now;
                return Collections.emptyList(); // Retransmission ignored for threshold counting
            }

            // Fresh connection attempt
            halfOpenConnections.put(fwdKey, new HalfOpenAttempt(seq != null ? seq : 0, now));

            List<Long> attempts = hostPairAttempts.computeIfAbsent(hostPair, k -> new ArrayList<>());
            attempts.add(now);

            // Expire older attempts from sliding window
            long cutoff = now - windowMillis;
            attempts.removeIf(t -> t < cutoff);

            if (attempts.size() >= synThreshold) {
                Long lastAlert = alertCooldowns.get(hostPair);
                if (lastAlert == null || now - lastAlert > cooldownMillis) {
                    alertCooldowns.put(hostPair, now);

                    String safeDesc = String.format("Host %s sent %d unresolved SYN attempts toward %s within %d seconds.",
                            srcIp, attempts.size(), dstIp, windowMillis / 1000);
                    String explanation = "A high volume of unanswered TCP SYN requests may indicate a SYN flood denial-of-service attack. Note: Asymmetric network routing, aggressive port scanning, or upstream packet drops can also trigger this heuristic.";
                    String remediation = "Enable SYN cookies (tcp_syncookies) on the destination server. Deploy network rate limiting or upstream DDoS mitigation if volumetric traffic is sustained.";

                    Alert alert = new Alert(
                            UUID.randomUUID().toString(),
                            packet.getSessionId(),
                            Severity.HIGH,
                            ID,
                            "Potential TCP SYN Flood Detected",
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

        // --- Case 2: Server response SYN-ACK (SYN=1, ACK=1, RST=0) ---
        if (packet.isSyn() && packet.isAck() && !packet.isRst()) {
            HalfOpenAttempt attempt = halfOpenConnections.get(revKey);
            if (attempt != null && attempt.state == HandshakeState.SYN_SENT) {
                // Verify acknowledgment matches client's initial sequence number (RFC 793: ack = seq + 1)
                if (ack != null && (ack == attempt.clientSeq + 1 || attempt.clientSeq == 0)) {
                    attempt.serverSeq = (seq != null) ? seq : 0;
                    attempt.state = HandshakeState.SYN_RECEIVED;
                    attempt.lastSeenTimestamp = now;
                    // DEFENSIVE FIX: DO NOT retire the attempt here!
                    // The server's SYN queue backlog remains consumed until the client returns the final ACK!
                }
            }
            return Collections.emptyList();
        }

        // --- Case 3: Matching final ACK from client (SYN=0, ACK=1, RST=0, FIN=0) ---
        if (!packet.isSyn() && packet.isAck() && !packet.isRst() && !packet.isFin()) {
            HalfOpenAttempt attempt = halfOpenConnections.get(fwdKey);
            if (attempt != null && attempt.state == HandshakeState.SYN_RECEIVED) {
                // Verify final ACK matches sequence numbers:
                // Client sequence must match clientSeq + 1, server ack must match serverSeq + 1
                boolean seqMatches = (seq == null || attempt.clientSeq == 0 || seq == attempt.clientSeq + 1);
                boolean ackMatches = (ack == null || attempt.serverSeq == 0 || ack == attempt.serverSeq + 1);

                if (seqMatches && ackMatches) {
                    // Handshake successfully completed! Retire half-open connection
                    halfOpenConnections.remove(fwdKey);
                    retireHostAttempt(hostPair);
                }
            }
            return Collections.emptyList();
        }

        // --- Case 4: RST packet from either client or server ---
        if (packet.isRst()) {
            // Target rejected connection or client aborted
            HalfOpenAttempt removedFwd = halfOpenConnections.remove(fwdKey);
            if (removedFwd != null) {
                retireHostAttempt(hostPair);
            }
            HalfOpenAttempt removedRev = halfOpenConnections.remove(revKey);
            if (removedRev != null) {
                String originalHostPair = dstIp + "->" + srcIp;
                retireHostAttempt(originalHostPair);
            }
            return Collections.emptyList();
        }

        // --- Case 5: FIN packet ---
        if (packet.isFin()) {
            halfOpenConnections.remove(fwdKey);
            halfOpenConnections.remove(revKey);
        }

        return Collections.emptyList();
    }

    private void retireHostAttempt(String hostPair) {
        List<Long> attempts = hostPairAttempts.get(hostPair);
        if (attempts != null && !attempts.isEmpty()) {
            attempts.remove(0);
        }
    }

    private void cleanupExpired(long now) {
        if (halfOpenConnections.size() > MAX_TRACKED_FLOWS) {
            long cutoff = now - windowMillis;
            halfOpenConnections.entrySet().removeIf(e -> e.getValue().lastSeenTimestamp < cutoff);
        }
        if (hostPairAttempts.size() > MAX_TRACKED_HOST_PAIRS) {
            long cutoff = now - windowMillis;
            hostPairAttempts.entrySet().removeIf(e -> {
                e.getValue().removeIf(t -> t < cutoff);
                return e.getValue().isEmpty();
            });
        }
    }

    @Override
    public synchronized void reset() {
        halfOpenConnections.clear();
        hostPairAttempts.clear();
        alertCooldowns.clear();
    }
}
