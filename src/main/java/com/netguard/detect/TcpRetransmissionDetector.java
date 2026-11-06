package com.netguard.detect;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Severity;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Passive detector for elevated TCP retransmission spikes on active connections.
 *
 * Explanations & Remediation:
 * Identifies duplicate segments indicating packet loss, duplex mismatch, MTU blackholes,
 * or buffer saturation without altering traffic.
 */
public final class TcpRetransmissionDetector implements Detector {
    public static final String ID = "tcp-retransmission-spike";
    public static final String NAME = "TCP Retransmission Detector";

    private static final int RETRANSMISSION_THRESHOLD = 5;
    private static final long WINDOW_MS = 5_000; // 5 seconds

    private static final class FlowState {
        long highestSeqSeen = -1;
        final Deque<Long> retransmissionTimes = new ArrayDeque<>();
    }

    private final Map<String, FlowState> flows = new ConcurrentHashMap<>();
    private final Set<String> alertedFlows = Collections.synchronizedSet(new HashSet<>());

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
        if (packet == null || packet.getTcpSequenceNumber() == null || packet.getPayloadLength() <= 0 ||
                packet.getSourceIp() == null || packet.getDestIp() == null ||
                packet.getSourcePort() == null || packet.getDestPort() == null) {
            return Collections.emptyList();
        }

        String flowKey = packet.getSourceIp() + ":" + packet.getSourcePort() + "->" +
                packet.getDestIp() + ":" + packet.getDestPort();

        long seq = packet.getTcpSequenceNumber() & 0xFFFFFFFFL;
        long len = packet.getPayloadLength();
        long now = packet.getTimestamp().toEpochMilli();

        FlowState state = flows.computeIfAbsent(flowKey, k -> new FlowState());

        // Check for retransmission: segment sequence ends before or at highest seen sequence
        boolean isRetransmission = false;
        if (state.highestSeqSeen >= 0) {
            long segEnd = (seq + len) & 0xFFFFFFFFL;
            int diff = (int) (segEnd - state.highestSeqSeen);
            if (diff <= 0) {
                isRetransmission = true;
            } else {
                state.highestSeqSeen = segEnd;
            }
        } else {
            state.highestSeqSeen = (seq + len) & 0xFFFFFFFFL;
        }

        if (isRetransmission) {
            state.retransmissionTimes.addLast(now);

            // Evict outside window
            long cutoff = now - WINDOW_MS;
            while (!state.retransmissionTimes.isEmpty() && state.retransmissionTimes.peekFirst() < cutoff) {
                state.retransmissionTimes.pollFirst();
            }

            if (state.retransmissionTimes.size() >= RETRANSMISSION_THRESHOLD) {
                String alertKey = flowKey + ":" + (now / WINDOW_MS);
                if (alertedFlows.add(alertKey)) {
                    int count = state.retransmissionTimes.size();
                    Severity sev = count >= 10 ? Severity.MEDIUM : Severity.LOW;

                    Alert alert = new Alert(
                            UUID.randomUUID().toString(),
                            packet.getSessionId(),
                            sev,
                            ID,
                            "Elevated TCP Retransmission Rate",
                            String.format("Flow %s experienced %d duplicate/retransmitted segments within 5s.", flowKey, count),
                            "A high concentration of retransmitted TCP segments was observed. This passive heuristic indicates transport degradation such as packet loss, physical duplex mismatch, buffer overruns, or MTU blackholes.",
                            "Check interface drop statistics, inspect switch port error counters (CRC/FCS), verify MTU/MSS settings, and inspect intermediate network hops for congestion.",
                            packet.getId(),
                            packet.getTimestamp()
                    );
                    return List.of(alert);
                }
            }
        }

        return Collections.emptyList();
    }

    @Override
    public synchronized void reset() {
        flows.clear();
        alertedFlows.clear();
    }
}
