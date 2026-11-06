package com.netguard.analysis;

import com.netguard.model.PacketRecord;
import com.netguard.privacy.CredentialRedactor;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Reassembles bidirectional TCP streams using sequence-based ordering.
 *
 * Implements:
 * 1. Strict sequence-number-based reassembly (never capture-order concatenation).
 * 2. Duplicate retransmission suppression.
 * 3. Out-of-order segment buffering and sequential draining.
 * 4. Explicit gap markers for missing segments.
 * 5. Bounded retention (max conversations, max stream bytes per conversation, idle expiration).
 * 6. Turn-based directional grouping with centralized credential redaction across segment boundaries.
 */
public final class StreamReassembler {

    public static final class StreamChunk {
        private final boolean clientToServer;
        private final String text;
        private final int byteCount;
        private final boolean gapMarker;

        public StreamChunk(boolean clientToServer, String text, int byteCount, boolean gapMarker) {
            this.clientToServer = clientToServer;
            this.text = text;
            this.byteCount = byteCount;
            this.gapMarker = gapMarker;
        }

        public boolean isClientToServer() {
            return clientToServer;
        }

        public String getText() {
            return text;
        }

        public int getByteCount() {
            return byteCount;
        }

        public boolean isGapMarker() {
            return gapMarker;
        }
    }

    public static final class ConversationStream {
        private final String conversationId;
        private final String clientEndpoint;
        private final String serverEndpoint;
        private final List<StreamChunk> chunks = new ArrayList<>();
        private int totalBytes = 0;
        private boolean truncated = false;

        // Turn buffer to reassemble continuous directional text across packet segments
        private Boolean currentTurnDirection = null;
        private final StringBuilder currentTurnRawText = new StringBuilder();

        public ConversationStream(String conversationId, String clientEndpoint, String serverEndpoint) {
            this.conversationId = conversationId;
            this.clientEndpoint = clientEndpoint;
            this.serverEndpoint = serverEndpoint;
        }

        public String getConversationId() { return conversationId; }
        public String getClientEndpoint() { return clientEndpoint; }
        public String getServerEndpoint() { return serverEndpoint; }
        public int getTotalBytes() { return totalBytes; }
        public boolean isTruncated() { return truncated; }

        public synchronized List<StreamChunk> getChunks() {
            flushCurrentTurn();
            return Collections.unmodifiableList(new ArrayList<>(chunks));
        }

        public synchronized void appendDirectionalData(boolean isClient, byte[] payload) {
            if (currentTurnDirection == null || currentTurnDirection != isClient) {
                flushCurrentTurn();
                currentTurnDirection = isClient;
            }
            String segmentText = new String(payload, StandardCharsets.ISO_8859_1);
            currentTurnRawText.append(segmentText);
            totalBytes += payload.length;
        }

        public synchronized void appendGapMarker(boolean isClient, long fromSeq, long toSeq) {
            flushCurrentTurn();
            String gapText = String.format("\n[... Missing TCP Segment: Seq %d to %d ...]\n", fromSeq, toSeq);
            chunks.add(new StreamChunk(isClient, gapText, 0, true));
        }

        private void flushCurrentTurn() {
            if (currentTurnDirection != null && currentTurnRawText.length() > 0) {
                String raw = currentTurnRawText.toString();
                // Apply credential redaction across the entire continuous directional turn
                String safe = CredentialRedactor.redactText(raw);
                chunks.add(new StreamChunk(currentTurnDirection, safe, raw.length(), false));
                currentTurnRawText.setLength(0);
                currentTurnDirection = null;
            }
        }

        public synchronized void setTruncated(boolean truncated) {
            this.truncated = truncated;
        }
    }

    public static int compareSeq(long s1, long s2) {
        return (int) (s1 - s2);
    }

    private static final class FlowDirectionState {
        Long nextExpectedSeq = null;
        final TreeMap<Long, byte[]> outOfOrderSegments = new TreeMap<>(StreamReassembler::compareSeq);
    }

    private static final class ConversationSession {
        final String clientEndpoint;
        final String serverEndpoint;
        final FlowDirectionState clientFlow = new FlowDirectionState();
        final FlowDirectionState serverFlow = new FlowDirectionState();
        final ConversationStream stream;
        long lastSeenTime;

        ConversationSession(String id, String clientEndpoint, String serverEndpoint, long now) {
            this.clientEndpoint = clientEndpoint;
            this.serverEndpoint = serverEndpoint;
            this.stream = new ConversationStream(id, clientEndpoint, serverEndpoint);
            this.lastSeenTime = now;
        }
    }

    private static final int MAX_ACTIVE_CONVERSATIONS = 500;
    private static final int MAX_STREAM_BYTES = 262144; // 256 KB max per stream
    private static final long IDLE_EXPIRY_MS = 300_000; // 5 minutes

    private final Map<String, ConversationSession> conversations = new ConcurrentHashMap<>();

    /**
     * Ingests a packet into the TCP conversation reassembler.
     */
    public synchronized void processPacket(PacketRecord packet) {
        if (packet == null || packet.getTcpFlagsSummary() == null || packet.getSourceIp() == null || packet.getDestIp() == null) {
            return;
        }

        String srcEp = packet.getSourceIp() + ":" + packet.getSourcePort();
        String dstEp = packet.getDestIp() + ":" + packet.getDestPort();
        String convKey = buildConversationKey(srcEp, dstEp);
        long now = packet.getTimestamp().toEpochMilli();

        // Evict idle conversations if capacity exceeded
        if (conversations.size() > MAX_ACTIVE_CONVERSATIONS) {
            long cutoff = now - IDLE_EXPIRY_MS;
            conversations.entrySet().removeIf(e -> e.getValue().lastSeenTime < cutoff);
        }

        ConversationSession conv = conversations.get(convKey);

        // A new SYN indicates a fresh connection reusing this 4-tuple
        if (packet.isSyn() && !packet.isAck()) {
            conv = new ConversationSession(convKey, srcEp, dstEp, now);
            conversations.put(convKey, conv);
        } else if (conv == null) {
            // First time seeing this conversation midway
            conv = new ConversationSession(convKey, srcEp, dstEp, now);
            conversations.put(convKey, conv);
        }

        conv.lastSeenTime = now;

        int payloadLen = packet.getPayloadLength();
        if (payloadLen <= 0) {
            return; // No TCP payload data to reassemble (pure ACK, SYN, FIN, etc.)
        }

        Long seqNum = packet.getTcpSequenceNumber();
        if (seqNum == null) return;

        boolean isClient = srcEp.equals(conv.clientEndpoint);
        FlowDirectionState flow = isClient ? conv.clientFlow : conv.serverFlow;

        if (conv.stream.getTotalBytes() >= MAX_STREAM_BYTES) {
            conv.stream.setTruncated(true);
            return;
        }

        byte[] payload = packet.getPayloadBytes();
        reassembleDirection(conv, flow, isClient, seqNum, payload);
    }

    private void reassembleDirection(ConversationSession conv, FlowDirectionState flow,
                                     boolean isClient, long seq, byte[] payload) {
        if (flow.nextExpectedSeq == null) {
            // Initial sequence number for this direction
            flow.nextExpectedSeq = seq & 0xFFFFFFFFL;
        }

        long expected = flow.nextExpectedSeq;
        int diff = (int) (seq - expected);

        if (diff < 0) {
            long overlap = -diff;
            if (overlap >= payload.length) {
                return; // Entirely duplicate retransmission; drop
            }
            // Trim duplicate prefix
            int newLen = (int) (payload.length - overlap);
            byte[] trimmed = new byte[newLen];
            System.arraycopy(payload, (int) overlap, trimmed, 0, newLen);
            payload = trimmed;
            seq = expected;
            diff = 0;
        }

        if (diff == 0) {
            // Sequential segment
            conv.stream.appendDirectionalData(isClient, payload);
            flow.nextExpectedSeq = (expected + payload.length) & 0xFFFFFFFFL;

            // Check if buffered out-of-order segments can now be drained sequentially
            while (!flow.outOfOrderSegments.isEmpty()) {
                Long nextKey = flow.outOfOrderSegments.firstKey();
                int kDiff = (int) (nextKey - flow.nextExpectedSeq);
                if (kDiff <= 0) {
                    byte[] oooData = flow.outOfOrderSegments.remove(nextKey);
                    if (kDiff < 0) {
                        long ov = -kDiff;
                        if (ov < oooData.length) {
                            int rem = (int) (oooData.length - ov);
                            byte[] tr = new byte[rem];
                            System.arraycopy(oooData, (int) ov, tr, 0, rem);
                            conv.stream.appendDirectionalData(isClient, tr);
                            flow.nextExpectedSeq = (flow.nextExpectedSeq + rem) & 0xFFFFFFFFL;
                        }
                    } else {
                        conv.stream.appendDirectionalData(isClient, oooData);
                        flow.nextExpectedSeq = (flow.nextExpectedSeq + oooData.length) & 0xFFFFFFFFL;
                    }
                } else {
                    break;
                }
            }
        } else {
            // Out-of-order segment (gap detected)
            if (flow.outOfOrderSegments.size() < 100) { // Bound buffer
                flow.outOfOrderSegments.put(seq & 0xFFFFFFFFL, payload);
            }
            // If gap exceeds 5 segments ahead, emit an explicit gap marker and advance
            if (flow.outOfOrderSegments.size() > 5) {
                Long earliestNext = flow.outOfOrderSegments.firstKey();
                conv.stream.appendGapMarker(isClient, expected, earliestNext);
                flow.nextExpectedSeq = earliestNext;
            }
        }
    }

    public synchronized byte[] getReassembledBytes(String srcIp, int srcPort, String dstIp, int dstPort, boolean clientToServer) {
        ConversationStream stream = getStream(srcIp, srcPort, dstIp, dstPort);
        if (stream == null) return new byte[0];
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        for (StreamChunk chunk : stream.getChunks()) {
            if (chunk.isClientToServer() == clientToServer && !chunk.isGapMarker()) {
                try {
                    baos.write(chunk.getText().getBytes(StandardCharsets.ISO_8859_1));
                } catch (IOException ignored) {}
            }
        }
        return baos.toByteArray();
    }

    public ConversationStream getStream(String srcIp, int srcPort, String dstIp, int dstPort) {
        String ep1 = srcIp + ":" + srcPort;
        String ep2 = dstIp + ":" + dstPort;
        String convKey = buildConversationKey(ep1, ep2);
        ConversationSession session = conversations.get(convKey);
        return session != null ? session.stream : null;
    }

    public static String buildConversationKey(String ep1, String ep2) {
        return (ep1.compareTo(ep2) < 0) ? ep1 + "<->" + ep2 : ep2 + "<->" + ep1;
    }

    public synchronized void reset() {
        conversations.clear();
    }
}
