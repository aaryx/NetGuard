package com.netguard.parser;

import com.netguard.model.PacketRecord;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Stateful bounded reassembler for TLS Handshake records split across TCP segments.
 *
 * Capabilities and Bounded Guarantees:
 * 1. Buffers initial split TLS Handshake records (record type 0x16) and subsequent in-order TCP segments.
 * 2. Enforces RFC 8446 maximum TLS record length (16,384 bytes + 5-byte header).
 * 3. Enforces an LRU bounded flow cache (max 200 concurrent flows) with 10-second idle expiration.
 * 4. Yields a fully parsed TlsHelloInfo once the complete handshake record is assembled.
 */
public final class TlsHandshakeReassembler {
    private static final Logger log = LoggerFactory.getLogger(TlsHandshakeReassembler.class);

    public static final int MAX_PENDING_FLOWS = 200;
    public static final int MAX_TLS_RECORD_LENGTH = 16384;
    public static final long IDLE_EXPIRATION_MS = 10000;

    private static final class PendingAssembly {
        final int expectedTotalLength;
        Long nextExpectedSeq;
        final long createdTime;
        final ByteArrayOutputStream buffer;

        PendingAssembly(int expectedTotalLength, Long nextExpectedSeq, long createdTime) {
            this.expectedTotalLength = expectedTotalLength;
            this.nextExpectedSeq = nextExpectedSeq;
            this.createdTime = createdTime;
            this.buffer = new ByteArrayOutputStream(expectedTotalLength);
        }
    }

    private final Map<String, PendingAssembly> pendingFlows = Collections.synchronizedMap(
            new LinkedHashMap<>(16, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, PendingAssembly> eldest) {
                    return size() > MAX_PENDING_FLOWS;
                }
            }
    );

    /**
     * Processes a network packet, reassembling TLS handshake segments if split across packets.
     * Returns a TlsHelloInfo if a complete record is present or newly assembled, or partial/null otherwise.
     */
    public TlsHelloParser.TlsHelloInfo processPacket(PacketRecord packet) {
        if (packet == null || packet.getPayloadLength() <= 0) {
            return null;
        }

        String flowId = (packet.getSourceIp() != null ? packet.getSourceIp() : "") + ":" +
                (packet.getSourcePort() != null ? packet.getSourcePort() : 0) + "->" +
                (packet.getDestIp() != null ? packet.getDestIp() : "") + ":" +
                (packet.getDestPort() != null ? packet.getDestPort() : 0);

        return processSegment(flowId, packet.getTcpSequenceNumber(), packet.getPayloadBytes());
    }

    /**
     * Processes a TCP segment belonging to a directional flow.
     */
    public synchronized TlsHelloParser.TlsHelloInfo processSegment(String flowId, Long seqNum, byte[] payload) {
        if (payload == null || payload.length == 0) {
            return null;
        }

        long now = System.currentTimeMillis();
        PendingAssembly pending = pendingFlows.get(flowId);

        // Check expiration on existing pending assembly
        if (pending != null && (now - pending.createdTime > IDLE_EXPIRATION_MS)) {
            pendingFlows.remove(flowId);
            pending = null;
        }

        if (pending == null) {
            // New record inspection
            if (payload.length < 5 || (payload[0] & 0xFF) != 0x16) {
                return null; // Not a TLS Handshake record start
            }

            int recordLength = ((payload[3] & 0xFF) << 8) | (payload[4] & 0xFF);
            if (recordLength <= 0 || recordLength > MAX_TLS_RECORD_LENGTH) {
                return TlsHelloParser.parse(payload);
            }

            int expectedTotal = 5 + recordLength;
            if (payload.length >= expectedTotal) {
                // Complete record in a single segment
                return TlsHelloParser.parse(payload);
            }

            // Split TLS record: buffer first segment and track next expected sequence
            Long nextSeq = (seqNum != null) ? seqNum + payload.length : null;
            pending = new PendingAssembly(expectedTotal, nextSeq, now);
            try {
                pending.buffer.write(payload);
            } catch (IOException ignored) {}

            pendingFlows.put(flowId, pending);
            // Return initial partial parse (marked splitOrTruncated = true)
            return TlsHelloParser.parse(payload);
        } else {
            // Continuation segment for this flow
            if (pending.nextExpectedSeq != null && seqNum != null) {
                if (!seqNum.equals(pending.nextExpectedSeq)) {
                    log.debug("Out of sequence TLS segment for flow {}: expected {}, got {}",
                            flowId, pending.nextExpectedSeq, seqNum);
                    return null;
                }
                pending.nextExpectedSeq = seqNum + payload.length;
            }

            try {
                pending.buffer.write(payload);
            } catch (IOException ignored) {}

            if (pending.buffer.size() >= pending.expectedTotalLength) {
                // Fully reassembled record
                pendingFlows.remove(flowId);
                byte[] fullRecord = pending.buffer.toByteArray();
                return TlsHelloParser.parse(fullRecord);
            }

            // Still awaiting more segments
            return null;
        }
    }

    public synchronized void clear() {
        pendingFlows.clear();
    }

    public synchronized int getPendingFlowCount() {
        return pendingFlows.size();
    }
}
