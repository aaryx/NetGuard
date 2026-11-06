package com.netguard.parser;

import com.netguard.analysis.StreamReassembler;
import com.netguard.model.PacketRecord;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.util.*;

/**
 * Stateful, sequence-based bounded reassembler for TLS Handshake messages across TCP streams.
 *
 * Unified Capabilities and Defensive Bounds:
 * 1. Stateful TCP sequence reassembly:
 *    - Handles out-of-order delivery, retransmissions, partial overlaps, and 32-bit sequence wraparound.
 * 2. Multi-segment & Multi-record TLS Handshake assembly:
 *    - Handshake messages split across multiple TCP segments.
 *    - Handshake messages split across multiple TLS records (RFC 5246 Section 6.2.1).
 *    - Multiple Handshake messages combined inside a single TLS record.
 * 3. Strict RFC & DoS bounds:
 *    - TLS record length bounded to RFC 8446 max (16,384 bytes).
 *    - Handshake message length bounded to 65,536 bytes (64 KB).
 *    - Malformed or oversized handshake lengths safely discard corrupted state without memory exhaustion.
 *    - Bounded LRU flow cache (max 300 flows) with 10-second idle expiration.
 */
public final class TlsHandshakeReassembler {
    private static final Logger log = LoggerFactory.getLogger(TlsHandshakeReassembler.class);

    public static final int MAX_PENDING_FLOWS = 300;
    public static final int MAX_TLS_RECORD_LENGTH = 16384;
    public static final int MAX_HANDSHAKE_MESSAGE_LENGTH = 65536; // 64 KB cap
    public static final long IDLE_EXPIRATION_MS = 10_000;

    private static final class FlowTlsState {
        final String flowId;
        Long nextExpectedSeq = null;
        final TreeMap<Long, byte[]> outOfOrderSegments = new TreeMap<>(StreamReassembler::compareSeq);
        final ByteArrayOutputStream rawStreamBuffer = new ByteArrayOutputStream();
        final ByteArrayOutputStream handshakeBuffer = new ByteArrayOutputStream();
        int activeRecordVersion = 0x0303; // Default TLS 1.2
        long lastSeenTime;
        TlsHelloParser.TlsHelloInfo lastParsedHello = null;

        FlowTlsState(String flowId, long now) {
            this.flowId = flowId;
            this.lastSeenTime = now;
        }
    }

    private final Map<String, FlowTlsState> flows = Collections.synchronizedMap(
            new LinkedHashMap<>(32, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, FlowTlsState> eldest) {
                    return size() > MAX_PENDING_FLOWS;
                }
            }
    );

    /**
     * Ingests a captured network packet into the TLS reassembler.
     */
    public TlsHelloParser.TlsHelloInfo processPacket(PacketRecord packet) {
        if (packet == null || packet.getPayloadLength() <= 0) {
            return null;
        }

        String srcIp = packet.getSourceIp() != null ? packet.getSourceIp() : "";
        int srcPort = packet.getSourcePort() != null ? packet.getSourcePort() : 0;
        String dstIp = packet.getDestIp() != null ? packet.getDestIp() : "";
        int dstPort = packet.getDestPort() != null ? packet.getDestPort() : 0;

        String flowId = srcIp + ":" + srcPort + "->" + dstIp + ":" + dstPort;
        return processSegment(flowId, packet.getTcpSequenceNumber(), packet.getPayloadBytes());
    }

    /**
     * Processes a TCP segment with sequence number for a directional flow.
     */
    public synchronized TlsHelloParser.TlsHelloInfo processSegment(String flowId, Long seqNum, byte[] payload) {
        if (payload == null || payload.length == 0 || flowId == null) {
            return null;
        }

        long now = System.currentTimeMillis();
        FlowTlsState flow = flows.get(flowId);

        // Expire stale flows
        if (flow != null && (now - flow.lastSeenTime > IDLE_EXPIRATION_MS)) {
            flows.remove(flowId);
            flow = null;
        }

        if (flow == null) {
            // First time seeing this directional flow
            flow = new FlowTlsState(flowId, now);
            flows.put(flowId, flow);
        }

        flow.lastSeenTime = now;

        // Feed segment into TCP sequence reassembler for this flow
        reassembleTcpSegment(flow, seqNum, payload);

        // Process assembled continuous byte stream for TLS records and handshake messages
        return parseTlsFromStream(flow);
    }

    private void reassembleTcpSegment(FlowTlsState flow, Long seq, byte[] payload) {
        if (seq == null) {
            // No TCP sequence available, append directly as fallback
            try {
                flow.rawStreamBuffer.write(payload);
            } catch (Exception ignored) {}
            return;
        }

        if (flow.nextExpectedSeq == null) {
            // Check if this segment starts with TLS Handshake record header (0x16)
            boolean startsWithTls = (payload.length >= 5 && (payload[0] & 0xFF) == 0x16);
            if (startsWithTls) {
                flow.nextExpectedSeq = seq & 0xFFFFFFFFL;
            } else {
                // Out-of-order continuation segment arriving before the initial record header
                if (flow.outOfOrderSegments.size() < 64) {
                    flow.outOfOrderSegments.put(seq & 0xFFFFFFFFL, payload);
                }
                return;
            }
        }

        long expected = flow.nextExpectedSeq;
        int diff = StreamReassembler.compareSeq(seq, expected);

        if (diff < 0) {
            // Check if this lower sequence segment starts with TLS Handshake header (true start of stream)
            boolean isTrueTlsStart = (payload.length >= 5 && (payload[0] & 0xFF) == 0x16);
            if (isTrueTlsStart) {
                byte[] buffered = flow.rawStreamBuffer.toByteArray();
                if (buffered.length > 0) {
                    flow.outOfOrderSegments.put(expected, buffered);
                    flow.rawStreamBuffer.reset();
                }
                flow.nextExpectedSeq = seq & 0xFFFFFFFFL;
                expected = flow.nextExpectedSeq;
                diff = 0;
            } else {
                long overlap = -diff;
                if (overlap >= payload.length) {
                    return; // Entirely duplicate; drop
                }
                // Trim duplicate prefix
                int newLen = (int) (payload.length - overlap);
                byte[] trimmed = new byte[newLen];
                System.arraycopy(payload, (int) overlap, trimmed, 0, newLen);
                payload = trimmed;
                seq = expected;
                diff = 0;
            }
        }

        if (diff == 0) {
            // Sequential in-order segment
            flow.rawStreamBuffer.write(payload, 0, payload.length);
            flow.nextExpectedSeq = (expected + payload.length) & 0xFFFFFFFFL;

            // Drain any buffered out-of-order segments that can now be delivered sequentially
            while (!flow.outOfOrderSegments.isEmpty()) {
                Long nextKey = flow.outOfOrderSegments.firstKey();
                int kDiff = StreamReassembler.compareSeq(nextKey, flow.nextExpectedSeq);
                if (kDiff <= 0) {
                    byte[] oooData = flow.outOfOrderSegments.remove(nextKey);
                    if (kDiff < 0) {
                        long ov = -kDiff;
                        if (ov < oooData.length) {
                            int rem = (int) (oooData.length - ov);
                            flow.rawStreamBuffer.write(oooData, (int) ov, rem);
                            flow.nextExpectedSeq = (flow.nextExpectedSeq + rem) & 0xFFFFFFFFL;
                        }
                    } else {
                        flow.rawStreamBuffer.write(oooData, 0, oooData.length);
                        flow.nextExpectedSeq = (flow.nextExpectedSeq + oooData.length) & 0xFFFFFFFFL;
                    }
                } else {
                    break;
                }
            }
        } else {
            // Out-of-order segment (future sequence number)
            if (flow.outOfOrderSegments.size() < 64) {
                flow.outOfOrderSegments.put(seq & 0xFFFFFFFFL, payload);
            }
            // If out-of-order queue gets too large, bridge the gap to prevent stalling
            if (flow.outOfOrderSegments.size() > 8) {
                Long earliestNext = flow.outOfOrderSegments.firstKey();
                flow.nextExpectedSeq = earliestNext;
            }
        }
    }

    private TlsHelloParser.TlsHelloInfo parseTlsFromStream(FlowTlsState flow) {
        byte[] raw = flow.rawStreamBuffer.toByteArray();
        int offset = 0;

        // 1. Process TLS records from the continuous stream
        while (offset + 5 <= raw.length) {
            int contentType = raw[offset] & 0xFF;

            // If not a TLS record type (20=ChangeCipherSpec, 21=Alert, 22=Handshake, 23=AppData),
            // skip byte to find framing synchronization
            if (contentType < 20 || contentType > 23) {
                offset++;
                continue;
            }

            int recordVer = ((raw[offset + 1] & 0xFF) << 8) | (raw[offset + 2] & 0xFF);
            int recordLen = ((raw[offset + 3] & 0xFF) << 8) | (raw[offset + 4] & 0xFF);

            if (recordLen <= 0 || recordLen > MAX_TLS_RECORD_LENGTH) {
                // Malformed record length, discard byte and re-sync
                offset++;
                continue;
            }

            int totalRecordSize = 5 + recordLen;
            if (offset + totalRecordSize > raw.length) {
                // Incomplete record; wait for more TCP segments
                break;
            }

            // Record is complete! If ContentType == 0x16 (Handshake), append fragment to handshakeBuffer
            if (contentType == 0x16) {
                flow.activeRecordVersion = recordVer;
                flow.handshakeBuffer.write(raw, offset + 5, recordLen);
            }

            offset += totalRecordSize;
        }

        // Retain unconsumed stream bytes
        if (offset > 0) {
            byte[] remaining = new byte[raw.length - offset];
            System.arraycopy(raw, offset, remaining, 0, remaining.length);
            flow.rawStreamBuffer.reset();
            flow.rawStreamBuffer.write(remaining, 0, remaining.length);
        }

        // 2. Process Handshake messages from handshakeBuffer (supports splitting across TLS records & multiple per record)
        byte[] hsData = flow.handshakeBuffer.toByteArray();
        int hsOffset = 0;
        TlsHelloParser.TlsHelloInfo resultHello = null;

        while (hsOffset + 4 <= hsData.length) {
            int hsType = hsData[hsOffset] & 0xFF;
            int hsLen = ((hsData[hsOffset + 1] & 0xFF) << 16) |
                    ((hsData[hsOffset + 2] & 0xFF) << 8) |
                    (hsData[hsOffset + 3] & 0xFF);

            // Defensive bounds on handshake length
            if (hsLen <= 0 || hsLen > MAX_HANDSHAKE_MESSAGE_LENGTH) {
                // Malformed / oversized handshake message; reset to prevent DoS
                log.debug("Oversized or invalid TLS handshake length: {} bytes. Resetting flow buffer.", hsLen);
                flow.handshakeBuffer.reset();
                return null;
            }

            int totalHsSize = 4 + hsLen;
            if (hsOffset + totalHsSize > hsData.length) {
                // Handshake message is split across records; wait for next TLS record
                break;
            }

            // We have a complete Handshake message!
            // Synthesize a complete TLS record containing this handshake message for TlsHelloParser
            byte[] syntheticRecord = new byte[5 + totalHsSize];
            syntheticRecord[0] = 0x16;
            syntheticRecord[1] = (byte) ((flow.activeRecordVersion >> 8) & 0xFF);
            syntheticRecord[2] = (byte) (flow.activeRecordVersion & 0xFF);
            syntheticRecord[3] = (byte) ((totalHsSize >> 8) & 0xFF);
            syntheticRecord[4] = (byte) (totalHsSize & 0xFF);
            System.arraycopy(hsData, hsOffset, syntheticRecord, 5, totalHsSize);

            TlsHelloParser.TlsHelloInfo parsed = TlsHelloParser.parse(syntheticRecord);
            if (parsed != null && (parsed.isClientHello() || parsed.isServerHello())) {
                resultHello = parsed;
                flow.lastParsedHello = parsed;
            }

            hsOffset += totalHsSize;
        }

        // Retain unconsumed handshake fragment bytes
        if (hsOffset > 0) {
            byte[] remainingHs = new byte[hsData.length - hsOffset];
            System.arraycopy(hsData, hsOffset, remainingHs, 0, remainingHs.length);
            flow.handshakeBuffer.reset();
            flow.handshakeBuffer.write(remainingHs, 0, remainingHs.length);
        }

        if (resultHello != null) {
            if (!resultHello.isSplitOrTruncated()) {
                flows.remove(flow.flowId);
            }
            return resultHello;
        }

        // If no full hello was assembled in this batch, check if initial partial parse is available
        if (flow.lastParsedHello != null) {
            return flow.lastParsedHello;
        }

        // Initial partial fallback if at least record header was seen
        if (raw.length >= 9 && (raw[0] & 0xFF) == 0x16) {
            return TlsHelloParser.parse(raw);
        }

        return null;
    }

    public synchronized void clear() {
        flows.clear();
    }

    public synchronized int getPendingFlowCount() {
        return flows.size();
    }
}
