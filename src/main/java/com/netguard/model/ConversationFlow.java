package com.netguard.model;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * Represents a bidirectional network conversation flow between two endpoints.
 */
public final class ConversationFlow {
    private final String conversationId;
    private final String endpointA; // lower endpoint (e.g. 192.168.1.10:443)
    private final String endpointB; // higher endpoint
    private final String ipA;
    private final int portA;
    private final String ipB;
    private final int portB;
    private final Protocol protocol;
    private Protocol applicationProtocol;
    private final Instant startTime;
    private Instant lastSeenTime;
    private long packetsAtoB;
    private long packetsBtoA;
    private long bytesAtoB;
    private long bytesBtoA;
    private String state; // e.g. SYN_SENT, ESTABLISHED, FIN_WAIT, CLOSED, RESET, ACTIVE
    private int alertCount;

    public ConversationFlow(String conversationId, String ipA, int portA, String ipB, int portB,
                            Protocol protocol, Protocol applicationProtocol, Instant startTime) {
        this.conversationId = Objects.requireNonNull(conversationId, "conversationId cannot be null");
        this.ipA = ipA;
        this.portA = portA;
        this.ipB = ipB;
        this.portB = portB;
        this.endpointA = ipA + ":" + portA;
        this.endpointB = ipB + ":" + portB;
        this.protocol = protocol != null ? protocol : Protocol.OTHER;
        this.applicationProtocol = applicationProtocol != null ? applicationProtocol : protocol;
        this.startTime = startTime != null ? startTime : Instant.now();
        this.lastSeenTime = this.startTime;
        this.packetsAtoB = 0;
        this.packetsBtoA = 0;
        this.bytesAtoB = 0;
        this.bytesBtoA = 0;
        this.state = "ACTIVE";
        this.alertCount = 0;
    }

    public ConversationFlow(String conversationId, String ipA, int portA, String ipB, int portB,
                            Protocol protocol, Protocol applicationProtocol, Instant startTime,
                            Instant lastSeenTime, long packetsAtoB, long packetsBtoA,
                            long bytesAtoB, long bytesBtoA, String state, int alertCount) {
        this.conversationId = Objects.requireNonNull(conversationId, "conversationId cannot be null");
        this.ipA = ipA;
        this.portA = portA;
        this.ipB = ipB;
        this.portB = portB;
        this.endpointA = ipA + ":" + portA;
        this.endpointB = ipB + ":" + portB;
        this.protocol = protocol != null ? protocol : Protocol.OTHER;
        this.applicationProtocol = applicationProtocol != null ? applicationProtocol : this.protocol;
        this.startTime = startTime != null ? startTime : Instant.now();
        this.lastSeenTime = lastSeenTime != null ? lastSeenTime : this.startTime;
        this.packetsAtoB = packetsAtoB;
        this.packetsBtoA = packetsBtoA;
        this.bytesAtoB = bytesAtoB;
        this.bytesBtoA = bytesBtoA;
        this.state = state != null ? state : "ACTIVE";
        this.alertCount = alertCount;
    }

    public synchronized void recordPacket(PacketRecord pkt, boolean isAtoB) {
        if (pkt == null) return;
        lastSeenTime = pkt.getTimestamp();
        int len = pkt.getWireLength();

        if (isAtoB) {
            packetsAtoB++;
            bytesAtoB += len;
        } else {
            packetsBtoA++;
            bytesBtoA += len;
        }

        // Update application protocol if more specific
        if (pkt.getProtocol() != Protocol.OTHER && pkt.getProtocol() != Protocol.TCP && pkt.getProtocol() != Protocol.UDP) {
            this.applicationProtocol = pkt.getProtocol();
        }

        // TCP state tracking
        if (pkt.getTcpFlagsSummary() != null) {
            boolean isSyn = pkt.isSyn() || pkt.getTcpFlagsSummary().contains("SYN");
            boolean isAck = pkt.isAck() || pkt.getTcpFlagsSummary().contains("ACK");
            boolean isFin = pkt.isFin() || pkt.getTcpFlagsSummary().contains("FIN");
            boolean isRst = pkt.isRst() || pkt.getTcpFlagsSummary().contains("RST");

            if (isRst) {
                state = "RESET";
            } else if (isFin) {
                state = "CLOSED";
            } else if (isSyn && !isAck) {
                state = "SYN_SENT";
            } else if (isSyn && isAck) {
                state = "SYN_ACK";
            } else if ("SYN_ACK".equals(state) && isAck) {
                state = "ESTABLISHED";
            } else if ("ACTIVE".equals(state) && isAck) {
                state = "ESTABLISHED";
            }
        }
    }

    public synchronized void incrementAlertCount() {
        alertCount++;
    }

    public String getConversationId() { return conversationId; }
    public String getEndpointA() { return endpointA; }
    public String getEndpointB() { return endpointB; }
    public String getIpA() { return ipA; }
    public int getPortA() { return portA; }
    public String getIpB() { return ipB; }
    public int getPortB() { return portB; }
    public Protocol getProtocol() { return protocol; }
    public synchronized Protocol getApplicationProtocol() { return applicationProtocol; }
    public Instant getStartTime() { return startTime; }
    public synchronized Instant getLastSeenTime() { return lastSeenTime; }
    public synchronized long getPacketsAtoB() { return packetsAtoB; }
    public synchronized long getPacketsBtoA() { return packetsBtoA; }
    public synchronized long getBytesAtoB() { return bytesAtoB; }
    public synchronized long getBytesBtoA() { return bytesBtoA; }
    public synchronized long getTotalPackets() { return packetsAtoB + packetsBtoA; }
    public synchronized long getTotalBytes() { return bytesAtoB + bytesBtoA; }
    public synchronized String getState() { return state; }
    public synchronized int getAlertCount() { return alertCount; }

    public synchronized long getDurationMillis() {
        return Math.max(0, Duration.between(startTime, lastSeenTime).toMillis());
    }
}
