package com.netguard.model;

import java.time.Instant;
import java.util.*;

/**
 * Immutable model representing a captured network packet and its parsed layer metadata.
 * Defensive protections:
 * - Raw packet bytes are defensively cloned to protect against accidental mutation.
 * - toString() NEVER includes raw payload bytes or reconstructed cleartext.
 * - Distinguishes unavailable values from real zero values (ports, seq/ack are nullable).
 */
public final class PacketRecord {
    private final long id;
    private final String sessionId;
    private final Instant timestamp;

    private final String sourceMac;
    private final String destMac;
    private final String sourceIp;
    private final String destIp;
    private final Integer sourcePort;
    private final Integer destPort;

    private final Protocol protocol;
    private final int capturedLength;
    private final int wireLength;
    private final String summary;
    private final String linkLayerType;
    private final int linkType;

    // TCP specific fields (null if not a TCP packet)
    private final Long tcpSequenceNumber;
    private final Long tcpAcknowledgmentNumber;
    private final String tcpFlagsSummary;
    private final boolean syn;
    private final boolean ack;
    private final boolean fin;
    private final boolean rst;
    private final boolean psh;
    private final boolean urg;

    // Payload demarcation in rawBytes
    private final int payloadOffset;
    private final int payloadLength;

    // Structured metadata for Packet Details pane: Layer name -> (Key -> Value)
    private final Map<String, Map<String, String>> layerDetails;

    // Bounded in-memory raw packet bytes
    private final byte[] rawBytes;

    // Security & investigation metadata
    private final Severity alertSeverity;
    private final boolean bookmarked;
    private final String bookmarkNote;
    private final TrafficDirection trafficDirection;

    public PacketRecord(Builder builder) {
        this.id = builder.id;
        this.sessionId = Objects.requireNonNull(builder.sessionId, "sessionId cannot be null");
        this.timestamp = Objects.requireNonNull(builder.timestamp, "timestamp cannot be null");
        this.sourceMac = builder.sourceMac;
        this.destMac = builder.destMac;
        this.sourceIp = builder.sourceIp;
        this.destIp = builder.destIp;
        this.sourcePort = builder.sourcePort;
        this.destPort = builder.destPort;
        this.protocol = Objects.requireNonNull(builder.protocol, "protocol cannot be null");
        this.capturedLength = builder.capturedLength;
        this.wireLength = builder.wireLength > 0 ? builder.wireLength : builder.capturedLength;
        this.summary = Objects.requireNonNull(builder.summary, "summary cannot be null");
        this.linkLayerType = builder.linkLayerType != null ? builder.linkLayerType : "Ethernet";
        this.linkType = builder.linkType > 0 ? builder.linkType : 1;

        this.tcpSequenceNumber = builder.tcpSequenceNumber;
        this.tcpAcknowledgmentNumber = builder.tcpAcknowledgmentNumber;
        this.tcpFlagsSummary = builder.tcpFlagsSummary;
        this.syn = builder.syn;
        this.ack = builder.ack;
        this.fin = builder.fin;
        this.rst = builder.rst;
        this.psh = builder.psh;
        this.urg = builder.urg;

        this.payloadOffset = builder.payloadOffset;
        this.payloadLength = builder.payloadLength;

        // Defensive copy of layer details
        Map<String, Map<String, String>> layers = new LinkedHashMap<>();
        if (builder.layerDetails != null) {
            for (Map.Entry<String, Map<String, String>> entry : builder.layerDetails.entrySet()) {
                layers.put(entry.getKey(), Collections.unmodifiableMap(new LinkedHashMap<>(entry.getValue())));
            }
        }
        this.layerDetails = Collections.unmodifiableMap(layers);

        // Defensive copy of raw bytes
        this.rawBytes = builder.rawBytes != null ? builder.rawBytes.clone() : new byte[0];

        this.alertSeverity = builder.alertSeverity;
        this.bookmarked = builder.bookmarked;
        this.bookmarkNote = builder.bookmarkNote != null ? builder.bookmarkNote : "";
        this.trafficDirection = builder.trafficDirection != null ? builder.trafficDirection : TrafficDirection.TRANSIT_OR_UNKNOWN;
    }

    public long getId() {
        return id;
    }

    public String getSessionId() {
        return sessionId;
    }

    public Instant getTimestamp() {
        return timestamp;
    }

    public String getSourceMac() {
        return sourceMac;
    }

    public String getDestMac() {
        return destMac;
    }

    public String getSourceIp() {
        return sourceIp;
    }

    public String getDestIp() {
        return destIp;
    }

    public Integer getSourcePort() {
        return sourcePort;
    }

    public Integer getDestPort() {
        return destPort;
    }

    public Protocol getProtocol() {
        return protocol;
    }

    public int getCapturedLength() {
        return capturedLength;
    }

    public int getWireLength() {
        return wireLength;
    }

    public String getSummary() {
        return summary;
    }

    public String getLinkLayerType() {
        return linkLayerType;
    }

    public int getLinkType() {
        return linkType;
    }

    public Long getTcpSequenceNumber() {
        return tcpSequenceNumber;
    }

    public Long getTcpAcknowledgmentNumber() {
        return tcpAcknowledgmentNumber;
    }

    public String getTcpFlagsSummary() {
        return tcpFlagsSummary;
    }

    public boolean isSyn() {
        return syn;
    }

    public boolean isAck() {
        return ack;
    }

    public boolean isFin() {
        return fin;
    }

    public boolean isRst() {
        return rst;
    }

    public boolean isPsh() {
        return psh;
    }

    public boolean isUrg() {
        return urg;
    }

    public int getPayloadOffset() {
        return payloadOffset;
    }

    public int getPayloadLength() {
        return payloadLength;
    }

    public Map<String, Map<String, String>> getLayerDetails() {
        return layerDetails;
    }

    /**
     * Returns a defensive clone of the raw packet bytes.
     */
    public byte[] getRawBytes() {
        return rawBytes.clone();
    }

    public int getRawBytesLength() {
        return rawBytes.length;
    }

    /**
     * Extracts payload bytes if offset and length are valid.
     */
    public byte[] getPayloadBytes() {
        if (payloadOffset >= 0 && payloadLength > 0 && payloadOffset + payloadLength <= rawBytes.length) {
            byte[] payload = new byte[payloadLength];
            System.arraycopy(rawBytes, payloadOffset, payload, 0, payloadLength);
            return payload;
        }
        return new byte[0];
    }

    public Severity getAlertSeverity() {
        return alertSeverity;
    }

    public boolean isBookmarked() {
        return bookmarked;
    }

    public String getBookmarkNote() {
        return bookmarkNote;
    }

    public TrafficDirection getTrafficDirection() {
        return trafficDirection;
    }

    public Builder toBuilder() {
        Builder b = new Builder();
        b.id = this.id;
        b.sessionId = this.sessionId;
        b.timestamp = this.timestamp;
        b.sourceMac = this.sourceMac;
        b.destMac = this.destMac;
        b.sourceIp = this.sourceIp;
        b.destIp = this.destIp;
        b.sourcePort = this.sourcePort;
        b.destPort = this.destPort;
        b.protocol = this.protocol;
        b.capturedLength = this.capturedLength;
        b.wireLength = this.wireLength;
        b.summary = this.summary;
        b.linkLayerType = this.linkLayerType;
        b.linkType = this.linkType;
        b.tcpSequenceNumber = this.tcpSequenceNumber;
        b.tcpAcknowledgmentNumber = this.tcpAcknowledgmentNumber;
        b.tcpFlagsSummary = this.tcpFlagsSummary;
        b.syn = this.syn;
        b.ack = this.ack;
        b.fin = this.fin;
        b.rst = this.rst;
        b.psh = this.psh;
        b.urg = this.urg;
        b.payloadOffset = this.payloadOffset;
        b.payloadLength = this.payloadLength;
        b.layerDetails = new LinkedHashMap<>(this.layerDetails);
        b.rawBytes = this.rawBytes;
        b.alertSeverity = this.alertSeverity;
        b.bookmarked = this.bookmarked;
        b.bookmarkNote = this.bookmarkNote;
        b.trafficDirection = this.trafficDirection;
        return b;
    }

    public PacketRecord withAlertSeverity(Severity severity) {
        if (this.alertSeverity == severity) return this;
        return toBuilder().alertSeverity(severity).build();
    }

    public PacketRecord withBookmark(boolean bookmarked, String note) {
        return toBuilder().bookmarked(bookmarked).bookmarkNote(note != null ? note : "").build();
    }

    /**
     * Formatted endpoints representation (e.g. 192.168.1.5:443 -> 192.168.1.1:52123).
     */
    public String getEndpointsDisplay() {
        String src = sourceIp != null ? (sourcePort != null ? sourceIp + ":" + sourcePort : sourceIp) : (sourceMac != null ? sourceMac : "Unknown");
        String dst = destIp != null ? (destPort != null ? destPort != null ? destIp + ":" + destPort : destIp : destIp) : (destMac != null ? destMac : "Unknown");
        return src + " -> " + dst;
    }

    @Override
    public String toString() {
        // Safe string format: No raw packet payload is ever included
        return String.format("PacketRecord[#%d, %s, %s, %s, wireLen=%d]",
                id, timestamp, protocol, getEndpointsDisplay(), wireLength);
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private long id;
        private String sessionId;
        private Instant timestamp = Instant.now();
        private String sourceMac;
        private String destMac;
        private String sourceIp;
        private String destIp;
        private Integer sourcePort;
        private Integer destPort;
        private Protocol protocol = Protocol.OTHER;
        private int capturedLength;
        private int wireLength;
        private String summary = "";
        private String linkLayerType = "Ethernet";
        private int linkType = 1;
        private Long tcpSequenceNumber;
        private Long tcpAcknowledgmentNumber;
        private String tcpFlagsSummary;
        private boolean syn;
        private boolean ack;
        private boolean fin;
        private boolean rst;
        private boolean psh;
        private boolean urg;
        private int payloadOffset = -1;
        private int payloadLength = 0;
        private Map<String, Map<String, String>> layerDetails = new LinkedHashMap<>();
        private byte[] rawBytes;
        private Severity alertSeverity;
        private boolean bookmarked;
        private String bookmarkNote = "";
        private TrafficDirection trafficDirection = TrafficDirection.TRANSIT_OR_UNKNOWN;

        public Builder id(long id) {
            this.id = id;
            return this;
        }

        public Builder sessionId(String sessionId) {
            this.sessionId = sessionId;
            return this;
        }

        public Builder timestamp(Instant timestamp) {
            this.timestamp = timestamp;
            return this;
        }

        public Builder sourceMac(String sourceMac) {
            this.sourceMac = sourceMac;
            return this;
        }

        public Builder destMac(String destMac) {
            this.destMac = destMac;
            return this;
        }

        public Builder sourceIp(String sourceIp) {
            this.sourceIp = sourceIp;
            return this;
        }

        public Builder destIp(String destIp) {
            this.destIp = destIp;
            return this;
        }

        public Builder sourcePort(Integer sourcePort) {
            this.sourcePort = sourcePort;
            return this;
        }

        public Builder destPort(Integer destPort) {
            this.destPort = destPort;
            return this;
        }

        public Builder protocol(Protocol protocol) {
            this.protocol = protocol;
            return this;
        }

        public Builder capturedLength(int capturedLength) {
            this.capturedLength = capturedLength;
            return this;
        }

        public Builder wireLength(int wireLength) {
            this.wireLength = wireLength;
            return this;
        }

        public Builder summary(String summary) {
            this.summary = summary;
            return this;
        }

        public Builder linkLayerType(String linkLayerType) {
            this.linkLayerType = linkLayerType;
            return this;
        }

        public Builder linkType(int linkType) {
            this.linkType = linkType;
            return this;
        }

        public Builder tcpSequenceNumber(Long tcpSequenceNumber) {
            this.tcpSequenceNumber = tcpSequenceNumber;
            return this;
        }

        public Builder tcpAcknowledgmentNumber(Long tcpAcknowledgmentNumber) {
            this.tcpAcknowledgmentNumber = tcpAcknowledgmentNumber;
            return this;
        }

        public Builder tcpFlagsSummary(String tcpFlagsSummary) {
            this.tcpFlagsSummary = tcpFlagsSummary;
            return this;
        }

        public Builder syn(boolean syn) {
            this.syn = syn;
            return this;
        }

        public Builder ack(boolean ack) {
            this.ack = ack;
            return this;
        }

        public Builder fin(boolean fin) {
            this.fin = fin;
            return this;
        }

        public Builder rst(boolean rst) {
            this.rst = rst;
            return this;
        }

        public Builder psh(boolean psh) {
            this.psh = psh;
            return this;
        }

        public Builder urg(boolean urg) {
            this.urg = urg;
            return this;
        }

        public Builder payloadOffset(int payloadOffset) {
            this.payloadOffset = payloadOffset;
            return this;
        }

        public Builder payloadLength(int payloadLength) {
            this.payloadLength = payloadLength;
            return this;
        }

        public Builder layerDetails(Map<String, Map<String, String>> layerDetails) {
            this.layerDetails = layerDetails;
            return this;
        }

        public Builder addLayer(String layerName, Map<String, String> details) {
            this.layerDetails.put(layerName, details);
            return this;
        }

        public Builder rawBytes(byte[] rawBytes) {
            this.rawBytes = rawBytes;
            return this;
        }

        public Builder alertSeverity(Severity alertSeverity) {
            this.alertSeverity = alertSeverity;
            return this;
        }

        public Builder bookmarked(boolean bookmarked) {
            this.bookmarked = bookmarked;
            return this;
        }

        public Builder bookmarkNote(String bookmarkNote) {
            this.bookmarkNote = bookmarkNote != null ? bookmarkNote : "";
            return this;
        }

        public Builder trafficDirection(TrafficDirection trafficDirection) {
            this.trafficDirection = trafficDirection != null ? trafficDirection : TrafficDirection.TRANSIT_OR_UNKNOWN;
            return this;
        }

        public PacketRecord build() {
            return new PacketRecord(this);
        }
    }
}
