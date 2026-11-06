package com.netguard.analysis;

import com.netguard.model.Protocol;
import com.netguard.model.Severity;

import java.time.Instant;
import java.util.Collections;
import java.util.Map;

/**
 * Immutable snapshot of session metrics and traffic statistics for UI and report rendering.
 */
public final class SessionSnapshot {
    private final String sessionId;
    private final Instant timestamp;
    private final long totalPackets;
    private final long totalBytes;
    private final long nativeDrops;
    private final long appDrops;

    private final Map<Severity, Long> alertsBySeverity;
    private final Map<Protocol, Long> protocolCounts;
    private final Map<String, Long> topTalkersBytes; // Host -> Bytes
    private final double packetsPerSecond;
    private final Map<Long, Integer> packetRateSeries; // Second timestamp -> count
    private final long localBytes;
    private final long remoteBytes;
    private final long dnsFailures;

    private final long incomingBytes;
    private final long outgoingBytes;
    private final long localToLocalBytes;
    private final long transitBytes;

    private final long incomingPackets;
    private final long outgoingPackets;
    private final long localToLocalPackets;
    private final long transitPackets;

    public SessionSnapshot(String sessionId, Instant timestamp, long totalPackets, long totalBytes,
                           long nativeDrops, long appDrops,
                           Map<Severity, Long> alertsBySeverity,
                           Map<Protocol, Long> protocolCounts,
                           Map<String, Long> topTalkersBytes,
                           double packetsPerSecond,
                           Map<Long, Integer> packetRateSeries) {
        this(sessionId, timestamp, totalPackets, totalBytes, nativeDrops, appDrops,
                alertsBySeverity, protocolCounts, topTalkersBytes, packetsPerSecond, packetRateSeries, 0, 0, 0);
    }

    public SessionSnapshot(String sessionId, Instant timestamp, long totalPackets, long totalBytes,
                           long nativeDrops, long appDrops,
                           Map<Severity, Long> alertsBySeverity,
                           Map<Protocol, Long> protocolCounts,
                           Map<String, Long> topTalkersBytes,
                           double packetsPerSecond,
                           Map<Long, Integer> packetRateSeries,
                           long localBytes, long remoteBytes, long dnsFailures) {
        this(sessionId, timestamp, totalPackets, totalBytes, nativeDrops, appDrops,
                alertsBySeverity, protocolCounts, topTalkersBytes, packetsPerSecond, packetRateSeries,
                localBytes, remoteBytes, dnsFailures,
                0, 0, 0, 0, 0, 0, 0, 0);
    }

    public SessionSnapshot(String sessionId, Instant timestamp, long totalPackets, long totalBytes,
                           long nativeDrops, long appDrops,
                           Map<Severity, Long> alertsBySeverity,
                           Map<Protocol, Long> protocolCounts,
                           Map<String, Long> topTalkersBytes,
                           double packetsPerSecond,
                           Map<Long, Integer> packetRateSeries,
                           long localBytes, long remoteBytes, long dnsFailures,
                           long incomingBytes, long outgoingBytes, long localToLocalBytes, long transitBytes,
                           long incomingPackets, long outgoingPackets, long localToLocalPackets, long transitPackets) {
        this.sessionId = sessionId;
        this.timestamp = timestamp;
        this.totalPackets = totalPackets;
        this.totalBytes = totalBytes;
        this.nativeDrops = nativeDrops;
        this.appDrops = appDrops;
        this.alertsBySeverity = Collections.unmodifiableMap(alertsBySeverity);
        this.protocolCounts = Collections.unmodifiableMap(protocolCounts);
        this.topTalkersBytes = Collections.unmodifiableMap(topTalkersBytes);
        this.packetsPerSecond = packetsPerSecond;
        this.packetRateSeries = Collections.unmodifiableMap(packetRateSeries);
        this.localBytes = localBytes;
        this.remoteBytes = remoteBytes;
        this.dnsFailures = dnsFailures;
        this.incomingBytes = incomingBytes;
        this.outgoingBytes = outgoingBytes;
        this.localToLocalBytes = localToLocalBytes;
        this.transitBytes = transitBytes;
        this.incomingPackets = incomingPackets;
        this.outgoingPackets = outgoingPackets;
        this.localToLocalPackets = localToLocalPackets;
        this.transitPackets = transitPackets;
    }

    public String getSessionId() { return sessionId; }
    public Instant getTimestamp() { return timestamp; }
    public long getTotalPackets() { return totalPackets; }
    public long getTotalBytes() { return totalBytes; }
    public long getNativeDrops() { return nativeDrops; }
    public long getAppDrops() { return appDrops; }
    public Map<Severity, Long> getAlertsBySeverity() { return alertsBySeverity; }
    public Map<Protocol, Long> getProtocolCounts() { return protocolCounts; }
    public Map<String, Long> getTopTalkersBytes() { return topTalkersBytes; }
    public double getPacketsPerSecond() { return packetsPerSecond; }
    public Map<Long, Integer> getPacketRateSeries() { return packetRateSeries; }
    public long getLocalBytes() { return localBytes; }
    public long getRemoteBytes() { return remoteBytes; }
    public long getDnsFailures() { return dnsFailures; }

    public long getIncomingBytes() { return incomingBytes; }
    public long getOutgoingBytes() { return outgoingBytes; }
    public long getLocalToLocalBytes() { return localToLocalBytes; }
    public long getTransitBytes() { return transitBytes; }

    public long getIncomingPackets() { return incomingPackets; }
    public long getOutgoingPackets() { return outgoingPackets; }
    public long getLocalToLocalPackets() { return localToLocalPackets; }
    public long getTransitPackets() { return transitPackets; }

    public long getTotalAlerts() {
        return alertsBySeverity.values().stream().mapToLong(Long::longValue).sum();
    }
}
