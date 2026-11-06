package com.netguard.analysis;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.model.Severity;

import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;

/**
 * Thread-safe statistics aggregator.
 *
 * Utilizes Java Streams for aggregation and provides bounded sliding windows:
 * - Retains packet counts per second for the last 120 seconds.
 * - Dynamically computes the Top 10 talkers using Streams.
 * - Maintains accurate global session counters even when visible packet table rows are evicted.
 */
public final class StatsAggregator {

    private final String sessionId;
    private com.netguard.config.LocalAddressConfig localAddressConfig;
    private final AtomicLong totalPackets = new AtomicLong(0);
    private final AtomicLong totalBytes = new AtomicLong(0);
    private final AtomicLong localBytes = new AtomicLong(0);
    private final AtomicLong remoteBytes = new AtomicLong(0);
    private final AtomicLong dnsFailures = new AtomicLong(0);
    private final AtomicLong nativeDrops = new AtomicLong(0);
    private final AtomicLong appDrops = new AtomicLong(0);

    // Directional metrics
    private final AtomicLong incomingBytes = new AtomicLong(0);
    private final AtomicLong outgoingBytes = new AtomicLong(0);
    private final AtomicLong localToLocalBytes = new AtomicLong(0);
    private final AtomicLong transitBytes = new AtomicLong(0);

    private final AtomicLong incomingPackets = new AtomicLong(0);
    private final AtomicLong outgoingPackets = new AtomicLong(0);
    private final AtomicLong localToLocalPackets = new AtomicLong(0);
    private final AtomicLong transitPackets = new AtomicLong(0);

    private final Map<Protocol, AtomicLong> protocolCounts = new ConcurrentHashMap<>();
    private final Map<Severity, AtomicLong> alertSeverityCounts = new ConcurrentHashMap<>();
    private final Map<String, AtomicLong> hostBytes = new ConcurrentHashMap<>();

    // Rolling packets per second (second epoch -> packet count, bounded to last 120 seconds)
    private final Map<Long, Integer> packetRateSeconds = new ConcurrentHashMap<>();

    public StatsAggregator(String sessionId) {
        this(sessionId, new com.netguard.config.LocalAddressConfig());
    }

    public StatsAggregator(String sessionId, com.netguard.config.LocalAddressConfig localAddressConfig) {
        this.sessionId = sessionId;
        this.localAddressConfig = localAddressConfig != null ? localAddressConfig : new com.netguard.config.LocalAddressConfig();
        for (Protocol p : Protocol.values()) {
            protocolCounts.put(p, new AtomicLong(0));
        }
        for (Severity s : Severity.values()) {
            alertSeverityCounts.put(s, new AtomicLong(0));
        }
    }

    public void setLocalAddressConfig(com.netguard.config.LocalAddressConfig config) {
        this.localAddressConfig = config != null ? config : new com.netguard.config.LocalAddressConfig();
    }

    public void recordPacket(PacketRecord packet) {
        if (packet == null) return;

        totalPackets.incrementAndGet();
        totalBytes.addAndGet(packet.getWireLength());

        // Update protocol count
        protocolCounts.computeIfAbsent(packet.getProtocol(), k -> new AtomicLong(0)).incrementAndGet();

        // Track directional traffic
        com.netguard.model.TrafficDirection dir = packet.getTrafficDirection();
        if (dir == null || (dir == com.netguard.model.TrafficDirection.TRANSIT_OR_UNKNOWN && localAddressConfig != null)) {
            dir = (localAddressConfig != null) ?
                    localAddressConfig.classifyDirection(packet.getSourceIp(), packet.getDestIp()) :
                    com.netguard.model.TrafficDirection.TRANSIT_OR_UNKNOWN;
        }

        switch (dir) {
            case INCOMING -> {
                incomingBytes.addAndGet(packet.getWireLength());
                incomingPackets.incrementAndGet();
                remoteBytes.addAndGet(packet.getWireLength());
            }
            case OUTGOING -> {
                outgoingBytes.addAndGet(packet.getWireLength());
                outgoingPackets.incrementAndGet();
                localBytes.addAndGet(packet.getWireLength());
            }
            case LOCAL_TO_LOCAL -> {
                localToLocalBytes.addAndGet(packet.getWireLength());
                localToLocalPackets.incrementAndGet();
                localBytes.addAndGet(packet.getWireLength());
            }
            case TRANSIT_OR_UNKNOWN -> {
                transitBytes.addAndGet(packet.getWireLength());
                transitPackets.incrementAndGet();
                if (packet.getSourceIp() != null && com.netguard.model.HostProfile.determineIfLocal(packet.getSourceIp())) {
                    localBytes.addAndGet(packet.getWireLength());
                } else {
                    remoteBytes.addAndGet(packet.getWireLength());
                }
            }
        }

        // Update host talker bytes
        String src = packet.getSourceIp() != null ? packet.getSourceIp() : packet.getSourceMac();
        if (src != null && !src.isBlank()) {
            // Cap max tracked hosts at 5000 to prevent memory blowup
            if (hostBytes.size() < 5000 || hostBytes.containsKey(src)) {
                hostBytes.computeIfAbsent(src, k -> new AtomicLong(0)).addAndGet(packet.getWireLength());
            } else {
                hostBytes.computeIfAbsent("Other Hosts", k -> new AtomicLong(0)).addAndGet(packet.getWireLength());
            }
        }

        // Rolling packet rate
        long sec = packet.getTimestamp().getEpochSecond();
        packetRateSeconds.merge(sec, 1, Integer::sum);

        // Prune older than 120 seconds
        if (packetRateSeconds.size() > 150) {
            long cutoff = sec - 120;
            packetRateSeconds.keySet().removeIf(s -> s < cutoff);
        }
    }

    public void recordAlert(Alert alert) {
        if (alert == null) return;
        alertSeverityCounts.computeIfAbsent(alert.getSeverity(), k -> new AtomicLong(0)).incrementAndGet();
        if (alert.getDetectorId() != null && alert.getDetectorId().toLowerCase().contains("dns")) {
            dnsFailures.incrementAndGet();
        }
    }

    public void setDrops(long nativeDropCount, long appDropCount) {
        this.nativeDrops.set(nativeDropCount);
        this.appDrops.set(appDropCount);
    }

    public void incrementAppDrops() {
        this.appDrops.incrementAndGet();
    }

    /**
     * Creates an immutable snapshot of current statistics for UI and reports.
     */
    public SessionSnapshot snapshot() {
        long currentSec = Instant.now().getEpochSecond();

        // Protocol counts
        Map<Protocol, Long> protos = protocolCounts.entrySet().stream()
                .collect(Collectors.toMap(Map.Entry::getKey, e -> e.getValue().get()));

        // Alert counts
        Map<Severity, Long> alerts = alertSeverityCounts.entrySet().stream()
                .collect(Collectors.toMap(Map.Entry::getKey, e -> e.getValue().get()));

        // Top 10 talkers using Java Stream API
        Map<String, Long> topTalkers = hostBytes.entrySet().stream()
                .sorted(Map.Entry.<String, AtomicLong>comparingByValue(Comparator.comparingLong(AtomicLong::get)).reversed())
                .limit(10)
                .collect(Collectors.toMap(
                        Map.Entry::getKey,
                        e -> e.getValue().get(),
                        (v1, v2) -> v1,
                        LinkedHashMap::new
                ));

        // Packets per second over the last 10 seconds
        double pps = 0.0;
        int ppsSamples = 0;
        for (long s = currentSec - 5; s <= currentSec; s++) {
            Integer count = packetRateSeconds.get(s);
            if (count != null) {
                pps += count;
                ppsSamples++;
            }
        }
        if (ppsSamples > 0) {
            pps = pps / ppsSamples;
        }

        // Cleaned copy of last 120 seconds
        long cutoff = currentSec - 120;
        Map<Long, Integer> series = packetRateSeconds.entrySet().stream()
                .filter(e -> e.getKey() >= cutoff)
                .sorted(Map.Entry.comparingByKey())
                .collect(Collectors.toMap(
                        Map.Entry::getKey,
                        Map.Entry::getValue,
                        (v1, v2) -> v1,
                        LinkedHashMap::new
                ));

        return new SessionSnapshot(
                sessionId,
                Instant.now(),
                totalPackets.get(),
                totalBytes.get(),
                nativeDrops.get(),
                appDrops.get(),
                alerts,
                protos,
                topTalkers,
                pps,
                series,
                localBytes.get(),
                remoteBytes.get(),
                dnsFailures.get(),
                incomingBytes.get(),
                outgoingBytes.get(),
                localToLocalBytes.get(),
                transitBytes.get(),
                incomingPackets.get(),
                outgoingPackets.get(),
                localToLocalPackets.get(),
                transitPackets.get()
        );
    }

    public void reset() {
        totalPackets.set(0);
        totalBytes.set(0);
        localBytes.set(0);
        remoteBytes.set(0);
        dnsFailures.set(0);
        nativeDrops.set(0);
        appDrops.set(0);
        incomingBytes.set(0);
        outgoingBytes.set(0);
        localToLocalBytes.set(0);
        transitBytes.set(0);
        incomingPackets.set(0);
        outgoingPackets.set(0);
        localToLocalPackets.set(0);
        transitPackets.set(0);
        hostBytes.clear();
        packetRateSeconds.clear();
        for (AtomicLong v : protocolCounts.values()) v.set(0);
        for (AtomicLong v : alertSeverityCounts.values()) v.set(0);
    }
}
