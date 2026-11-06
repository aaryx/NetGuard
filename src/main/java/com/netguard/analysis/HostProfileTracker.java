package com.netguard.analysis;

import com.netguard.model.HostProfile;
import com.netguard.model.PacketRecord;

import java.util.*;

/**
 * Tracks and aggregates host profiles, endpoints, contacted ports, and observed DNS names.
 * Bounded LRU ensures memory stays capped.
 */
public final class HostProfileTracker {
    public static final int MAX_HOSTS = 5_000;

    private com.netguard.config.LocalAddressConfig localAddressConfig;

    private final Map<String, HostProfile> hosts = new LinkedHashMap<String, HostProfile>(128, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, HostProfile> eldest) {
            return size() > MAX_HOSTS;
        }
    };

    public HostProfileTracker() {
        this(new com.netguard.config.LocalAddressConfig());
    }

    public HostProfileTracker(com.netguard.config.LocalAddressConfig localAddressConfig) {
        this.localAddressConfig = localAddressConfig != null ? localAddressConfig : new com.netguard.config.LocalAddressConfig();
    }

    public synchronized void setLocalAddressConfig(com.netguard.config.LocalAddressConfig config) {
        this.localAddressConfig = config != null ? config : new com.netguard.config.LocalAddressConfig();
    }

    public synchronized com.netguard.config.LocalAddressConfig getLocalAddressConfig() {
        return localAddressConfig;
    }

    public synchronized void processPacket(PacketRecord packet) {
        if (packet == null) return;

        String srcIp = packet.getSourceIp();
        if (srcIp != null && !srcIp.isBlank()) {
            boolean monitored = localAddressConfig.isMonitoredHost(srcIp);
            HostProfile srcProfile = hosts.computeIfAbsent(srcIp, ip -> new HostProfile(ip, packet.getTimestamp(), monitored));
            srcProfile.recordOutbound(packet);
        }

        String dstIp = packet.getDestIp();
        if (dstIp != null && !dstIp.isBlank()) {
            boolean monitored = localAddressConfig.isMonitoredHost(dstIp);
            HostProfile dstProfile = hosts.computeIfAbsent(dstIp, ip -> new HostProfile(ip, packet.getTimestamp(), monitored));
            dstProfile.recordInbound(packet);
        }
    }

    public synchronized void recordDnsMapping(String ip, String domain) {
        if (ip == null || domain == null) return;
        HostProfile profile = hosts.get(ip);
        if (profile != null) {
            profile.recordDnsName(domain);
        }
    }

    public synchronized List<HostProfile> getHostProfiles() {
        return new ArrayList<>(hosts.values());
    }

    public synchronized HostProfile getHost(String ip) {
        return hosts.get(ip);
    }

    public synchronized long getLocalBytes() {
        long sum = 0;
        for (HostProfile h : hosts.values()) {
            if (h.isLocal()) {
                sum += h.getSentBytes();
            }
        }
        return sum;
    }

    public synchronized long getRemoteBytes() {
        long sum = 0;
        for (HostProfile h : hosts.values()) {
            if (!h.isLocal()) {
                sum += h.getSentBytes();
            }
        }
        return sum;
    }

    public synchronized int size() {
        return hosts.size();
    }

    public synchronized void clear() {
        hosts.clear();
    }
}
