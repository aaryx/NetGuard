package com.netguard.model;

import java.net.InetAddress;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Aggregates network activity and observed identity attributes for a host IP.
 */
public final class HostProfile {
    private final String ipAddress;
    private final AddressScope scope;
    private final boolean monitoredHost;
    private final boolean local;
    private final Set<String> macAddresses = ConcurrentHashMap.newKeySet();
    private final Set<Integer> contactedPorts = ConcurrentHashMap.newKeySet();
    private final Set<String> peerIps = ConcurrentHashMap.newKeySet();
    private final Set<String> dnsNames = ConcurrentHashMap.newKeySet();

    private final Instant firstSeen;
    private Instant lastSeen;
    private long sentBytes;
    private long recvBytes;
    private long sentPackets;
    private long recvPackets;

    public HostProfile(String ipAddress, Instant firstSeen) {
        this(ipAddress, firstSeen, false);
    }

    public HostProfile(String ipAddress, Instant firstSeen, boolean monitoredHost) {
        this(ipAddress, firstSeen, AddressScope.classify(ipAddress), monitoredHost);
    }

    public HostProfile(String ipAddress, Instant firstSeen, AddressScope scope, boolean monitoredHost) {
        this.ipAddress = Objects.requireNonNull(ipAddress, "ipAddress cannot be null");
        this.firstSeen = firstSeen != null ? firstSeen : Instant.now();
        this.lastSeen = this.firstSeen;
        this.scope = scope != null ? scope : AddressScope.classify(ipAddress);
        this.monitoredHost = monitoredHost;
        this.local = monitoredHost || (this.scope != AddressScope.PUBLIC);
        this.sentBytes = 0;
        this.recvBytes = 0;
        this.sentPackets = 0;
        this.recvPackets = 0;
    }

    public HostProfile(String ipAddress, String macAddress, Instant firstSeen, Instant lastSeen,
                       long sentBytes, long recvBytes, long sentPackets, long recvPackets,
                       AddressScope scope, boolean monitoredHost) {
        this.ipAddress = Objects.requireNonNull(ipAddress, "ipAddress cannot be null");
        this.firstSeen = firstSeen != null ? firstSeen : Instant.now();
        this.lastSeen = lastSeen != null ? lastSeen : this.firstSeen;
        this.scope = scope != null ? scope : AddressScope.classify(ipAddress);
        this.monitoredHost = monitoredHost;
        this.local = monitoredHost || (this.scope != AddressScope.PUBLIC);
        this.sentBytes = sentBytes;
        this.recvBytes = recvBytes;
        this.sentPackets = sentPackets;
        this.recvPackets = recvPackets;
        if (macAddress != null && !macAddress.isBlank()) {
            this.macAddresses.add(macAddress);
        }
    }

    public synchronized void recordOutbound(PacketRecord pkt) {
        if (pkt == null) return;
        lastSeen = pkt.getTimestamp();
        sentPackets++;
        sentBytes += pkt.getWireLength();
        if (pkt.getSourceMac() != null && !pkt.getSourceMac().isBlank()) {
            macAddresses.add(pkt.getSourceMac());
        }
        if (pkt.getDestPort() != null) {
            contactedPorts.add(pkt.getDestPort());
        }
        if (pkt.getDestIp() != null && !pkt.getDestIp().equals(ipAddress)) {
            peerIps.add(pkt.getDestIp());
        }
    }

    public synchronized void recordInbound(PacketRecord pkt) {
        if (pkt == null) return;
        lastSeen = pkt.getTimestamp();
        recvPackets++;
        recvBytes += pkt.getWireLength();
        if (pkt.getDestMac() != null && !pkt.getDestMac().isBlank()) {
            macAddresses.add(pkt.getDestMac());
        }
        if (pkt.getSourceIp() != null && !pkt.getSourceIp().equals(ipAddress)) {
            peerIps.add(pkt.getSourceIp());
        }
    }

    public void recordDnsName(String name) {
        if (name != null && !name.isBlank()) {
            dnsNames.add(name);
        }
    }

    public String getIpAddress() { return ipAddress; }
    public boolean isLocal() { return local; }
    public boolean isMonitoredHost() { return monitoredHost; }
    public AddressScope getScope() { return scope; }
    public Set<String> getMacAddresses() { return Collections.unmodifiableSet(macAddresses); }
    public Set<Integer> getContactedPorts() { return Collections.unmodifiableSet(contactedPorts); }
    public Set<String> getPeerIps() { return Collections.unmodifiableSet(peerIps); }
    public Set<String> getDnsNames() { return Collections.unmodifiableSet(dnsNames); }
    public Instant getFirstSeen() { return firstSeen; }
    public synchronized Instant getLastSeen() { return lastSeen; }
    public synchronized long getSentBytes() { return sentBytes; }
    public synchronized long getRecvBytes() { return recvBytes; }
    public synchronized long getSentPackets() { return sentPackets; }
    public synchronized long getRecvPackets() { return recvPackets; }
    public synchronized long getTotalBytes() { return sentBytes + recvBytes; }
    public synchronized long getTotalPackets() { return sentPackets + recvPackets; }

    public static boolean determineIfLocal(String ip) {
        if (ip == null || ip.isBlank()) return false;
        try {
            InetAddress addr = InetAddress.getByName(ip);
            return addr.isSiteLocalAddress() || addr.isLoopbackAddress() || addr.isLinkLocalAddress();
        } catch (Exception e) {
            // Fallback string checks for IPv4
            if (ip.startsWith("10.") || ip.startsWith("192.168.") || ip.startsWith("127.") || ip.startsWith("169.254.")) {
                return true;
            }
            if (ip.startsWith("172.")) {
                String[] parts = ip.split("\\.");
                if (parts.length >= 2) {
                    try {
                        int octet = Integer.parseInt(parts[1]);
                        return octet >= 16 && octet <= 31;
                    } catch (NumberFormatException ignored) {}
                }
            }
            return false;
        }
    }
}
