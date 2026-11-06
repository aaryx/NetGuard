package com.netguard.analysis;

import com.netguard.config.LocalAddressConfig;
import com.netguard.model.*;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("Section 2: Address Scope, Host Ownership & Directional Traffic Tests")
public class TrafficDirectionTest {

    @Test
    @DisplayName("Verify address scope classification for IPv4 and IPv6")
    public void testAddressScopeClassification() {
        // Loopback
        assertEquals(AddressScope.LOOPBACK, AddressScope.classify("127.0.0.1"));
        assertEquals(AddressScope.LOOPBACK, AddressScope.classify("127.0.1.5"));
        assertEquals(AddressScope.LOOPBACK, AddressScope.classify("::1"));

        // Link-Local
        assertEquals(AddressScope.LINK_LOCAL, AddressScope.classify("169.254.1.1"));
        assertEquals(AddressScope.LINK_LOCAL, AddressScope.classify("169.254.200.50"));
        assertEquals(AddressScope.LINK_LOCAL, AddressScope.classify("fe80::1ff:fe00:1"));
        assertEquals(AddressScope.LINK_LOCAL, AddressScope.classify("fe80::dead:beef%eth0"));

        // RFC 1918 Private
        assertEquals(AddressScope.PRIVATE, AddressScope.classify("10.0.0.1"));
        assertEquals(AddressScope.PRIVATE, AddressScope.classify("172.16.0.50"));
        assertEquals(AddressScope.PRIVATE, AddressScope.classify("172.31.255.254"));
        assertEquals(AddressScope.PRIVATE, AddressScope.classify("192.168.1.1"));

        // RFC 4193 IPv6 ULA (fc00::/7)
        assertEquals(AddressScope.PRIVATE, AddressScope.classify("fc00::1"));
        assertEquals(AddressScope.PRIVATE, AddressScope.classify("fd12:3456:789a::1"));

        // Public / Internet
        assertEquals(AddressScope.PUBLIC, AddressScope.classify("8.8.8.8"));
        assertEquals(AddressScope.PUBLIC, AddressScope.classify("1.1.1.1"));
        assertEquals(AddressScope.PUBLIC, AddressScope.classify("208.67.222.222"));
        assertEquals(AddressScope.PUBLIC, AddressScope.classify("2606:4700:4700::1111"));
        assertEquals(AddressScope.PUBLIC, AddressScope.classify("2001:4860:4860::8888"));
    }

    @Test
    @DisplayName("Verify LocalAddressConfig and traffic direction determination")
    public void testLocalAddressConfigDirections() {
        LocalAddressConfig config = new LocalAddressConfig();
        config.setLocalAddresses(List.of("192.168.1.100", "2001:db8::100"));

        assertTrue(config.isMonitoredHost("192.168.1.100"));
        assertTrue(config.isMonitoredHost("127.0.0.1")); // Always local
        assertTrue(config.isMonitoredHost("::1")); // Always local
        assertFalse(config.isMonitoredHost("192.168.1.1")); // On local LAN, but NOT the monitored host
        assertFalse(config.isMonitoredHost("8.8.8.8")); // Internet

        // Outgoing: Monitored host -> External
        assertEquals(TrafficDirection.OUTGOING, config.classifyDirection("192.168.1.100", "8.8.8.8"));
        assertEquals(TrafficDirection.OUTGOING, config.classifyDirection("192.168.1.100", "192.168.1.1"));

        // Incoming: External -> Monitored host
        assertEquals(TrafficDirection.INCOMING, config.classifyDirection("8.8.8.8", "192.168.1.100"));
        assertEquals(TrafficDirection.INCOMING, config.classifyDirection("192.168.1.1", "192.168.1.100"));

        // Local-to-Local: Monitored host -> Monitored host (or loopback)
        assertEquals(TrafficDirection.LOCAL_TO_LOCAL, config.classifyDirection("192.168.1.100", "127.0.0.1"));
        assertEquals(TrafficDirection.LOCAL_TO_LOCAL, config.classifyDirection("127.0.0.1", "192.168.1.100"));

        // Transit / Unknown: Neither is monitored host
        assertEquals(TrafficDirection.TRANSIT_OR_UNKNOWN, config.classifyDirection("192.168.1.50", "8.8.8.8"));
        assertEquals(TrafficDirection.TRANSIT_OR_UNKNOWN, config.classifyDirection("8.8.8.8", "1.1.1.1"));
    }

    @Test
    @DisplayName("Verify HostProfile distinguishes scope from monitored host")
    public void testHostProfileScopeAndOwnership() {
        Instant now = Instant.now();

        // Monitored host
        HostProfile monitored = new HostProfile("192.168.1.100", now, true);
        assertTrue(monitored.isMonitoredHost());
        assertTrue(monitored.isLocal());
        assertEquals(AddressScope.PRIVATE, monitored.getScope());

        // Private LAN host that is NOT the monitored host
        HostProfile lanPeer = new HostProfile("192.168.1.1", now, false);
        assertFalse(lanPeer.isMonitoredHost());
        assertTrue(lanPeer.isLocal()); // Local subnet/scope
        assertEquals(AddressScope.PRIVATE, lanPeer.getScope());

        // Remote public host
        HostProfile remote = new HostProfile("8.8.8.8", now, false);
        assertFalse(remote.isMonitoredHost());
        assertFalse(remote.isLocal());
        assertEquals(AddressScope.PUBLIC, remote.getScope());
    }

    @Test
    @DisplayName("Verify StatsAggregator tracks directional traffic accurately in snapshots")
    public void testStatsAggregatorDirectionalCounters() {
        LocalAddressConfig config = new LocalAddressConfig();
        config.setLocalAddresses(List.of("192.168.1.100"));

        StatsAggregator stats = new StatsAggregator("test-sess", config);

        PacketRecord.Builder b = PacketRecord.builder()
                .sessionId("test-sess")
                .timestamp(Instant.now())
                .protocol(Protocol.TCP)
                .capturedLength(100)
                .wireLength(100)
                .summary("test packet");

        // 1. Outgoing packet: 192.168.1.100 -> 93.184.216.34 (100 bytes)
        PacketRecord p1 = b.id(1)
                .sourceIp("192.168.1.100").destIp("93.184.216.34")
                .trafficDirection(config.classifyDirection("192.168.1.100", "93.184.216.34"))
                .build();
        stats.recordPacket(p1);

        // 2. Incoming packet: 93.184.216.34 -> 192.168.1.100 (500 bytes)
        PacketRecord p2 = b.id(2)
                .sourceIp("93.184.216.34").destIp("192.168.1.100")
                .wireLength(500).capturedLength(500)
                .trafficDirection(config.classifyDirection("93.184.216.34", "192.168.1.100"))
                .build();
        stats.recordPacket(p2);

        // 3. Local-to-Local: 192.168.1.100 -> 127.0.0.1 (50 bytes)
        PacketRecord p3 = b.id(3)
                .sourceIp("192.168.1.100").destIp("127.0.0.1")
                .wireLength(50).capturedLength(50)
                .trafficDirection(config.classifyDirection("192.168.1.100", "127.0.0.1"))
                .build();
        stats.recordPacket(p3);

        // 4. Transit packet: 10.0.0.5 -> 10.0.0.6 (75 bytes)
        PacketRecord p4 = b.id(4)
                .sourceIp("10.0.0.5").destIp("10.0.0.6")
                .wireLength(75).capturedLength(75)
                .trafficDirection(config.classifyDirection("10.0.0.5", "10.0.0.6"))
                .build();
        stats.recordPacket(p4);

        SessionSnapshot snap = stats.snapshot();
        assertEquals(4, snap.getTotalPackets());
        assertEquals(725, snap.getTotalBytes());

        assertEquals(100, snap.getOutgoingBytes());
        assertEquals(1, snap.getOutgoingPackets());

        assertEquals(500, snap.getIncomingBytes());
        assertEquals(1, snap.getIncomingPackets());

        assertEquals(50, snap.getLocalToLocalBytes());
        assertEquals(1, snap.getLocalToLocalPackets());

        assertEquals(75, snap.getTransitBytes());
        assertEquals(1, snap.getTransitPackets());
    }
}
