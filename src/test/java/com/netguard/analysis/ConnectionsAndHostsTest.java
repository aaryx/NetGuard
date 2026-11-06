package com.netguard.analysis;

import com.netguard.model.ConversationFlow;
import com.netguard.model.HostProfile;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

public class ConnectionsAndHostsTest {

    private ConversationTracker conversationTracker;
    private HostProfileTracker hostProfileTracker;

    @BeforeEach
    void setUp() {
        conversationTracker = new ConversationTracker();
        hostProfileTracker = new HostProfileTracker();
    }

    @Test
    void testConversationCanonicalizationAndBidirectionalCounting() {
        PacketRecord pkt1 = PacketRecord.builder()
                .id(1)
                .sessionId("test-session")
                .timestamp(Instant.now())
                .sourceIp("192.168.1.50")
                .sourcePort(50000)
                .destIp("93.184.216.34")
                .destPort(80)
                .protocol(Protocol.HTTP)
                .tcpFlagsSummary("SYN")
                .syn(true)
                .wireLength(74)
                .capturedLength(74)
                .summary("SYN")
                .build();

        PacketRecord pkt2 = PacketRecord.builder()
                .id(2)
                .sessionId("test-session")
                .timestamp(Instant.now().plusMillis(50))
                .sourceIp("93.184.216.34")
                .sourcePort(80)
                .destIp("192.168.1.50")
                .destPort(50000)
                .protocol(Protocol.HTTP)
                .tcpFlagsSummary("SYN, ACK")
                .syn(true)
                .ack(true)
                .wireLength(74)
                .capturedLength(74)
                .summary("SYN-ACK")
                .build();

        ConversationFlow flow1 = conversationTracker.processPacket(pkt1);
        ConversationFlow flow2 = conversationTracker.processPacket(pkt2);

        assertNotNull(flow1);
        assertSame(flow1, flow2, "Bidirectional packets must map to the same canonical ConversationFlow instance");
        assertEquals(2, flow1.getTotalPackets());
        assertEquals(148, flow1.getTotalBytes());
        assertEquals(Protocol.TCP, flow1.getProtocol());
        assertEquals(Protocol.HTTP, flow1.getApplicationProtocol());
        assertEquals("SYN_ACK", flow1.getState());
    }

    @Test
    void testHostProfileTrackingAndLocalDetection() {
        PacketRecord pkt = PacketRecord.builder()
                .id(1)
                .sessionId("test-session")
                .timestamp(Instant.now())
                .sourceMac("00:11:22:33:44:55")
                .destMac("66:77:88:99:AA:BB")
                .sourceIp("192.168.1.100")
                .sourcePort(45000)
                .destIp("8.8.8.8")
                .destPort(53)
                .protocol(Protocol.DNS)
                .wireLength(60)
                .capturedLength(60)
                .summary("DNS Query")
                .build();

        hostProfileTracker.processPacket(pkt);
        hostProfileTracker.recordDnsMapping("8.8.8.8", "dns.google");

        HostProfile localHost = hostProfileTracker.getHost("192.168.1.100");
        assertNotNull(localHost);
        assertTrue(localHost.isLocal());
        assertEquals(1, localHost.getSentPackets());
        assertEquals(60, localHost.getSentBytes());
        assertTrue(localHost.getMacAddresses().contains("00:11:22:33:44:55"));
        assertTrue(localHost.getContactedPorts().contains(53));

        HostProfile remoteHost = hostProfileTracker.getHost("8.8.8.8");
        assertNotNull(remoteHost);
        assertFalse(remoteHost.isLocal());
        assertEquals(1, remoteHost.getRecvPackets());
        assertEquals(60, remoteHost.getRecvBytes());
        assertTrue(remoteHost.getDnsNames().contains("dns.google"));
    }
}
