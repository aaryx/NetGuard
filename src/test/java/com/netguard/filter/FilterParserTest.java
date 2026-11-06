package com.netguard.filter;

import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.model.Severity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class FilterParserTest {

    private PacketRecord createPacket(String srcIp, String dstIp, Integer srcPort, Integer dstPort,
                                     Protocol proto, int wireLen, boolean syn, boolean ack, Severity alertSeverity) {
        return PacketRecord.builder()
                .id(1)
                .sessionId(UUID.randomUUID().toString())
                .timestamp(Instant.now())
                .sourceIp(srcIp)
                .destIp(dstIp)
                .sourcePort(srcPort)
                .destPort(dstPort)
                .protocol(proto)
                .wireLength(wireLen)
                .capturedLength(wireLen)
                .syn(syn)
                .ack(ack)
                .alertSeverity(alertSeverity)
                .summary("Test packet " + proto)
                .build();
    }

    @Test
    @DisplayName("Filter: ip.src and ip.dst matching")
    void testIpMatching() {
        PacketRecord pkt = createPacket("192.168.0.104", "10.0.0.1", 50000, 80, Protocol.HTTP, 200, false, true, null);

        assertTrue(FilterParser.parse("ip.src == 192.168.0.104").evaluate(pkt));
        assertFalse(FilterParser.parse("ip.src == 192.168.0.105").evaluate(pkt));
        assertTrue(FilterParser.parse("ip.dst == 10.0.0.1").evaluate(pkt));
        assertTrue(FilterParser.parse("ip.addr == 192.168.0.104").evaluate(pkt));
        assertTrue(FilterParser.parse("ip.addr == 10.0.0.1").evaluate(pkt));
        assertFalse(FilterParser.parse("ip.addr == 172.16.0.1").evaluate(pkt));
    }

    @Test
    @DisplayName("Filter: IPv6 address support")
    void testIpv6AddressMatching() {
        PacketRecord pkt = createPacket("2001:db8::1", "fe80::2", 50000, 443, Protocol.TLS, 500, false, true, null);

        assertTrue(FilterParser.parse("ip.src == 2001:db8::1").evaluate(pkt));
        assertTrue(FilterParser.parse("ip.dst == fe80::2").evaluate(pkt));
        assertTrue(FilterParser.parse("ip.addr == 2001:db8::1").evaluate(pkt));
        assertFalse(FilterParser.parse("ip.src == ::1").evaluate(pkt));
    }

    @Test
    @DisplayName("Filter: TCP and UDP port matching")
    void testPortMatching() {
        PacketRecord tcpPkt = createPacket("192.168.1.5", "1.1.1.1", 49152, 443, Protocol.TCP, 120, true, false, null);
        PacketRecord udpPkt = createPacket("192.168.1.5", "8.8.8.8", 5353, 53, Protocol.UDP, 64, false, false, null);

        assertTrue(FilterParser.parse("tcp.port == 443").evaluate(tcpPkt));
        assertTrue(FilterParser.parse("tcp.srcport == 49152").evaluate(tcpPkt));
        assertFalse(FilterParser.parse("tcp.port == 80").evaluate(tcpPkt));

        // Missing field handling: UDP packet on tcp.port returns false
        assertFalse(FilterParser.parse("tcp.port == 443").evaluate(udpPkt));
        assertTrue(FilterParser.parse("udp.port == 53").evaluate(udpPkt));
        assertTrue(FilterParser.parse("port == 443").evaluate(tcpPkt));
        assertTrue(FilterParser.parse("port == 53").evaluate(udpPkt));
    }

    @Test
    @DisplayName("Filter: Protocol and frame.len comparisons")
    void testProtocolAndFrameLen() {
        PacketRecord pkt = createPacket("192.168.1.50", "192.168.1.1", 1234, 53, Protocol.DNS, 1024, false, false, null);

        assertTrue(FilterParser.parse("protocol == DNS").evaluate(pkt));
        assertFalse(FilterParser.parse("protocol == HTTP").evaluate(pkt));
        assertTrue(FilterParser.parse("frame.len >= 1000").evaluate(pkt));
        assertTrue(FilterParser.parse("frame.len == 1024").evaluate(pkt));
        assertFalse(FilterParser.parse("frame.len < 500").evaluate(pkt));
    }

    @Test
    @DisplayName("Filter: TCP flags and Alert Severity")
    void testFlagsAndAlertSeverity() {
        PacketRecord synPkt = createPacket("10.0.0.5", "10.0.0.1", 3333, 80, Protocol.TCP, 60, true, false, Severity.HIGH);

        assertTrue(FilterParser.parse("tcp.flags.syn == true").evaluate(synPkt));
        assertFalse(FilterParser.parse("tcp.flags.ack == true").evaluate(synPkt));
        assertTrue(FilterParser.parse("alert.severity == HIGH").evaluate(synPkt));
        assertTrue(FilterParser.parse("alert.severity >= MEDIUM").evaluate(synPkt));
        assertFalse(FilterParser.parse("alert.severity == LOW").evaluate(synPkt));
    }

    @Test
    @DisplayName("Filter: Logical operator precedence: not, then and, then or")
    void testOperatorPrecedence() {
        PacketRecord dnsPkt = createPacket("192.168.1.5", "8.8.8.8", 1000, 53, Protocol.DNS, 90, false, false, null);
        PacketRecord httpPkt = createPacket("192.168.1.5", "1.1.1.1", 1001, 80, Protocol.HTTP, 50, false, false, null);
        PacketRecord arPkt = createPacket("0.0.0.0", "255.255.255.255", null, null, Protocol.ARP, 42, false, false, null);

        // not protocol == ARP
        FilterExpression notArp = FilterParser.parse("not protocol == ARP");
        assertTrue(notArp.evaluate(dnsPkt));
        assertFalse(notArp.evaluate(arPkt));

        // (protocol == DNS or protocol == HTTP) and frame.len > 80
        FilterExpression grouped = FilterParser.parse("(protocol == DNS or protocol == HTTP) and frame.len > 80");
        assertTrue(grouped.evaluate(dnsPkt));   // DNS (len 90 > 80) -> true
        assertFalse(grouped.evaluate(httpPkt)); // HTTP (len 50 not > 80) -> false

        // precedence check: protocol == HTTP and ip.dst == 192.168.0.1
        FilterExpression andExpr = FilterParser.parse("protocol == HTTP and ip.dst == 192.168.0.1");
        assertFalse(andExpr.evaluate(httpPkt)); // dst is 1.1.1.1 -> false
    }

    @Test
    @DisplayName("Filter: Error reporting with character position")
    void testParseErrorsWithPosition() {
        // Unknown field
        FilterParseException ex1 = assertThrows(FilterParseException.class, () -> FilterParser.parse("foo.bar == 123"));
        assertTrue(ex1.getPosition() > 0);
        assertTrue(ex1.getMessage().contains("character 1"));

        // Invalid operator
        FilterParseException ex2 = assertThrows(FilterParseException.class, () -> FilterParser.parse("protocol < DNS"));
        assertTrue(ex2.getMessage().contains("does not support operator '<'"));

        // Unclosed parenthesis
        FilterParseException ex3 = assertThrows(FilterParseException.class, () -> FilterParser.parse("(protocol == DNS"));
        assertTrue(ex3.getMessage().contains("Missing closing parenthesis"));

        // Invalid port number
        FilterParseException ex4 = assertThrows(FilterParseException.class, () -> FilterParser.parse("tcp.port == 999999"));
        assertTrue(ex4.getMessage().contains("between 0 and 65535"));
    }
}
