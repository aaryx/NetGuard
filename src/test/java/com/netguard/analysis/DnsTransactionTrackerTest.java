package com.netguard.analysis;

import com.netguard.model.DnsTransaction;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.parser.DnsMessageParser;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

public class DnsTransactionTrackerTest {

    private DnsTracker tracker;

    @BeforeEach
    void setUp() {
        tracker = new DnsTracker(null);
        tracker.setPendingTimeoutMs(2_000); // 2 second timeout for testing
    }

    private byte[] buildDnsHeader(int txId, boolean isResponse, int rcode, int qdCount, int anCount) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        dos.writeShort(txId);
        int flags = (isResponse ? 0x8180 : 0x0100) | (rcode & 0x0F);
        dos.writeShort(flags);
        dos.writeShort(qdCount);
        dos.writeShort(anCount);
        dos.writeShort(0); // NSCOUNT
        dos.writeShort(0); // ARCOUNT
        return baos.toByteArray();
    }

    private byte[] buildQname(String domain) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        for (String part : domain.split("\\.")) {
            baos.write(part.length());
            baos.write(part.getBytes(StandardCharsets.US_ASCII));
        }
        baos.write(0);
        return baos.toByteArray();
    }

    private byte[] buildQueryPayload(int txId, String domain, int qtype) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        baos.write(buildDnsHeader(txId, false, 0, 1, 0));
        baos.write(buildQname(domain));
        DataOutputStream dos = new DataOutputStream(baos);
        dos.writeShort(qtype);
        dos.writeShort(1); // IN class
        return baos.toByteArray();
    }

    @Test
    void testParseAnswerRecordsA_AAAA_CNAME_TXT() throws Exception {
        // Build a response packet containing A, AAAA, CNAME, and TXT records
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        baos.write(buildDnsHeader(0x1234, true, 0, 1, 4));
        baos.write(buildQname("example.com"));
        DataOutputStream dos = new DataOutputStream(baos);
        dos.writeShort(1); // Type A
        dos.writeShort(1); // Class IN

        // Answer 1: CNAME alias.example.com
        dos.writeShort(0xC00C); // pointer to example.com
        dos.writeShort(5); // CNAME
        dos.writeShort(1); // IN
        dos.writeInt(300); // TTL
        byte[] cnameTarget = buildQname("alias.example.com");
        dos.writeShort(cnameTarget.length);
        dos.write(cnameTarget);

        // Answer 2: A 93.184.216.34
        dos.writeShort(0xC00C);
        dos.writeShort(1); // A
        dos.writeShort(1);
        dos.writeInt(300);
        dos.writeShort(4);
        dos.write(new byte[]{93, (byte) 184, (byte) 216, 34});

        // Answer 3: AAAA 2606:2800:220:1:248:1893:25c8:1946
        dos.writeShort(0xC00C);
        dos.writeShort(28); // AAAA
        dos.writeShort(1);
        dos.writeInt(300);
        dos.writeShort(16);
        byte[] ipv6Bytes = new byte[]{
                0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01,
                0x02, 0x48, 0x18, (byte) 0x93, 0x25, (byte) 0xC8, 0x19, 0x46
        };
        dos.write(ipv6Bytes);

        // Answer 4: TXT "v=spf1 -all"
        dos.writeShort(0xC00C);
        dos.writeShort(16); // TXT
        dos.writeShort(1);
        dos.writeInt(300);
        byte[] txtVal = "v=spf1 -all".getBytes(StandardCharsets.UTF_8);
        dos.writeShort(1 + txtVal.length);
        dos.writeByte(txtVal.length);
        dos.write(txtVal);

        byte[] payload = baos.toByteArray();
        DnsMessageParser.DnsMessageInfo info = DnsMessageParser.parse(payload, false);

        assertNotNull(info);
        assertTrue(info.isResponse());
        assertEquals("NOERROR", info.getRcodeName());
        assertEquals(4, info.getAnswers().size());
        assertEquals("alias.example.com", info.getAnswers().get(0));
        assertEquals("93.184.216.34", info.getAnswers().get(1));
        assertTrue(info.getAnswers().get(2).contains("2606:2800:220:1:248:1893:25c8:1946"));
        assertEquals("\"v=spf1 -all\"", info.getAnswers().get(3));
    }

    @Test
    void testFourTupleMatchingAndLatency() throws Exception {
        Instant t0 = Instant.parse("2026-03-31T10:00:00.000Z");
        Instant t1 = Instant.parse("2026-03-31T10:00:00.045Z");

        byte[] qBytes = buildQueryPayload(0x4321, "api.github.com", 1);
        PacketRecord queryPkt = PacketRecord.builder()
                .sessionId("test-session")
                .id(1)
                .timestamp(t0)
                .sourceIp("192.168.1.50")
                .sourcePort(54321)
                .destIp("1.1.1.1")
                .destPort(53)
                .protocol(Protocol.DNS)
                .rawBytes(qBytes)
                .payloadOffset(0)
                .payloadLength(qBytes.length)
                .build();

        DnsTransaction tx = tracker.processPacket(queryPkt);
        assertNotNull(tx);
        assertFalse(tx.isAnswered());
        assertEquals("PENDING", tx.getRcode());
        assertEquals("192.168.1.50", tx.getClientIp());
        assertEquals(54321, tx.getClientPort());
        assertEquals("1.1.1.1", tx.getServerIp());
        assertEquals(53, tx.getServerPort());

        // Construct response
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        baos.write(buildDnsHeader(0x4321, true, 0, 1, 1));
        baos.write(buildQname("api.github.com"));
        DataOutputStream dos = new DataOutputStream(baos);
        dos.writeShort(1); // Type A
        dos.writeShort(1);
        dos.writeShort(0xC00C);
        dos.writeShort(1);
        dos.writeShort(1);
        dos.writeInt(120);
        dos.writeShort(4);
        dos.write(new byte[]{(byte) 140, (byte) 82, 121, 5});
        byte[] respBytes = baos.toByteArray();

        PacketRecord respPkt = PacketRecord.builder()
                .sessionId("test-session")
                .id(2)
                .timestamp(t1)
                .sourceIp("1.1.1.1")
                .sourcePort(53)
                .destIp("192.168.1.50")
                .destPort(54321)
                .protocol(Protocol.DNS)
                .rawBytes(respBytes)
                .payloadOffset(0)
                .payloadLength(respBytes.length)
                .build();

        DnsTransaction resolved = tracker.processPacket(respPkt);
        assertSame(tx, resolved);
        assertTrue(tx.isAnswered());
        assertEquals("NOERROR", tx.getRcode());
        assertEquals(45L, tx.getLatencyMs());
        assertEquals("140.82.121.5", tx.getAnswers().get(0));
        assertEquals(0, tracker.getPendingCount());
    }

    @Test
    void testQueryRetransmissionDoesNotDuplicate() throws Exception {
        Instant t0 = Instant.parse("2026-03-31T10:00:00.000Z");
        Instant t1 = Instant.parse("2026-03-31T10:00:00.500Z");

        byte[] qBytes = buildQueryPayload(0x5555, "retransmit.com", 1);
        PacketRecord p1 = PacketRecord.builder()
                .sessionId("test-session")
                .id(1)
                .timestamp(t0)
                .sourceIp("10.0.0.5")
                .sourcePort(50000)
                .destIp("8.8.8.8")
                .destPort(53)
                .protocol(Protocol.DNS)
                .rawBytes(qBytes)
                .payloadOffset(0)
                .payloadLength(qBytes.length)
                .build();

        PacketRecord p2 = PacketRecord.builder()
                .sessionId("test-session")
                .id(2)
                .timestamp(t1)
                .sourceIp("10.0.0.5")
                .sourcePort(50000)
                .destIp("8.8.8.8")
                .destPort(53)
                .protocol(Protocol.DNS)
                .rawBytes(qBytes)
                .payloadOffset(0)
                .payloadLength(qBytes.length)
                .build();

        DnsTransaction tx1 = tracker.processPacket(p1);
        DnsTransaction tx2 = tracker.processPacket(p2);

        assertSame(tx1, tx2);
        assertEquals(1, tracker.getTransactions().size());
        assertEquals(1, tracker.getPendingCount());
    }

    @Test
    void testRepeatedTxIdCollisionMarksOldUnanswered() throws Exception {
        Instant t0 = Instant.parse("2026-03-31T10:00:00.000Z");
        Instant t1 = Instant.parse("2026-03-31T10:00:00.800Z");

        // Same txId 0x7777 and same client 10.0.0.5:51000, but different domains
        byte[] q1 = buildQueryPayload(0x7777, "first.com", 1);
        byte[] q2 = buildQueryPayload(0x7777, "second.com", 1);

        PacketRecord p1 = PacketRecord.builder()
                .sessionId("test-session")
                .id(1)
                .timestamp(t0)
                .sourceIp("10.0.0.5")
                .sourcePort(51000)
                .destIp("8.8.8.8")
                .destPort(53)
                .protocol(Protocol.DNS)
                .rawBytes(q1)
                .payloadOffset(0)
                .payloadLength(q1.length)
                .build();

        PacketRecord p2 = PacketRecord.builder()
                .sessionId("test-session")
                .id(2)
                .timestamp(t1)
                .sourceIp("10.0.0.5")
                .sourcePort(51000)
                .destIp("8.8.8.8")
                .destPort(53)
                .protocol(Protocol.DNS)
                .rawBytes(q2)
                .payloadOffset(0)
                .payloadLength(q2.length)
                .build();

        DnsTransaction tx1 = tracker.processPacket(p1);
        DnsTransaction tx2 = tracker.processPacket(p2);

        assertNotSame(tx1, tx2);
        assertTrue(tx1.isUnanswered());
        assertEquals("UNANSWERED", tx1.getRcode());
        assertFalse(tx2.isAnswered());
        assertEquals("PENDING", tx2.getRcode());
        assertEquals(1, tracker.getTotalUnanswered());
        assertEquals(1, tracker.getPendingCount());
    }

    @Test
    void testUnansweredQueryExpiration() throws Exception {
        Instant t0 = Instant.parse("2026-03-31T10:00:00.000Z");
        // 5 seconds later (tracker timeout is 2 seconds)
        Instant tLater = Instant.parse("2026-03-31T10:00:05.000Z");

        byte[] qBytes = buildQueryPayload(0x8888, "ghost.com", 1);
        PacketRecord p1 = PacketRecord.builder()
                .sessionId("test-session")
                .id(1)
                .timestamp(t0)
                .sourceIp("10.0.0.5")
                .sourcePort(52000)
                .destIp("8.8.8.8")
                .destPort(53)
                .protocol(Protocol.DNS)
                .rawBytes(qBytes)
                .payloadOffset(0)
                .payloadLength(qBytes.length)
                .build();

        DnsTransaction tx = tracker.processPacket(p1);
        assertEquals("PENDING", tx.getRcode());
        assertEquals(1, tracker.getPendingCount());

        // Trigger expiration with tLater
        tracker.cleanExpiredQueries(tLater);

        assertTrue(tx.isUnanswered());
        assertEquals("UNANSWERED", tx.getRcode());
        assertTrue(tx.getAnswersSummary().contains("Timeout / Unanswered"));
        assertEquals(0, tracker.getPendingCount());
        assertEquals(1, tracker.getTotalUnanswered());
    }
}
