package com.netguard.analysis;

import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.privacy.CredentialRedactor;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

class StreamReassemblerTest {

    private StreamReassembler reassembler;

    @BeforeEach
    void setUp() {
        reassembler = new StreamReassembler();
    }

    private PacketRecord buildTcpSegment(String srcIp, int srcPort, String dstIp, int dstPort,
                                         long seq, byte[] payload) {
        return PacketRecord.builder()
                .id(800)
                .sessionId("test-session")
                .timestamp(Instant.now())
                .sourceIp(srcIp)
                .destIp(dstIp)
                .sourcePort(srcPort)
                .destPort(dstPort)
                .tcpSequenceNumber(seq)
                .protocol(Protocol.TCP)
                .tcpFlagsSummary("[ACK]")
                .ack(true)
                .payloadOffset(0)
                .payloadLength(payload.length)
                .rawBytes(payload)
                .summary("TCP segment seq=" + seq)
                .build();
    }

    @Test
    void testSequentialReassemblyAndRetransmissionSuppression() {
        String srcIp = "10.0.0.1";
        int srcPort = 40001;
        String dstIp = "10.0.0.2";
        int dstPort = 80;

        byte[] seg1 = "Hello ".getBytes(StandardCharsets.ISO_8859_1);
        byte[] seg2 = "World!".getBytes(StandardCharsets.ISO_8859_1);

        // Segment 1 (Seq 1000)
        reassembler.processPacket(buildTcpSegment(srcIp, srcPort, dstIp, dstPort, 1000, seg1));

        // Duplicate Segment 1 (Retransmission) - MUST be suppressed!
        reassembler.processPacket(buildTcpSegment(srcIp, srcPort, dstIp, dstPort, 1000, seg1));

        // Segment 2 (Seq 1006)
        reassembler.processPacket(buildTcpSegment(srcIp, srcPort, dstIp, dstPort, 1006, seg2));

        StreamReassembler.ConversationStream stream = reassembler.getStream(srcIp, srcPort, dstIp, dstPort);
        assertThat(stream).isNotNull();

        StringBuilder fullText = new StringBuilder();
        for (StreamReassembler.StreamChunk c : stream.getChunks()) {
            fullText.append(c.getText());
        }

        // Expected output is "Hello World!", NOT "Hello Hello World!"
        assertThat(fullText.toString()).isEqualTo("Hello World!");
    }

    @Test
    void testOutOfOrderSegmentResolution() {
        String srcIp = "10.0.0.1";
        int srcPort = 40002;
        String dstIp = "10.0.0.2";
        int dstPort = 80;

        byte[] partA = "AAA ".getBytes(StandardCharsets.ISO_8859_1); // 4 bytes, seq 100
        byte[] partB = "BBB ".getBytes(StandardCharsets.ISO_8859_1); // 4 bytes, seq 104
        byte[] partC = "CCC".getBytes(StandardCharsets.ISO_8859_1);  // 3 bytes, seq 108

        // Part A arrives first (seq 100)
        reassembler.processPacket(buildTcpSegment(srcIp, srcPort, dstIp, dstPort, 100, partA));

        // Part C arrives out-of-order before Part B! (seq 108)
        reassembler.processPacket(buildTcpSegment(srcIp, srcPort, dstIp, dstPort, 108, partC));

        // Now Part B arrives (seq 104) to bridge the gap
        reassembler.processPacket(buildTcpSegment(srcIp, srcPort, dstIp, dstPort, 104, partB));

        StreamReassembler.ConversationStream stream = reassembler.getStream(srcIp, srcPort, dstIp, dstPort);
        assertThat(stream).isNotNull();

        StringBuilder fullText = new StringBuilder();
        for (StreamReassembler.StreamChunk c : stream.getChunks()) {
            fullText.append(c.getText());
        }

        // Must be in proper sequence: "AAA BBB CCC"
        assertThat(fullText.toString()).isEqualTo("AAA BBB CCC");
    }

    @Test
    void testReassembledStreamAppliesCredentialMasking() {
        String srcIp = "10.0.0.1";
        int srcPort = 40003;
        String dstIp = "10.0.0.2";
        int dstPort = 80;

        byte[] payload = "POST /login HTTP/1.1\r\n\r\nusername=user&password=SuperSecret999".getBytes(StandardCharsets.ISO_8859_1);
        reassembler.processPacket(buildTcpSegment(srcIp, srcPort, dstIp, dstPort, 1, payload));

        StreamReassembler.ConversationStream stream = reassembler.getStream(srcIp, srcPort, dstIp, dstPort);
        assertThat(stream).isNotNull();

        String assembled = stream.getChunks().get(0).getText();
        assertThat(assembled).doesNotContain("SuperSecret999");
        assertThat(assembled).contains("password=" + CredentialRedactor.MASK_PLACEHOLDER);
    }

    @Test
    void testCredentialSplitAcrossMultipleTcpSegmentsIsRedacted() {
        String srcIp = "10.0.0.1";
        int srcPort = 40004;
        String dstIp = "10.0.0.2";
        int dstPort = 80;

        // Packet 1 ends with "pass"
        byte[] seg1 = "POST /login HTTP/1.1\r\n\r\nuser=admin&pass".getBytes(StandardCharsets.ISO_8859_1);
        // Packet 2 begins with "word=SplitSecretPassword777&done=true"
        byte[] seg2 = "word=SplitSecretPassword777&done=true".getBytes(StandardCharsets.ISO_8859_1);

        reassembler.processPacket(buildTcpSegment(srcIp, srcPort, dstIp, dstPort, 1, seg1));
        reassembler.processPacket(buildTcpSegment(srcIp, srcPort, dstIp, dstPort, 1 + seg1.length, seg2));

        StreamReassembler.ConversationStream stream = reassembler.getStream(srcIp, srcPort, dstIp, dstPort);
        assertThat(stream).isNotNull();

        StringBuilder fullStream = new StringBuilder();
        for (StreamReassembler.StreamChunk c : stream.getChunks()) {
            fullStream.append(c.getText());
        }

        String result = fullStream.toString();
        // The split password MUST NOT appear anywhere in the reassembled stream!
        assertThat(result).doesNotContain("SplitSecretPassword777");
        assertThat(result).contains("password=" + CredentialRedactor.MASK_PLACEHOLDER);
    }

    @Test
    void testSequenceNumberWraparound() {
        String srcIp = "10.0.0.1";
        int srcPort = 40005;
        String dstIp = "10.0.0.2";
        int dstPort = 80;

        // Sequence number right near 2^32 - 1
        long seq1 = 4294967290L; // 6 bytes before wraparound
        byte[] seg1 = "ABCDEF".getBytes(StandardCharsets.ISO_8859_1); // 6 bytes -> ends at 4294967296 = 0
        long seq2 = 0L; // wrapped sequence number
        byte[] seg2 = "GHIJK".getBytes(StandardCharsets.ISO_8859_1); // 5 bytes

        reassembler.processPacket(buildTcpSegment(srcIp, srcPort, dstIp, dstPort, seq1, seg1));
        reassembler.processPacket(buildTcpSegment(srcIp, srcPort, dstIp, dstPort, seq2, seg2));

        StreamReassembler.ConversationStream stream = reassembler.getStream(srcIp, srcPort, dstIp, dstPort);
        assertThat(stream).isNotNull();

        StringBuilder fullText = new StringBuilder();
        for (StreamReassembler.StreamChunk c : stream.getChunks()) {
            fullText.append(c.getText());
        }

        assertThat(fullText.toString()).isEqualTo("ABCDEFGHIJK");

        byte[] rawBytes = reassembler.getReassembledBytes(srcIp, srcPort, dstIp, dstPort, true);
        assertThat(new String(rawBytes, StandardCharsets.ISO_8859_1)).isEqualTo("ABCDEFGHIJK");
    }
}
