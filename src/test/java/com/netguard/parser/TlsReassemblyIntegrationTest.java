package com.netguard.parser;

import com.netguard.analysis.SessionSnapshot;
import com.netguard.capture.CaptureService;
import com.netguard.capture.RawPacket;
import com.netguard.config.AppSettings;
import com.netguard.detect.WeakTlsDetector;
import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.model.Severity;
import com.netguard.storage.SqliteRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.*;

@DisplayName("Section 3: Unified TCP & TLS Integration Tests")
public class TlsReassemblyIntegrationTest {

    @Test
    @DisplayName("Test 1: Hello split across multiple TCP segments")
    public void testHelloSplitAcrossTcpSegments() {
        byte[] completeClientHello = buildClientHello("app.corp.net", 0x0304);
        int len = completeClientHello.length;
        int chunk1 = 35;
        int chunk2 = 25;
        int chunk3 = len - chunk1 - chunk2;

        byte[] seg1 = new byte[chunk1];
        byte[] seg2 = new byte[chunk2];
        byte[] seg3 = new byte[chunk3];

        System.arraycopy(completeClientHello, 0, seg1, 0, chunk1);
        System.arraycopy(completeClientHello, chunk1, seg2, 0, chunk2);
        System.arraycopy(completeClientHello, chunk1 + chunk2, seg3, 0, chunk3);

        TlsHandshakeReassembler reassembler = new TlsHandshakeReassembler();
        String flowId = "10.0.0.5:50000->93.184.216.34:443";
        long startSeq = 100_000L;

        // Seg 1
        TlsHelloParser.TlsHelloInfo r1 = reassembler.processSegment(flowId, startSeq, seg1);

        // Seg 2
        TlsHelloParser.TlsHelloInfo r2 = reassembler.processSegment(flowId, startSeq + chunk1, seg2);

        // Seg 3
        TlsHelloParser.TlsHelloInfo r3 = reassembler.processSegment(flowId, startSeq + chunk1 + chunk2, seg3);
        assertNotNull(r3);
        assertFalse(r3.isSplitOrTruncated());
        assertEquals("app.corp.net", r3.getSniHostname());
        assertTrue(r3.getSupportedVersions().contains(0x0304));
        assertEquals("TLS 1.3", r3.getEffectiveVersionName());
    }

    @Test
    @DisplayName("Test 2: Handshake message split across multiple TLS records (RFC 5246)")
    public void testHelloSplitAcrossTlsRecords() {
        // Build raw handshake message (Type 1, uint24 length, body)
        byte[] handshakeMessage = buildRawClientHelloMessage("multi-record.domain.com", 0x0303);

        // Split handshake message across two separate TLS records
        int rec1Len = 40;
        int rec2Len = handshakeMessage.length - rec1Len;

        byte[] rec1Bytes = new byte[rec1Len];
        byte[] rec2Bytes = new byte[rec2Len];
        System.arraycopy(handshakeMessage, 0, rec1Bytes, 0, rec1Len);
        System.arraycopy(handshakeMessage, rec1Len, rec2Bytes, 0, rec2Len);

        byte[] record1 = wrapInTlsRecord(rec1Bytes);
        byte[] record2 = wrapInTlsRecord(rec2Bytes);

        TlsHandshakeReassembler reassembler = new TlsHandshakeReassembler();
        String flowId = "10.0.0.5:51000->93.184.216.34:443";
        long seq = 200_000L;

        // Feed record 1
        TlsHelloParser.TlsHelloInfo info1 = reassembler.processSegment(flowId, seq, record1);
        // Still waiting for remaining handshake fragment in next record
        seq += record1.length;

        // Feed record 2
        TlsHelloParser.TlsHelloInfo info2 = reassembler.processSegment(flowId, seq, record2);
        assertNotNull(info2);
        assertEquals("multi-record.domain.com", info2.getSniHostname());
        assertEquals("TLS 1.2", info2.getEffectiveVersionName());
    }

    @Test
    @DisplayName("Test 3: Multiple handshake messages in one TLS record")
    public void testMultipleHandshakeMessagesInOneTlsRecord() {
        byte[] serverHelloHs = buildRawServerHelloMessage(0x0301); // Deprecated TLS 1.0 ServerHello
        byte[] certHs = buildRawDummyCertificateMessage(); // Follow-on certificate message

        // Combine into one TLS record payload
        ByteArrayOutputStream combined = new ByteArrayOutputStream();
        combined.writeBytes(serverHelloHs);
        combined.writeBytes(certHs);

        byte[] record = wrapInTlsRecord(combined.toByteArray());

        TlsHandshakeReassembler reassembler = new TlsHandshakeReassembler();
        String flowId = "93.184.216.34:443->10.0.0.5:52000";
        TlsHelloParser.TlsHelloInfo info = reassembler.processSegment(flowId, 300_000L, record);

        assertNotNull(info);
        assertTrue(info.isServerHello());
        assertEquals(0x0301, info.getNegotiatedVersion());
    }

    @Test
    @DisplayName("Test 4: Out-of-order delivery of a split hello")
    public void testOutOfOrderDeliveryOfSplitHello() {
        byte[] completeHello = buildClientHello("ooo.secure.org", 0x0303);
        int split = 45;
        byte[] seg1 = new byte[split];
        byte[] seg2 = new byte[completeHello.length - split];
        System.arraycopy(completeHello, 0, seg1, 0, split);
        System.arraycopy(completeHello, split, seg2, 0, seg2.length);

        TlsHandshakeReassembler reassembler = new TlsHandshakeReassembler();
        String flowId = "10.0.0.5:53000->93.184.216.34:443";
        long startSeq = 400_000L;

        // 1. Deliver Segment 2 FIRST (Out of Order)
        TlsHelloParser.TlsHelloInfo oooInfo = reassembler.processSegment(flowId, startSeq + split, seg2);
        // Cannot assemble full hello yet because segment 1 was missing
        assertNull(oooInfo);

        // 2. Deliver Segment 1 (Filling the gap)
        TlsHelloParser.TlsHelloInfo resolvedInfo = reassembler.processSegment(flowId, startSeq, seg1);
        assertNotNull(resolvedInfo);
        assertEquals("ooo.secure.org", resolvedInfo.getSniHostname());
        assertEquals("TLS 1.2", resolvedInfo.getEffectiveVersionName());
    }

    @Test
    @DisplayName("Test 5: Malformed and oversized handshake lengths handled safely without crashing")
    public void testMalformedAndOversizedHandshakeLengths() {
        TlsHandshakeReassembler reassembler = new TlsHandshakeReassembler();
        String flowId = "10.0.0.5:54000->93.184.216.34:443";

        // Oversized handshake length: 1,000,000 bytes (exceeds MAX_HANDSHAKE_MESSAGE_LENGTH 65536)
        byte[] oversized = new byte[] {
                0x16, 0x03, 0x01, 0x00, 0x20, // Record header (length 32)
                0x01, 0x0F, 0x42, 0x40,       // Handshake Type 1, Length = 1,000,000
                0x00, 0x00, 0x00, 0x00
        };

        // Should return null and reset cleanly without throwing exception
        assertDoesNotThrow(() -> {
            TlsHelloParser.TlsHelloInfo info = reassembler.processSegment(flowId, 500_000L, oversized);
            assertNull(info);
        });

        // Corrupted random garbage
        byte[] garbage = new byte[] { 0x7F, 0x12, 0x34, 0x56, 0x78, (byte) 0xFF };
        assertDoesNotThrow(() -> {
            TlsHelloParser.TlsHelloInfo info = reassembler.processSegment(flowId, 500_100L, garbage);
            assertNull(info);
        });
    }

    @Test
    @DisplayName("Test 6: Full pipeline test through CaptureService confirming DET-WEAK-TLS alert on out-of-order split segments")
    public void testEndToEndPipelineWeakTlsDetectionOnOutOfOrderSegments(@TempDir Path tempDir) throws Exception {
        File dbFile = tempDir.resolve("tls_test.db").toFile();
        SqliteRepository repo = new SqliteRepository(dbFile.getAbsolutePath());
        try {
            AppSettings settings = new AppSettings();
            CaptureService captureService = new CaptureService(repo, settings);

            byte[] completeServerHello = buildServerHello(0x0301); // Weak TLS 1.0 (0x0301)
            int split = 35;
            byte[] seg1 = new byte[split];
            byte[] seg2 = new byte[completeServerHello.length - split];
            System.arraycopy(completeServerHello, 0, seg1, 0, split);
            System.arraycopy(completeServerHello, split, seg2, 0, seg2.length);

            long startSeq = 600_000L;
            // Construct full Ethernet/IPv4/TCP frames for seg1 and seg2
            byte[] frame1 = buildEthernetIpTcpFrame("10.0.0.1", 443, "192.168.1.100", 55555, startSeq, seg1);
            byte[] frame2 = buildEthernetIpTcpFrame("10.0.0.1", 443, "192.168.1.100", 55555, startSeq + split, seg2);

            // Deliver Out-of-Order: Frame 2 then Frame 1
            List<RawPacket> packets = List.of(
                    new RawPacket(Instant.now(), frame2, frame2.length, 1),
                    new RawPacket(Instant.now().plusMillis(10), frame1, frame1.length, 1)
            );

            CountDownLatch latch = new CountDownLatch(1);
            List<Alert> recordedAlerts = new ArrayList<>();

            captureService.setBatchListener((batchPkts, batchAlerts, snap) -> {
                recordedAlerts.addAll(batchAlerts);
            });

            captureService.setStateChangeListener(state -> {
                if (state == com.netguard.model.CaptureState.IDLE && !recordedAlerts.isEmpty()) {
                    latch.countDown();
                }
            });

            captureService.startDemoCaptureWithPackets(packets, 10);
            latch.await(3, TimeUnit.SECONDS);
            captureService.stopCapture();

            // Verify that DET-WEAK-TLS was generated for the reassembled out-of-order ServerHello
            assertThat(recordedAlerts).anyMatch(a ->
                    WeakTlsDetector.ID.equals(a.getDetectorId()) &&
                    a.getSeverity() == Severity.HIGH &&
                    a.getTitle().contains("TLS 1.0"));
        } finally {
            repo.close();
        }
    }

    // --- Helper builders ---

    private static byte[] wrapInTlsRecord(byte[] payload) {
        ByteArrayOutputStream rec = new ByteArrayOutputStream();
        rec.write(0x16);
        rec.write(0x03); rec.write(0x01);
        rec.write((payload.length >> 8) & 0xFF);
        rec.write(payload.length & 0xFF);
        rec.writeBytes(payload);
        return rec.toByteArray();
    }

    private static byte[] buildRawClientHelloMessage(String sni, int version) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(0x03); body.write(0x03); // legacy version
        for (int i = 0; i < 32; i++) body.write(0xCC); // random
        body.write(0); // session id
        body.write(0x00); body.write(0x02); body.write(0x13); body.write(0x01); // cipher
        body.write(0x01); body.write(0x00); // compression

        ByteArrayOutputStream ext = new ByteArrayOutputStream();
        if (sni != null) {
            byte[] sniBytes = sni.getBytes(StandardCharsets.US_ASCII);
            ext.write(0x00); ext.write(0x00);
            int extLen = sniBytes.length + 5;
            ext.write((extLen >> 8) & 0xFF); ext.write(extLen & 0xFF);
            int listLen = sniBytes.length + 3;
            ext.write((listLen >> 8) & 0xFF); ext.write(listLen & 0xFF);
            ext.write(0x00);
            ext.write((sniBytes.length >> 8) & 0xFF); ext.write(sniBytes.length & 0xFF);
            ext.writeBytes(sniBytes);
        }
        if (version > 0) {
            ext.write(0x00); ext.write(0x2B);
            ext.write(0x00); ext.write(0x03); // ext length = 3
            ext.write(0x02); // list length = 2
            ext.write((version >> 8) & 0xFF); ext.write(version & 0xFF);
        }
        byte[] extBytes = ext.toByteArray();
        body.write((extBytes.length >> 8) & 0xFF); body.write(extBytes.length & 0xFF);
        body.writeBytes(extBytes);

        byte[] bodyBytes = body.toByteArray();
        ByteArrayOutputStream hs = new ByteArrayOutputStream();
        hs.write(0x01); // ClientHello
        hs.write((bodyBytes.length >> 16) & 0xFF);
        hs.write((bodyBytes.length >> 8) & 0xFF);
        hs.write(bodyBytes.length & 0xFF);
        hs.writeBytes(bodyBytes);
        return hs.toByteArray();
    }

    private static byte[] buildRawServerHelloMessage(int version) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write((version >> 8) & 0xFF); body.write(version & 0xFF);
        for (int i = 0; i < 32; i++) body.write(0xDD);
        body.write(0);
        body.write(0x00); body.write(0x2F);
        body.write(0);

        byte[] bodyBytes = body.toByteArray();
        ByteArrayOutputStream hs = new ByteArrayOutputStream();
        hs.write(0x02); // ServerHello
        hs.write((bodyBytes.length >> 16) & 0xFF);
        hs.write((bodyBytes.length >> 8) & 0xFF);
        hs.write(bodyBytes.length & 0xFF);
        hs.writeBytes(bodyBytes);
        return hs.toByteArray();
    }

    private static byte[] buildRawDummyCertificateMessage() {
        ByteArrayOutputStream hs = new ByteArrayOutputStream();
        hs.write(0x0B); // Certificate
        hs.write(0x00); hs.write(0x00); hs.write(0x06); // length 6
        hs.write(new byte[] { 0x00, 0x00, 0x03, 0x01, 0x02, 0x03 }, 0, 6);
        return hs.toByteArray();
    }

    private static byte[] buildClientHello(String sni, int ver) {
        return wrapInTlsRecord(buildRawClientHelloMessage(sni, ver));
    }

    private static byte[] buildServerHello(int ver) {
        return wrapInTlsRecord(buildRawServerHelloMessage(ver));
    }

    private static byte[] buildEthernetIpTcpFrame(String srcIp, int srcPort, String dstIp, int dstPort, long seq, byte[] payload) {
        int ipTotalLen = 20 + 20 + payload.length;
        byte[] frame = new byte[14 + ipTotalLen];

        // Ethernet
        frame[12] = 0x08; frame[13] = 0x00; // IPv4

        // IPv4 Header
        int ip = 14;
        frame[ip] = 0x45;
        frame[ip + 2] = (byte) ((ipTotalLen >> 8) & 0xFF);
        frame[ip + 3] = (byte) (ipTotalLen & 0xFF);
        frame[ip + 8] = 64; // TTL
        frame[ip + 9] = 6;  // TCP
        String[] sParts = srcIp.split("\\.");
        for (int i = 0; i < 4; i++) frame[ip + 12 + i] = (byte) Integer.parseInt(sParts[i]);
        String[] dParts = dstIp.split("\\.");
        for (int i = 0; i < 4; i++) frame[ip + 16 + i] = (byte) Integer.parseInt(dParts[i]);

        // TCP Header
        int tcp = 14 + 20;
        frame[tcp] = (byte) ((srcPort >> 8) & 0xFF);
        frame[tcp + 1] = (byte) (srcPort & 0xFF);
        frame[tcp + 2] = (byte) ((dstPort >> 8) & 0xFF);
        frame[tcp + 3] = (byte) (dstPort & 0xFF);
        frame[tcp + 4] = (byte) ((seq >> 24) & 0xFF);
        frame[tcp + 5] = (byte) ((seq >> 16) & 0xFF);
        frame[tcp + 6] = (byte) ((seq >> 8) & 0xFF);
        frame[tcp + 7] = (byte) (seq & 0xFF);
        frame[tcp + 12] = 0x50; // data offset 5 (20 bytes)
        frame[tcp + 13] = 0x18; // ACK + PSH flags

        // Payload
        System.arraycopy(payload, 0, frame, 14 + 40, payload.length);
        return frame;
    }
}
