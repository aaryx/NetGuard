package com.netguard.parser;

import com.netguard.detect.WeakTlsDetector;
import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.model.Severity;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests bounded reassembly of TLS handshake records split across TCP segments.
 */
class TlsHandshakeReassemblerTest {

    @Test
    void testSplitClientHelloReassembledAcrossSegments() {
        byte[] completeClientHello = buildClientHello("login.example.com", 0x0304);

        // Split across two TCP segments:
        // Segment 1: 50 bytes (record header, ClientHello header, version, random)
        int splitPoint = 50;
        byte[] seg1 = new byte[splitPoint];
        byte[] seg2 = new byte[completeClientHello.length - splitPoint];
        System.arraycopy(completeClientHello, 0, seg1, 0, splitPoint);
        System.arraycopy(completeClientHello, splitPoint, seg2, 0, seg2.length);

        // 1. Verify single-packet parse on seg1 is incomplete (extensions not yet reached)
        TlsHelloParser.TlsHelloInfo partial = TlsHelloParser.parse(seg1);
        assertThat(partial).isNotNull();
        assertThat(partial.isSplitOrTruncated()).isTrue();
        assertThat(partial.getSniHostname()).isNull();
        assertThat(partial.getSupportedVersions()).isEmpty();

        // 2. Feed segments sequentially to TlsHandshakeReassembler
        TlsHandshakeReassembler reassembler = new TlsHandshakeReassembler();
        String flowId = "192.168.1.100:54321->10.0.0.1:443";
        long initialSeq = 1000L;

        TlsHelloParser.TlsHelloInfo afterSeg1 = reassembler.processSegment(flowId, initialSeq, seg1);
        assertThat(afterSeg1).isNotNull();
        assertThat(afterSeg1.isSplitOrTruncated()).isTrue();
        assertThat(reassembler.getPendingFlowCount()).isEqualTo(1);

        // Segment 2 with matching next sequence number
        long nextSeq = initialSeq + seg1.length;
        TlsHelloParser.TlsHelloInfo reassembled = reassembler.processSegment(flowId, nextSeq, seg2);

        // 3. Verify that reassembly is complete and all extensions are analyzed
        assertThat(reassembled).isNotNull();
        assertThat(reassembled.isSplitOrTruncated()).isFalse();
        assertThat(reassembled.getSniHostname()).isEqualTo("login.example.com");
        assertThat(reassembled.getSupportedVersions()).contains(0x0304);
        assertThat(reassembled.getEffectiveVersionName()).isEqualTo("TLS 1.3");
        assertThat(reassembler.getPendingFlowCount()).isEqualTo(0);
    }

    @Test
    void testWeakTlsDetectorReassemblesSplitServerHello() {
        byte[] completeServerHello = buildServerHello(0x0301); // Deprecated TLS 1.0

        int splitPoint = 35;
        byte[] seg1 = new byte[splitPoint];
        byte[] seg2 = new byte[completeServerHello.length - splitPoint];
        System.arraycopy(completeServerHello, 0, seg1, 0, splitPoint);
        System.arraycopy(completeServerHello, splitPoint, seg2, 0, seg2.length);

        WeakTlsDetector detector = new WeakTlsDetector();

        PacketRecord p1 = new PacketRecord.Builder()
                .id(1).sessionId("s1").timestamp(Instant.now())
                .sourceIp("10.0.0.1").destIp("192.168.1.100").sourcePort(443).destPort(54321)
                .protocol(Protocol.TLS).capturedLength(seg1.length).wireLength(seg1.length)
                .tcpSequenceNumber(5000L).payloadOffset(0).payloadLength(seg1.length)
                .rawBytes(seg1).summary("TLS ServerHello [Split segment 1]").build();

        PacketRecord p2 = new PacketRecord.Builder()
                .id(2).sessionId("s1").timestamp(Instant.now())
                .sourceIp("10.0.0.1").destIp("192.168.1.100").sourcePort(443).destPort(54321)
                .protocol(Protocol.TLS).capturedLength(seg2.length).wireLength(seg2.length)
                .tcpSequenceNumber(5000L + seg1.length).payloadOffset(0).payloadLength(seg2.length)
                .rawBytes(seg2).summary("TLS Continuation [Split segment 2]").build();

        List<Alert> alerts1 = detector.analyze(p1);
        assertThat(alerts1).isEmpty(); // Incomplete, still waiting for continuation

        List<Alert> alerts2 = detector.analyze(p2);
        assertThat(alerts2).isNotEmpty(); // Reassembled and flagged!
        assertThat(alerts2.get(0).getSeverity()).isEqualTo(Severity.HIGH);
        assertThat(alerts2.get(0).getTitle()).contains("Deprecated TLS Version Negotiated: TLS 1.0");
    }

    private byte[] buildClientHello(String sniHostname, int supportedVersion) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();

        // Client Version (legacy 0x0303)
        body.write(0x03); body.write(0x03);

        // Random (32 bytes)
        for (int i = 0; i < 32; i++) body.write(0xAA);

        // Session ID length (0)
        body.write(0);

        // Cipher suites: 2 bytes length (2) + 1 suite (0x1301 TLS_AES_128_GCM_SHA256)
        body.write(0x00); body.write(0x02);
        body.write(0x13); body.write(0x01);

        // Compression methods: 1 byte length (1) + null compression (0)
        body.write(0x01); body.write(0x00);

        // Extensions
        ByteArrayOutputStream extBuf = new ByteArrayOutputStream();

        // 1. SNI Extension (0x0000)
        if (sniHostname != null) {
            byte[] sniBytes = sniHostname.getBytes(StandardCharsets.US_ASCII);
            extBuf.write(0x00); extBuf.write(0x00); // Ext type SNI
            int extLen = sniBytes.length + 5;
            extBuf.write((extLen >> 8) & 0xFF); extBuf.write(extLen & 0xFF);

            int listLen = sniBytes.length + 3;
            extBuf.write((listLen >> 8) & 0xFF); extBuf.write(listLen & 0xFF);
            extBuf.write(0x00); // NameType: host_name
            extBuf.write((sniBytes.length >> 8) & 0xFF); extBuf.write(sniBytes.length & 0xFF);
            extBuf.writeBytes(sniBytes);
        }

        // 2. supported_versions extension (0x002b)
        extBuf.write(0x00); extBuf.write(0x2B);
        extBuf.write(0x00); extBuf.write(0x03); // ext length = 3
        extBuf.write(0x02); // list length = 2
        extBuf.write((supportedVersion >> 8) & 0xFF); extBuf.write(supportedVersion & 0xFF);

        byte[] extensions = extBuf.toByteArray();
        body.write((extensions.length >> 8) & 0xFF);
        body.write(extensions.length & 0xFF);
        body.writeBytes(extensions);

        byte[] handshakeBody = body.toByteArray();

        // Wrap in Handshake Header: Type 1 (ClientHello), Length (3 bytes)
        ByteArrayOutputStream hs = new ByteArrayOutputStream();
        hs.write(0x01);
        hs.write((handshakeBody.length >> 16) & 0xFF);
        hs.write((handshakeBody.length >> 8) & 0xFF);
        hs.write(handshakeBody.length & 0xFF);
        hs.writeBytes(handshakeBody);

        byte[] hsBytes = hs.toByteArray();

        // Wrap in TLS Record Header: Type 0x16 (Handshake), Version 0x0301, Length (2 bytes)
        ByteArrayOutputStream rec = new ByteArrayOutputStream();
        rec.write(0x16);
        rec.write(0x03); rec.write(0x01);
        rec.write((hsBytes.length >> 8) & 0xFF);
        rec.write(hsBytes.length & 0xFF);
        rec.writeBytes(hsBytes);

        return rec.toByteArray();
    }

    private byte[] buildServerHello(int negotiatedVersion) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();

        // Server Version
        body.write((negotiatedVersion >> 8) & 0xFF);
        body.write(negotiatedVersion & 0xFF);

        // Random (32 bytes)
        for (int i = 0; i < 32; i++) body.write(0xBB);

        // Session ID length (0)
        body.write(0);

        // Cipher Suite (2 bytes)
        body.write(0x00); body.write(0x2F); // TLS_RSA_WITH_AES_128_CBC_SHA

        // Compression (1 byte)
        body.write(0);

        byte[] handshakeBody = body.toByteArray();

        // Handshake Header: Type 2 (ServerHello)
        ByteArrayOutputStream hs = new ByteArrayOutputStream();
        hs.write(0x02);
        hs.write((handshakeBody.length >> 16) & 0xFF);
        hs.write((handshakeBody.length >> 8) & 0xFF);
        hs.write(handshakeBody.length & 0xFF);
        hs.writeBytes(handshakeBody);

        byte[] hsBytes = hs.toByteArray();

        // Record Header
        ByteArrayOutputStream rec = new ByteArrayOutputStream();
        rec.write(0x16);
        rec.write(0x03); rec.write(0x01);
        rec.write((hsBytes.length >> 8) & 0xFF);
        rec.write(hsBytes.length & 0xFF);
        rec.writeBytes(hsBytes);

        return rec.toByteArray();
    }
}
