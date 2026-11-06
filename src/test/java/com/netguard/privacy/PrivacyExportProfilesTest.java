package com.netguard.privacy;

import com.netguard.capture.RawPacket;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

public class PrivacyExportProfilesTest {

    @Test
    void testOriginalPacketImmutability() {
        byte[] originalBytes = new byte[]{0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
        byte[] originalCopy = originalBytes.clone();

        PacketRecord record = PacketRecord.builder()
                .sessionId("test-sess")
                .id(1)
                .timestamp(Instant.now())
                .linkType(1)
                .rawBytes(originalBytes)
                .payloadOffset(0)
                .payloadLength(originalBytes.length)
                .build();

        ExportSanitizer.SanitizationResult result = ExportSanitizer.sanitizePacketsDetailed(
                List.of(record), ExportSanitizer.ExportProfile.ANONYMIZED_HEADERS_ONLY);

        // Original byte array must remain unaltered
        assertArrayEquals(originalCopy, originalBytes);
        assertArrayEquals(originalCopy, record.getRawBytes());
        assertEquals(1, result.getExportedCount());
    }

    @Test
    void testIpv4AndMacPseudonymizationConsistentAndCollisionFree() {
        // Build 2 Ethernet IPv4 TCP packets
        byte[] pkt1 = buildEthernetIpv4Tcp("00:11:22:33:44:55", "66:77:88:99:aa:bb",
                "192.168.1.10", "192.168.1.20", 80, 50000, "GET / HTTP/1.1\r\n\r\n");

        byte[] pkt2 = buildEthernetIpv4Tcp("00:11:22:33:44:55", "66:77:88:99:aa:bb",
                "192.168.1.10", "192.168.1.30", 443, 50001, "Test payload");

        PacketRecord r1 = PacketRecord.builder()
                .sessionId("test-sess")
                .id(1)
                .timestamp(Instant.now())
                .linkType(1)
                .sourceMac("00:11:22:33:44:55")
                .destMac("66:77:88:99:aa:bb")
                .sourceIp("192.168.1.10")
                .destIp("192.168.1.20")
                .protocol(Protocol.TCP)
                .rawBytes(pkt1)
                .payloadOffset(54)
                .payloadLength(pkt1.length - 54)
                .build();

        PacketRecord r2 = PacketRecord.builder()
                .sessionId("test-sess")
                .id(2)
                .timestamp(Instant.now())
                .linkType(1)
                .sourceMac("00:11:22:33:44:55")
                .destMac("66:77:88:99:aa:bb")
                .sourceIp("192.168.1.10")
                .destIp("192.168.1.30")
                .protocol(Protocol.TCP)
                .rawBytes(pkt2)
                .payloadOffset(54)
                .payloadLength(pkt2.length - 54)
                .build();

        ExportSanitizer.SanitizationResult res = ExportSanitizer.sanitizePacketsDetailed(
                List.of(r1, r2), ExportSanitizer.ExportProfile.ANONYMIZED_HEADERS_ONLY);

        assertEquals(2, res.getExportedCount());
        RawPacket s1 = res.getPackets().get(0);
        RawPacket s2 = res.getPackets().get(1);

        // Payloads stripped to 0 bytes -> length must be exactly 54 bytes (14 eth + 20 ip + 20 tcp)
        assertEquals(54, s1.getData().length);
        assertEquals(54, s2.getData().length);

        // Check source MACs: both originate from same MAC, so pseudonym MACs must be identical
        byte[] s1SrcMac = Arrays.copyOfRange(s1.getData(), 6, 12);
        byte[] s2SrcMac = Arrays.copyOfRange(s2.getData(), 6, 12);
        assertArrayEquals(s1SrcMac, s2SrcMac);
        assertEquals(0x02, s1SrcMac[0]); // Locally administered MAC bit set

        // Check source IPs: both originate from 192.168.1.10, so pseudonym IPs must be identical
        byte[] s1SrcIp = Arrays.copyOfRange(s1.getData(), 26, 30);
        byte[] s2SrcIp = Arrays.copyOfRange(s2.getData(), 26, 30);
        assertArrayEquals(s1SrcIp, s2SrcIp);
        assertEquals(10, s1SrcIp[0]); // RFC 1918 10.0.0.0/16 prefix

        // Check dest IPs: 192.168.1.20 vs 192.168.1.30 -> distinct pseudonyms (collision-free)
        byte[] s1DstIp = Arrays.copyOfRange(s1.getData(), 30, 34);
        byte[] s2DstIp = Arrays.copyOfRange(s2.getData(), 30, 34);
        assertFalse(Arrays.equals(s1DstIp, s2DstIp));

        // Check IP checksum validity: compute checksum over IP header (bytes 14..33)
        int ipChk1 = ExportSanitizer.computeInternetChecksum(s1.getData(), 14, 20);
        assertEquals(0, ipChk1, "IPv4 checksum over header should be 0 (valid)");
    }

    @Test
    void testArpPayloadPseudonymization() throws Exception {
        // Build Ethernet ARP frame
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);

        // Ethernet Header: Dst FF:FF:FF:FF:FF:FF, Src 00:AA:BB:CC:DD:EE, EtherType 0x0806
        for (int i = 0; i < 6; i++) dos.writeByte(0xFF);
        dos.write(new byte[]{0x00, (byte) 0xAA, (byte) 0xBB, (byte) 0xCC, (byte) 0xDD, (byte) 0xEE});
        dos.writeShort(0x0806);

        // ARP Header (RFC 826)
        dos.writeShort(1);      // HW Type Ethernet
        dos.writeShort(0x0800); // Proto Type IPv4
        dos.writeByte(6);       // HW Len
        dos.writeByte(4);       // Proto Len
        dos.writeShort(1);      // Opcode Request
        // Sender MAC: 00:AA:BB:CC:DD:EE
        dos.write(new byte[]{0x00, (byte) 0xAA, (byte) 0xBB, (byte) 0xCC, (byte) 0xDD, (byte) 0xEE});
        // Sender IP: 192.168.1.1
        dos.write(new byte[]{(byte) 192, (byte) 168, 1, 1});
        // Target MAC: 00:00:00:00:00:00
        dos.write(new byte[]{0, 0, 0, 0, 0, 0});
        // Target IP: 192.168.1.2
        dos.write(new byte[]{(byte) 192, (byte) 168, 1, 2});

        byte[] rawArp = baos.toByteArray();
        PacketRecord r = PacketRecord.builder()
                .sessionId("test-sess")
                .id(1)
                .timestamp(Instant.now())
                .linkType(1)
                .sourceMac("00:aa:bb:cc:dd:ee")
                .destMac("ff:ff:ff:ff:ff:ff")
                .sourceIp("192.168.1.1")
                .destIp("192.168.1.2")
                .protocol(Protocol.ARP)
                .rawBytes(rawArp)
                .payloadOffset(-1)
                .payloadLength(0)
                .build();

        ExportSanitizer.SanitizationResult res = ExportSanitizer.sanitizePacketsDetailed(
                List.of(r), ExportSanitizer.ExportProfile.ANONYMIZED_HEADERS_ONLY);

        assertEquals(1, res.getExportedCount());
        RawPacket sanitized = res.getPackets().get(0);

        // Verify ARP sender IP is pseudonymized to 10.0.x.y
        byte[] senderIp = Arrays.copyOfRange(sanitized.getData(), 28, 32);
        assertEquals(10, senderIp[0]);

        // Verify ARP target IP is pseudonymized to 10.0.x.y and differs from sender IP
        byte[] targetIp = Arrays.copyOfRange(sanitized.getData(), 38, 42);
        assertEquals(10, targetIp[0]);
        assertFalse(Arrays.equals(senderIp, targetIp));

        // Verify ARP sender MAC in payload matches Ethernet source MAC in header
        byte[] ethSrcMac = Arrays.copyOfRange(sanitized.getData(), 6, 12);
        byte[] arpSenderMac = Arrays.copyOfRange(sanitized.getData(), 22, 28);
        assertArrayEquals(ethSrcMac, arpSenderMac);
    }

    @Test
    void testUnsupportedLinkTypeRejectionAndManifestMetrics(@TempDir Path tempDir) throws Exception {
        byte[] dummy = new byte[]{0x01, 0x02, 0x03, 0x04};
        // linkType 999 is unsupported
        PacketRecord r = PacketRecord.builder()
                .sessionId("test-sess")
                .id(100)
                .timestamp(Instant.now())
                .linkType(999)
                .rawBytes(dummy)
                .payloadOffset(0)
                .payloadLength(dummy.length)
                .build();

        ExportSanitizer.SanitizationResult res = ExportSanitizer.sanitizePacketsDetailed(
                List.of(r), ExportSanitizer.ExportProfile.ANONYMIZED_HEADERS_ONLY);

        assertEquals(0, res.getExportedCount());
        assertEquals(1, res.getSkippedCount());
        assertFalse(res.getSkipReasons().isEmpty());
        assertTrue(res.getSkipReasons().get(0).contains("Unsupported link-type 999"));

        File manifestFile = tempDir.resolve("export.manifest.json").toFile();
        ExportManifest manifest = new ExportManifest("exp-1", "test-sess", "Anonymized Headers-Only",
                Instant.now(), res.getOriginalCount(), res.getExportedCount(), res.getSkippedCount(),
                100, 0, "mock-sha256", res.getAppliedTransformations(), res.getSkipReasons());

        manifest.writeToFile(manifestFile);
        assertTrue(manifestFile.exists());
        String json = manifest.toJson();
        assertTrue(json.contains("\"skippedPacketCount\": 1"));
        assertTrue(json.contains("Unsupported link-type 999"));
    }

    private byte[] buildEthernetIpv4Tcp(String srcMac, String dstMac, String srcIp, String dstIp,
                                        int srcPort, int dstPort, String payloadText) {
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            DataOutputStream dos = new DataOutputStream(baos);

            // 14 bytes Ethernet
            for (String part : dstMac.split(":")) dos.writeByte(Integer.parseInt(part, 16));
            for (String part : srcMac.split(":")) dos.writeByte(Integer.parseInt(part, 16));
            dos.writeShort(0x0800); // IPv4

            byte[] payloadBytes = payloadText.getBytes(StandardCharsets.UTF_8);
            int ipTotalLen = 20 + 20 + payloadBytes.length;

            // 20 bytes IPv4 Header
            dos.writeByte(0x45); // Version 4, IHL 5
            dos.writeByte(0);    // DSCP
            dos.writeShort(ipTotalLen);
            dos.writeShort(0x1234); // ID
            dos.writeShort(0x4000); // DF
            dos.writeByte(64);      // TTL
            dos.writeByte(6);       // Protocol TCP
            dos.writeShort(0);      // Checksum (placeholder)
            for (String part : srcIp.split("\\.")) dos.writeByte(Integer.parseInt(part));
            for (String part : dstIp.split("\\.")) dos.writeByte(Integer.parseInt(part));

            // 20 bytes TCP Header
            dos.writeShort(srcPort);
            dos.writeShort(dstPort);
            dos.writeInt(1000); // Seq
            dos.writeInt(2000); // Ack
            dos.writeShort(0x5018); // Header len 20, ACK+PSH
            dos.writeShort(65535);  // Window
            dos.writeShort(0);      // Checksum (placeholder)
            dos.writeShort(0);      // Urgent pointer

            // Payload
            dos.write(payloadBytes);

            byte[] full = baos.toByteArray();
            // Compute real IP checksum
            int ipChk = ExportSanitizer.computeInternetChecksum(full, 14, 20);
            full[24] = (byte) ((ipChk >> 8) & 0xFF);
            full[25] = (byte) (ipChk & 0xFF);
            return full;
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
