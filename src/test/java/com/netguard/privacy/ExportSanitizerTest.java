package com.netguard.privacy;

import com.netguard.capture.RawPacket;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ExportSanitizerTest {

    /**
     * Independent RFC 1071 verification helper.
     * When applied over a valid IPv4 header (which includes the checksum),
     * the one's complement sum must evaluate to 0 (or ~sum == 0).
     */
    private int verifyInternetChecksum(byte[] buf, int offset, int length) {
        long sum = 0;
        int end = offset + length;
        int i = offset;

        while (i < end - 1) {
            int word = ((buf[i] & 0xFF) << 8) | (buf[i + 1] & 0xFF);
            sum += word;
            i += 2;
        }
        if (i < end) {
            sum += ((buf[i] & 0xFF) << 8);
        }
        while ((sum >> 16) > 0) {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        return (int) (~sum & 0xFFFF);
    }

    private int verifyTcpChecksumIpv4(byte[] data, int ipOffset, int transportOffset, int length) {
        long sum = 0;
        // Pseudo-header
        sum += ((data[ipOffset + 12] & 0xFF) << 8) | (data[ipOffset + 13] & 0xFF);
        sum += ((data[ipOffset + 14] & 0xFF) << 8) | (data[ipOffset + 15] & 0xFF);
        sum += ((data[ipOffset + 16] & 0xFF) << 8) | (data[ipOffset + 17] & 0xFF);
        sum += ((data[ipOffset + 18] & 0xFF) << 8) | (data[ipOffset + 19] & 0xFF);
        sum += 6; // TCP proto
        sum += length;

        int i = transportOffset;
        int end = transportOffset + length;
        while (i < end - 1) {
            sum += ((data[i] & 0xFF) << 8) | (data[i + 1] & 0xFF);
            i += 2;
        }
        if (i < end) {
            sum += ((data[i] & 0xFF) << 8);
        }
        while ((sum >> 16) > 0) {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        return (int) (~sum & 0xFFFF);
    }

    private byte[] buildSyntheticIpv4TcpPacket(String payloadString) throws IOException {
        byte[] payload = payloadString.getBytes(StandardCharsets.ISO_8859_1);

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);

        // 1. Ethernet Header (14 bytes)
        dos.write(new byte[] { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 }); // Dst MAC
        dos.write(new byte[] { 0x00, (byte) 0xAA, (byte) 0xBB, (byte) 0xCC, (byte) 0xDD, (byte) 0xEE }); // Src MAC
        dos.writeShort(0x0800); // EtherType IPv4

        // 2. IPv4 Header (20 bytes)
        int ipTotalLen = 20 + 20 + payload.length;
        dos.writeByte(0x45); // Version 4, IHL 5 (20 bytes)
        dos.writeByte(0x00); // DSCP/ECN
        dos.writeShort(ipTotalLen);
        dos.writeShort(0x1234); // Identification
        dos.writeShort(0x4000); // DF
        dos.writeByte(64);   // TTL
        dos.writeByte(6);    // Protocol TCP
        dos.writeShort(0x0000); // Checksum placeholder
        dos.write(new byte[] { 10, 0, 0, 1 }); // Src IP
        dos.write(new byte[] { 10, 0, 0, 2 }); // Dst IP

        // 3. TCP Header (20 bytes)
        dos.writeShort(54321); // Src Port
        dos.writeShort(80);    // Dst Port
        dos.writeInt(1000);    // Seq
        dos.writeInt(2000);    // Ack
        dos.writeShort(0x5018); // Data offset 5 (20 bytes), Flags ACK+PSH
        dos.writeShort(64240); // Window
        dos.writeShort(0x0000); // Checksum placeholder
        dos.writeShort(0x0000); // Urgent pointer

        // 4. Payload
        dos.write(payload);

        byte[] raw = baos.toByteArray();
        // Compute original IP checksum
        int ipCksum = ExportSanitizer.computeInternetChecksum(raw, 14, 20);
        raw[24] = (byte) ((ipCksum >> 8) & 0xFF);
        raw[25] = (byte) (ipCksum & 0xFF);

        return raw;
    }

    @Test
    void testOriginalPacketRemainsUnmodifiedWhenSanitized() throws IOException {
        String sensitivePayload = "POST /login HTTP/1.1\r\n\r\npassword=SuperSecretPassword123&user=admin";
        byte[] originalBytes = buildSyntheticIpv4TcpPacket(sensitivePayload);
        byte[] originalCopy = originalBytes.clone();

        Instant ts = Instant.parse("2026-03-01T10:00:00Z");
        PacketRecord record = PacketRecord.builder()
                .id(101)
                .sessionId("test-session")
                .timestamp(ts)
                .sourceIp("10.0.0.1")
                .destIp("10.0.0.2")
                .sourcePort(54321)
                .destPort(80)
                .protocol(Protocol.HTTP)
                .linkType(1)
                .payloadOffset(54)
                .payloadLength(sensitivePayload.length())
                .rawBytes(originalBytes)
                .summary("POST /login")
                .build();

        RawPacket sanitized = ExportSanitizer.sanitizeRecord(record);

        // 1. Original in-memory packet rawBytes MUST be 100% identical and unchanged
        assertThat(record.getRawBytes()).isEqualTo(originalCopy);

        // 2. Export operates on a new copy
        assertThat(sanitized).isNotNull();
        assertThat(sanitized.getData()).isNotSameAs(record.getRawBytes());

        // 3. Sanitized packet payload must NOT contain the plain secret
        String sanitizedText = new String(sanitized.getData(), StandardCharsets.ISO_8859_1);
        assertThat(sanitizedText).doesNotContain("SuperSecretPassword123");
        assertThat(sanitizedText).contains("password=" + CredentialRedactor.MASK_PLACEHOLDER);

        // 4. Preserves timestamp and link type
        assertThat(sanitized.getTimestamp()).isEqualTo(ts);
        assertThat(sanitized.getLinkType()).isEqualTo(1);
    }

    @Test
    void testIpv4AndTcpChecksumsRecomputedValidAfterSanitization() throws IOException {
        String sensitivePayload = "POST /login HTTP/1.1\r\n\r\nuser=test&password=VeryConfidentialSecretKey999";
        byte[] originalBytes = buildSyntheticIpv4TcpPacket(sensitivePayload);

        PacketRecord record = PacketRecord.builder()
                .id(102)
                .sessionId("test-session")
                .timestamp(Instant.now())
                .sourceIp("10.0.0.1")
                .destIp("10.0.0.2")
                .sourcePort(54321)
                .destPort(80)
                .protocol(Protocol.HTTP)
                .linkType(1)
                .payloadOffset(54)
                .payloadLength(sensitivePayload.length())
                .rawBytes(originalBytes)
                .summary("POST /login")
                .build();

        RawPacket sanitized = ExportSanitizer.sanitizeRecord(record);
        byte[] data = sanitized.getData();

        // Check that IPv4 total length was updated
        int newIpLen = ((data[16] & 0xFF) << 8) | (data[17] & 0xFF);
        assertThat(newIpLen).isEqualTo(data.length - 14);

        // INDEPENDENT ASSERTION 1: IPv4 Header Checksum must verify cleanly to 0
        int ipCksumResult = verifyInternetChecksum(data, 14, 20);
        assertThat(ipCksumResult).isZero();

        // INDEPENDENT ASSERTION 2: TCP Checksum must verify cleanly to 0 over IPv4 pseudo-header
        int tcpLen = data.length - 34;
        int tcpCksumResult = verifyTcpChecksumIpv4(data, 14, 34, tcpLen);
        assertThat(tcpCksumResult).isZero();
    }

    @Test
    void testVlanTaggedPacketCorrectlyCalculatesOffsets() throws IOException {
        String sensitivePayload = "USER admin\r\nPASS MySecretFtpPassword\r\n";
        byte[] payload = sensitivePayload.getBytes(StandardCharsets.ISO_8859_1);

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);

        // 1. Ethernet with 802.1Q VLAN Tag (18 bytes total)
        dos.write(new byte[] { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 });
        dos.write(new byte[] { 0x00, (byte) 0xAA, (byte) 0xBB, (byte) 0xCC, (byte) 0xDD, (byte) 0xEE });
        dos.writeShort(0x8100); // 802.1Q VLAN EtherType
        dos.writeShort(100);    // VLAN ID 100
        dos.writeShort(0x0800); // Inner EtherType IPv4

        // 2. IPv4 Header (20 bytes) at offset 18
        int ipTotalLen = 20 + 20 + payload.length;
        dos.writeByte(0x45);
        dos.writeByte(0x00);
        dos.writeShort(ipTotalLen);
        dos.writeShort(0x5678);
        dos.writeShort(0x4000);
        dos.writeByte(64);
        dos.writeByte(6); // TCP
        dos.writeShort(0);
        dos.write(new byte[] { (byte) 192, (byte) 168, 1, 10 });
        dos.write(new byte[] { (byte) 192, (byte) 168, 1, 20 });

        // 3. TCP Header (20 bytes) at offset 38
        dos.writeShort(49152);
        dos.writeShort(21); // FTP
        dos.writeInt(100);
        dos.writeInt(200);
        dos.writeShort(0x5018);
        dos.writeShort(64240);
        dos.writeShort(0);
        dos.writeShort(0);

        // 4. Payload at offset 58
        dos.write(payload);

        byte[] raw = baos.toByteArray();

        PacketRecord record = PacketRecord.builder()
                .id(103)
                .sessionId("test-session")
                .timestamp(Instant.now())
                .sourceIp("192.168.1.10")
                .destIp("192.168.1.20")
                .sourcePort(49152)
                .destPort(21)
                .protocol(Protocol.FTP)
                .linkType(1)
                .payloadOffset(58)
                .payloadLength(payload.length)
                .rawBytes(raw)
                .summary("FTP PASS")
                .build();

        RawPacket sanitized = ExportSanitizer.sanitizeRecord(record);
        byte[] data = sanitized.getData();

        // Verify VLAN IP header checksum at offset 18
        int ipCksumResult = verifyInternetChecksum(data, 18, 20);
        assertThat(ipCksumResult).isZero();

        // Verify password is removed
        String text = new String(data, StandardCharsets.ISO_8859_1);
        assertThat(text).doesNotContain("MySecretFtpPassword");
        assertThat(text).contains("PASS " + CredentialRedactor.MASK_PLACEHOLDER);
    }

    @Test
    void testHeadersOnlyProfileStripsPayloadAndValidatesChecksums() throws IOException {
        String sensitivePayload = "POST /api HTTP/1.1\r\nAuthorization: Bearer confidential_jwt_token_123\r\n\r\nsecret_data";
        byte[] raw = buildSyntheticIpv4TcpPacket(sensitivePayload);

        PacketRecord record = PacketRecord.builder()
                .id(201)
                .sessionId("test-session")
                .timestamp(Instant.now())
                .sourceMac("00:AA:BB:CC:DD:EE")
                .destMac("00:11:22:33:44:55")
                .sourceIp("10.0.0.1")
                .destIp("10.0.0.2")
                .sourcePort(54321)
                .destPort(80)
                .protocol(Protocol.HTTP)
                .linkType(1)
                .payloadOffset(54)
                .payloadLength(sensitivePayload.length())
                .rawBytes(raw)
                .summary("HTTP POST")
                .build();

        List<RawPacket> sanitizedList = ExportSanitizer.sanitizePackets(List.of(record), ExportSanitizer.ExportProfile.HEADERS_ONLY);
        assertThat(sanitizedList).hasSize(1);
        RawPacket sanitized = sanitizedList.get(0);
        byte[] data = sanitized.getData();

        // Length must be exactly 54 bytes (14 Ethernet + 20 IP + 20 TCP, 0 payload!)
        assertThat(data.length).isEqualTo(54);

        // IPv4 total length field must be 40 bytes (20 IP + 20 TCP)
        int ipTotalLen = ((data[14 + 2] & 0xFF) << 8) | (data[14 + 3] & 0xFF);
        assertThat(ipTotalLen).isEqualTo(40);

        // Checksums must be valid
        assertThat(verifyInternetChecksum(data, 14, 20)).isZero();
        assertThat(verifyTcpChecksumIpv4(data, 14, 34, 20)).isZero();

        // No sensitive payload data present
        String text = new String(data, StandardCharsets.ISO_8859_1);
        assertThat(text).doesNotContain("confidential_jwt_token");
        assertThat(text).doesNotContain("secret_data");
    }

    @Test
    void testAnonymizedHeadersOnlyProfilePseudonymizesAddressesConsistently() throws IOException {
        byte[] raw1 = buildSyntheticIpv4TcpPacket("Packet 1 data");
        byte[] raw2 = buildSyntheticIpv4TcpPacket("Packet 2 data");

        PacketRecord rec1 = PacketRecord.builder()
                .id(301)
                .sessionId("test-session")
                .timestamp(Instant.now())
                .sourceMac("00:AA:BB:CC:DD:EE")
                .destMac("00:11:22:33:44:55")
                .sourceIp("192.168.1.100")
                .destIp("192.168.1.1")
                .sourcePort(50000)
                .destPort(80)
                .protocol(Protocol.HTTP)
                .linkType(1)
                .payloadOffset(54)
                .payloadLength(13)
                .rawBytes(raw1)
                .summary("HTTP 1")
                .build();

        PacketRecord rec2 = PacketRecord.builder()
                .id(302)
                .sessionId("test-session")
                .timestamp(Instant.now().plusMillis(10))
                .sourceMac("00:AA:BB:CC:DD:EE")
                .destMac("00:11:22:33:44:55")
                .sourceIp("192.168.1.100")
                .destIp("192.168.1.1")
                .sourcePort(50000)
                .destPort(80)
                .protocol(Protocol.HTTP)
                .linkType(1)
                .payloadOffset(54)
                .payloadLength(13)
                .rawBytes(raw2)
                .summary("HTTP 2")
                .build();

        List<RawPacket> anonList = ExportSanitizer.sanitizePackets(List.of(rec1, rec2), ExportSanitizer.ExportProfile.ANONYMIZED_HEADERS_ONLY);
        assertThat(anonList).hasSize(2);

        byte[] pkt1 = anonList.get(0).getData();
        byte[] pkt2 = anonList.get(1).getData();

        // Verify payload stripped
        assertThat(pkt1.length).isEqualTo(54);
        assertThat(pkt2.length).isEqualTo(54);

        // Verify original IPs are NOT present
        // 192.168.1.100 is byte[] { (byte)192, (byte)168, 1, 100 }
        assertThat(pkt1[26]).isEqualTo((byte) 10); // Source pseudonym begins with 10.0.x.x
        assertThat(pkt1[30]).isEqualTo((byte) 10); // Dest pseudonym begins with 10.0.x.x

        // Verify consistency across packets: same host gets identical synthetic IP and MAC in pkt1 and pkt2!
        assertThat(pkt1[26]).isEqualTo(pkt2[26]);
        assertThat(pkt1[27]).isEqualTo(pkt2[27]);
        assertThat(pkt1[28]).isEqualTo(pkt2[28]);
        assertThat(pkt1[29]).isEqualTo(pkt2[29]);

        assertThat(pkt1[0]).isEqualTo(pkt2[0]); // MAC consistency
        assertThat(pkt1[6]).isEqualTo(pkt2[6]);

        // Checksums must be valid on the anonymized frames
        assertThat(verifyInternetChecksum(pkt1, 14, 20)).isZero();
        assertThat(verifyTcpChecksumIpv4(pkt1, 14, 34, 20)).isZero();
        assertThat(verifyInternetChecksum(pkt2, 14, 20)).isZero();
        assertThat(verifyTcpChecksumIpv4(pkt2, 14, 34, 20)).isZero();
    }

    @Test
    void testExportManifestGeneration() {
        ExportManifest manifest = new ExportManifest(
                "exp-123", "sess-456", "Headers-Only",
                Instant.now(), 50, 50, 10000L, 2700L,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                List.of("Stripped transport payloads", "Recalculated TCP/UDP checksums")
        );

        String json = manifest.toJson();
        assertThat(json).contains("\"exportId\": \"exp-123\"");
        assertThat(json).contains("\"profile\": \"Headers-Only\"");
        assertThat(json).contains("\"sha256Checksum\": \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\"");
        assertThat(json).contains("Stripped transport payloads");
    }
}
