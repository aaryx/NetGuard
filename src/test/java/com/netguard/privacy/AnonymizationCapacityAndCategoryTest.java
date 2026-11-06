package com.netguard.privacy;

import com.netguard.capture.RawPacket;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Deterministic verification of pseudonymization capacity limits, category handling,
 * fresh randomization, and safe cancellation behavior.
 */
public class AnonymizationCapacityAndCategoryTest {

    @Test
    void testSpecialAddressCategoriesPreserved() {
        ExportSanitizer.AnonymizerContext ctx = new ExportSanitizer.AnonymizerContext(100);

        // 1. IPv4 Unspecified (0.0.0.0) -> must stay 0.0.0.0
        byte[] unspecIp = ctx.getPseudonymIpv4("0.0.0.0");
        assertThat(unspecIp).containsExactly(0, 0, 0, 0);

        // 2. IPv4 Limited Broadcast (255.255.255.255) -> must stay 255.255.255.255
        byte[] bcastIp = ctx.getPseudonymIpv4("255.255.255.255");
        assertThat(bcastIp).containsExactly((byte) 255, (byte) 255, (byte) 255, (byte) 255);

        // 3. IPv4 Multicast (e.g. 224.0.0.251, 239.255.255.250) -> must preserve multicast delivery bytes
        byte[] mcastIp = ctx.getPseudonymIpv4("224.0.0.251");
        assertThat(mcastIp).containsExactly((byte) 224, 0, 0, (byte) 251);

        // 4. MAC Broadcast (ff:ff:ff:ff:ff:ff) -> must stay broadcast
        byte[] bcastMac = ctx.getPseudonymMac("ff:ff:ff:ff:ff:ff");
        assertThat(bcastMac).containsExactly((byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF);

        // 5. MAC Unspecified (00:00:00:00:00:00) -> must stay unspecified
        byte[] unspecMac = ctx.getPseudonymMac("00:00:00:00:00:00");
        assertThat(unspecMac).containsExactly(0, 0, 0, 0, 0, 0);

        // 6. MAC Multicast (e.g. 01:00:5e:00:00:fb) -> must preserve multicast prefix
        byte[] mcastMac = ctx.getPseudonymMac("01:00:5e:00:00:fb");
        assertThat(mcastMac).containsExactly((byte) 0x01, 0, (byte) 0x5e, 0, 0, (byte) 0xfb);

        // 7. IPv6 Unspecified (::) -> must stay 16 zero bytes
        byte[] unspecIpv6 = ctx.getPseudonymIpv6("::");
        assertThat(unspecIpv6).containsExactly(new byte[16]);

        // 8. IPv6 Multicast (ff02::1) -> must preserve multicast
        byte[] mcastIpv6 = ctx.getPseudonymIpv6("ff02::1");
        assertThat(mcastIpv6[0]).isEqualTo((byte) 0xFF);
    }

    @Test
    void testFreshRandomizedMappingsAcrossIndependentExports() {
        String testIp = "192.168.1.100";
        String testMac = "00:11:22:33:44:55";

        ExportSanitizer.AnonymizerContext export1 = new ExportSanitizer.AnonymizerContext(100);
        ExportSanitizer.AnonymizerContext export2 = new ExportSanitizer.AnonymizerContext(100);

        byte[] ip1 = export1.getPseudonymIpv4(testIp);
        byte[] ip2 = export2.getPseudonymIpv4(testIp);

        byte[] mac1 = export1.getPseudonymMac(testMac);
        byte[] mac2 = export2.getPseudonymMac(testMac);

        // Across independent exports, pseudonyms must be freshly randomized to prevent correlation
        assertThat(ip1).isNotEqualTo(ip2);
        assertThat(mac1).isNotEqualTo(mac2);

        // Within export 1, mapping must be 100% consistent
        assertThat(export1.getPseudonymIpv4(testIp)).isEqualTo(ip1);
        assertThat(export1.getPseudonymMac(testMac)).isEqualTo(mac1);

        // Within export 2, mapping must be 100% consistent
        assertThat(export2.getPseudonymIpv4(testIp)).isEqualTo(ip2);
        assertThat(export2.getPseudonymMac(testMac)).isEqualTo(mac2);
    }

    @Test
    void testCapacityLimitExhaustionThrowsExceptionDeterministically() {
        // Small test-configurable capacity of 2 endpoints
        ExportSanitizer.AnonymizerContext smallCtx = new ExportSanitizer.AnonymizerContext(2);

        // Allocate 1st IP
        byte[] p1 = smallCtx.getPseudonymIpv4("10.1.1.1");
        assertThat(p1).isNotNull();

        // Allocate 2nd IP
        byte[] p2 = smallCtx.getPseudonymIpv4("10.1.1.2");
        assertThat(p2).isNotNull();
        assertThat(p1).isNotEqualTo(p2);

        // Querying existing IP should succeed without consuming capacity
        byte[] p1Again = smallCtx.getPseudonymIpv4("10.1.1.1");
        assertThat(p1Again).isEqualTo(p1);

        // Allocating 3rd IP exceeds capacity -> must throw AnonymizationCapacityException without counter wrap
        assertThatThrownBy(() -> smallCtx.getPseudonymIpv4("10.1.1.3"))
                .isInstanceOf(ExportSanitizer.AnonymizationCapacityException.class)
                .hasMessageContaining("capacity limit (2) reached");
    }

    @Test
    void testSafeExportCancellationOnCapacityExhaustion() {
        byte[] dummyBytes = new byte[64];
        dummyBytes[12] = 0x08; dummyBytes[13] = 0x00; // EtherType IPv4
        dummyBytes[14] = 0x45; // IPv4 header

        // 3 distinct endpoints
        PacketRecord r1 = PacketRecord.builder().id(1).sessionId("s").timestamp(Instant.now())
                .linkType(1).rawBytes(dummyBytes).sourceIp("192.168.1.1").destIp("192.168.1.2").protocol(Protocol.TCP).build();
        PacketRecord r2 = PacketRecord.builder().id(2).sessionId("s").timestamp(Instant.now())
                .linkType(1).rawBytes(dummyBytes).sourceIp("192.168.1.3").destIp("192.168.1.4").protocol(Protocol.TCP).build();

        // Max capacity of 2 will be exceeded because there are 4 distinct IPs
        ExportSanitizer.SanitizationResult result = ExportSanitizer.sanitizePacketsDetailed(
                List.of(r1, r2), ExportSanitizer.ExportProfile.ANONYMIZED_HEADERS_ONLY, 2);

        // Export must be cleanly cancelled: 0 packets exported, all skipped, no partial identity leakage
        assertThat(result.getExportedCount()).isEqualTo(0);
        assertThat(result.getSkippedCount()).isEqualTo(2);
        assertThat(result.getSkipReasons()).anyMatch(s -> s.contains("Anonymization aborted: IPv4 pseudonymization capacity limit (2) reached"));
    }

    @Test
    void testUnsupportedLinkTypeAndTruncatedFramesSkippedWithoutLeakage() {
        // Link type 999 is unsupported
        PacketRecord unsupp = PacketRecord.builder().id(1).sessionId("s").timestamp(Instant.now())
                .linkType(999).rawBytes(new byte[]{1, 2, 3, 4}).build();

        // Truncated Ethernet frame (< 14 bytes) with endpoint identities
        PacketRecord truncEth = PacketRecord.builder().id(2).sessionId("s").timestamp(Instant.now())
                .linkType(1).sourceMac("00:11:22:33:44:55").rawBytes(new byte[]{1, 2, 3}).build();

        ExportSanitizer.SanitizationResult result = ExportSanitizer.sanitizePacketsDetailed(
                List.of(unsupp, truncEth), ExportSanitizer.ExportProfile.ANONYMIZED_HEADERS_ONLY);

        assertThat(result.getExportedCount()).isEqualTo(0);
        assertThat(result.getSkippedCount()).isEqualTo(2);
        assertThat(result.getSkipReasons()).anyMatch(s -> s.contains("Unsupported link-type 999"));
        assertThat(result.getSkipReasons()).anyMatch(s -> s.contains("Truncated Ethernet frame"));
    }

    @Test
    void testArpConsistencyWithEthernetAndIp() throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);

        // Ethernet: Dst broadcast FF:FF:FF:FF:FF:FF, Src 00:11:22:33:44:55, EtherType 0x0806 (ARP)
        for (int i = 0; i < 6; i++) dos.writeByte(0xFF);
        dos.write(new byte[]{0x00, 0x11, 0x22, 0x33, 0x44, 0x55});
        dos.writeShort(0x0806);

        // ARP payload (RFC 826)
        dos.writeShort(1); dos.writeShort(0x0800); dos.writeByte(6); dos.writeByte(4); dos.writeShort(1);
        dos.write(new byte[]{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}); // Sender MAC
        dos.write(new byte[]{(byte) 192, (byte) 168, 1, 50});       // Sender IP
        dos.write(new byte[]{0, 0, 0, 0, 0, 0});                    // Target MAC: 00:00:00:00:00:00
        dos.write(new byte[]{(byte) 192, (byte) 168, 1, 1});        // Target IP

        byte[] rawArp = baos.toByteArray();
        PacketRecord arpRecord = PacketRecord.builder()
                .id(1).sessionId("s").timestamp(Instant.now()).linkType(1)
                .sourceMac("00:11:22:33:44:55").destMac("ff:ff:ff:ff:ff:ff")
                .sourceIp("192.168.1.50").destIp("192.168.1.1")
                .protocol(Protocol.ARP).rawBytes(rawArp).build();

        ExportSanitizer.SanitizationResult res = ExportSanitizer.sanitizePacketsDetailed(
                List.of(arpRecord), ExportSanitizer.ExportProfile.ANONYMIZED_HEADERS_ONLY);

        assertThat(res.getExportedCount()).isEqualTo(1);
        RawPacket p = res.getPackets().get(0);

        // Ethernet Dst must remain broadcast FF:FF:FF:FF:FF:FF
        byte[] ethDstMac = Arrays.copyOfRange(p.getData(), 0, 6);
        assertThat(ethDstMac).containsExactly((byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF);

        // ARP Sender MAC must match Ethernet Source MAC
        byte[] ethSrcMac = Arrays.copyOfRange(p.getData(), 6, 12);
        byte[] arpSenderMac = Arrays.copyOfRange(p.getData(), 22, 28);
        assertThat(arpSenderMac).isEqualTo(ethSrcMac);

        // ARP Target MAC (00:00:00:00:00:00) was unspecified in request -> preserved as unspecified
        byte[] arpTargetMac = Arrays.copyOfRange(p.getData(), 32, 38);
        assertThat(arpTargetMac).containsExactly(0, 0, 0, 0, 0, 0);

        // ARP Sender IP and Target IP must be distinct RFC 1918 10.x.y.z addresses
        byte[] arpSenderIp = Arrays.copyOfRange(p.getData(), 28, 32);
        byte[] arpTargetIp = Arrays.copyOfRange(p.getData(), 38, 42);
        assertThat(arpSenderIp[0]).isEqualTo((byte) 10);
        assertThat(arpTargetIp[0]).isEqualTo((byte) 10);
        assertThat(arpSenderIp).isNotEqualTo(arpTargetIp);
    }
}
