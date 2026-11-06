package com.netguard.util;

import com.netguard.capture.PcapFileService;
import com.netguard.capture.RawPacket;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Deterministic generator for the NetGuard educational & testing PCAP fixture.
 * Generates synthetic packets covering:
 * 1. HTTP Basic Authentication with fake test credentials.
 * 2. HTTP Form login with password fields.
 * 3. FTP USER and PASS cleartext transmission.
 * 4. Deprecated TLS 1.0 ClientHello handshake.
 * 5. Horizontal Port Scan sequence (25 distinct destination ports).
 * 6. ARP binding change (spoofing indicator).
 * 7. High-entropy DNS tunneling anomaly query.
 * 8. Incomplete TCP SYN flood attempt sequence.
 * 9. Standard benign baseline traffic.
 */
public final class SamplePcapGenerator {

    private SamplePcapGenerator() {}

    public static List<RawPacket> generateSamplePackets() {
        List<RawPacket> packets = new ArrayList<>();
        Instant baseTime = Instant.parse("2026-11-05T12:00:00Z");
        long sec = 0;

        // 1. Benign ARP Resolution
        packets.add(new RawPacket(baseTime.plusMillis(sec++ * 50),
                createArp(1, "00:11:22:33:44:55", "192.168.1.1", "00:00:00:00:00:00", "192.168.1.50"),
                60, 1));
        packets.add(new RawPacket(baseTime.plusMillis(sec++ * 50),
                createArp(2, "aa:bb:cc:dd:ee:01", "192.168.1.50", "00:11:22:33:44:55", "192.168.1.1"),
                60, 1));

        // 2. Normal DNS Query (A record for example.com)
        packets.add(new RawPacket(baseTime.plusMillis(sec++ * 50),
                createDnsPacket("192.168.1.50", "192.168.1.1", 54321, 53, 0x1234, "example.com", 1),
                74, 1));

        // 3. HTTP Basic Authentication (Fake Synthetic Credentials)
        // User: admin, Pass: FakePass2026! -> YWRtaW46RmFrZVBhc3MyMDI2IQ==
        String basicReq = "GET /admin/dashboard HTTP/1.1\r\n" +
                "Host: intranet.local\r\n" +
                "Authorization: Basic YWRtaW46RmFrZVBhc3MyMDI2IQ==\r\n" +
                "User-Agent: Mozilla/5.0 NetGuardTest\r\n\r\n";
        packets.add(new RawPacket(baseTime.plusMillis(sec++ * 50),
                createTcpPacket("192.168.1.50", "192.168.1.10", 49152, 80, 1000, 1, 0x18, basicReq.getBytes(StandardCharsets.US_ASCII)),
                basicReq.length() + 54, 1));

        // 4. HTTP Form Submission with Password field
        String formReq = "POST /login HTTP/1.1\r\n" +
                "Host: webapp.local\r\n" +
                "Content-Type: application/x-www-form-urlencoded\r\n" +
                "Content-Length: 48\r\n\r\n" +
                "username=alice&password=SyntheticDummyPassword123&login=1";
        packets.add(new RawPacket(baseTime.plusMillis(sec++ * 50),
                createTcpPacket("192.168.1.50", "192.168.1.11", 49153, 80, 2000, 1, 0x18, formReq.getBytes(StandardCharsets.US_ASCII)),
                formReq.length() + 54, 1));

        // 5. FTP Control Connection: USER and PASS
        String ftpUser = "USER testoperator\r\n";
        packets.add(new RawPacket(baseTime.plusMillis(sec++ * 50),
                createTcpPacket("192.168.1.50", "192.168.1.20", 49154, 21, 3000, 1, 0x18, ftpUser.getBytes(StandardCharsets.US_ASCII)),
                ftpUser.length() + 54, 1));

        String ftpPass = "PASS FakeFtpPassword888\r\n";
        packets.add(new RawPacket(baseTime.plusMillis(sec++ * 50),
                createTcpPacket("192.168.1.50", "192.168.1.20", 49154, 21, 3000 + ftpUser.length(), 1, 0x18, ftpPass.getBytes(StandardCharsets.US_ASCII)),
                ftpPass.length() + 54, 1));

        // 6. Deprecated TLS 1.0 ClientHello
        byte[] tls10Hello = createTlsClientHello(0x0301, "legacy-service.local");
        packets.add(new RawPacket(baseTime.plusMillis(sec++ * 50),
                createTcpPacket("192.168.1.50", "192.168.1.30", 49155, 443, 4000, 1, 0x18, tls10Hello),
                tls10Hello.length + 54, 1));

        // 7. Port Scan: Source 192.168.1.99 scanning 25 ports on target 192.168.1.100
        for (int p = 1000; p <= 1024; p++) {
            packets.add(new RawPacket(baseTime.plusMillis(sec++ * 20),
                    createTcpPacket("192.168.1.99", "192.168.1.100", 50000 + p, p, p * 100L, 0, 0x02, new byte[0]), // SYN flag
                    54, 1));
        }

        // 8. ARP Binding Change (Poisoning alert): IP 192.168.1.1 claimed by a rogue MAC
        packets.add(new RawPacket(baseTime.plusMillis(sec++ * 50),
                createArp(2, "de:ad:be:ef:00:99", "192.168.1.1", "00:11:22:33:44:55", "192.168.1.50"),
                60, 1));

        // 9. DNS Anomaly: High-Entropy Label (Tunneling heuristic)
        // Label with 32 random alphanumeric chars
        String tunnelingDomain = "v9q7z2m8k4p1w3x6j5n8b2c4d7f9g1h3.tunnel.attacker-dns.org";
        packets.add(new RawPacket(baseTime.plusMillis(sec++ * 50),
                createDnsPacket("192.168.1.50", "192.168.1.1", 54322, 53, 0x5678, tunnelingDomain, 16), // TXT query
                tunnelingDomain.length() + 70, 1));

        // 10. SYN Flood simulation sequence: 10 unresolved SYN packets from 192.168.1.88
        for (int i = 1; i <= 12; i++) {
            packets.add(new RawPacket(baseTime.plusMillis(sec++ * 10),
                    createTcpPacket("192.168.1.88", "192.168.1.200", 40000 + i, 80, i * 1000L, 0, 0x02, new byte[0]), // SYN flag
                    54, 1));
        }

        return packets;
    }

    public static void generateFile(File destination) throws IOException {
        List<RawPacket> packets = generateSamplePackets();
        if (destination.getParentFile() != null) {
            destination.getParentFile().mkdirs();
        }
        PcapFileService.writePcap(destination, packets, 1);
    }

    // Packet creation helpers
    private static byte[] createArp(int opcode, String senderMac, String senderIp, String targetMac, String targetIp) {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        try {
            // Ethernet Header (14 bytes)
            dos.write(parseMac(targetMac.equals("00:00:00:00:00:00") ? "ff:ff:ff:ff:ff:ff" : targetMac));
            dos.write(parseMac(senderMac));
            dos.writeShort(0x0806); // EtherType ARP

            // ARP Header (28 bytes)
            dos.writeShort(1); // Hardware Type: Ethernet
            dos.writeShort(0x0800); // Protocol Type: IPv4
            dos.writeByte(6); // HW Size
            dos.writeByte(4); // Proto Size
            dos.writeShort(opcode); // 1 = Request, 2 = Reply
            dos.write(parseMac(senderMac));
            dos.write(parseIpv4(senderIp));
            dos.write(parseMac(targetMac));
            dos.write(parseIpv4(targetIp));

            // Pad to 60 bytes minimum Ethernet frame
            while (baos.size() < 60) {
                dos.writeByte(0);
            }
        } catch (IOException ignored) {}
        return baos.toByteArray();
    }

    private static byte[] createTcpPacket(String srcIp, String dstIp, int srcPort, int dstPort,
                                          long seq, long ack, int flags, byte[] payload) {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        try {
            // Ethernet (14 bytes)
            dos.write(parseMac("00:50:56:c0:00:01"));
            dos.write(parseMac("00:0c:29:ab:cd:ef"));
            dos.writeShort(0x0800); // EtherType IPv4

            int tcpLen = 20 + payload.length;
            int totalIpLen = 20 + tcpLen;

            // IPv4 Header (20 bytes)
            dos.writeByte(0x45); // Version 4, IHL 5
            dos.writeByte(0);    // DSCP
            dos.writeShort(totalIpLen);
            dos.writeShort(0x1234); // ID
            dos.writeShort(0x4000); // DF flag
            dos.writeByte(64);      // TTL
            dos.writeByte(6);       // Protocol TCP
            dos.writeShort(0);      // Header Checksum
            dos.write(parseIpv4(srcIp));
            dos.write(parseIpv4(dstIp));

            // TCP Header (20 bytes)
            dos.writeShort(srcPort);
            dos.writeShort(dstPort);
            dos.writeInt((int) seq);
            dos.writeInt((int) ack);
            dos.writeShort((0x50 << 8) | (flags & 0xFF)); // Data offset 5 (20 bytes) + flags
            dos.writeShort(64240); // Window size
            dos.writeShort(0);     // Checksum
            dos.writeShort(0);     // Urgent pointer

            // TCP Payload
            dos.write(payload);
        } catch (IOException ignored) {}
        return baos.toByteArray();
    }

    private static byte[] createDnsPacket(String srcIp, String dstIp, int srcPort, int dstPort,
                                          int txId, String domain, int qtype) {
        ByteArrayOutputStream dnsBody = new ByteArrayOutputStream();
        DataOutputStream dnsDos = new DataOutputStream(dnsBody);
        try {
            // DNS Header (12 bytes)
            dnsDos.writeShort(txId);
            dnsDos.writeShort(0x0100); // Standard Query, Recursion Desired
            dnsDos.writeShort(1);      // Questions: 1
            dnsDos.writeShort(0);      // Answers: 0
            dnsDos.writeShort(0);      // Authority: 0
            dnsDos.writeShort(0);      // Additional: 0

            // Question: Labels
            String[] labels = domain.split("\\.");
            for (String label : labels) {
                dnsDos.writeByte(label.length());
                dnsDos.write(label.getBytes(StandardCharsets.US_ASCII));
            }
            dnsDos.writeByte(0); // Root label null terminator

            dnsDos.writeShort(qtype); // QTYPE (1 = A, 16 = TXT)
            dnsDos.writeShort(1);     // QCLASS (IN)
        } catch (IOException ignored) {}

        byte[] dnsPayload = dnsBody.toByteArray();

        // Wrap in UDP
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        try {
            // Ethernet
            dos.write(parseMac("00:50:56:c0:00:01"));
            dos.write(parseMac("00:0c:29:ab:cd:ef"));
            dos.writeShort(0x0800); // IPv4

            // IPv4
            int totalIpLen = 20 + 8 + dnsPayload.length;
            dos.writeByte(0x45);
            dos.writeByte(0);
            dos.writeShort(totalIpLen);
            dos.writeShort(0x5678);
            dos.writeShort(0);
            dos.writeByte(64);
            dos.writeByte(17); // UDP
            dos.writeShort(0);
            dos.write(parseIpv4(srcIp));
            dos.write(parseIpv4(dstIp));

            // UDP (8 bytes)
            dos.writeShort(srcPort);
            dos.writeShort(dstPort);
            dos.writeShort(8 + dnsPayload.length);
            dos.writeShort(0); // UDP checksum

            dos.write(dnsPayload);
        } catch (IOException ignored) {}

        return baos.toByteArray();
    }

    private static byte[] createTlsClientHello(int legacyVersion, String sni) {
        ByteArrayOutputStream hsBody = new ByteArrayOutputStream();
        DataOutputStream hsDos = new DataOutputStream(hsBody);
        try {
            hsDos.writeByte(1); // ClientHello
            // 24-bit length placeholder
            ByteArrayOutputStream ch = new ByteArrayOutputStream();
            DataOutputStream chDos = new DataOutputStream(ch);

            chDos.writeShort(legacyVersion); // e.g. 0x0301 (TLS 1.0)
            chDos.write(new byte[32]);       // 32-byte Random
            chDos.writeByte(0);              // Session ID length 0

            // Cipher suites
            chDos.writeShort(4);             // 4 bytes
            chDos.writeShort(0x002F);        // TLS_RSA_WITH_AES_128_CBC_SHA
            chDos.writeShort(0x0035);        // TLS_RSA_WITH_AES_256_CBC_SHA

            // Compression methods
            chDos.writeByte(1);              // 1 byte
            chDos.writeByte(0);              // Null compression

            // Extensions: SNI
            if (sni != null) {
                byte[] sniBytes = sni.getBytes(StandardCharsets.US_ASCII);
                ByteArrayOutputStream extStream = new ByteArrayOutputStream();
                DataOutputStream extDos = new DataOutputStream(extStream);

                extDos.writeShort(0x0000); // Server name extension
                extDos.writeShort(sniBytes.length + 5);
                extDos.writeShort(sniBytes.length + 3);
                extDos.writeByte(0);       // HostName type
                extDos.writeShort(sniBytes.length);
                extDos.write(sniBytes);

                byte[] extData = extStream.toByteArray();
                chDos.writeShort(extData.length);
                chDos.write(extData);
            }

            byte[] chBytes = ch.toByteArray();
            int chLen = chBytes.length;
            hsDos.writeByte((chLen >> 16) & 0xFF);
            hsDos.writeShort(chLen & 0xFFFF);
            hsDos.write(chBytes);
        } catch (IOException ignored) {}

        byte[] hsData = hsBody.toByteArray();

        // Wrap in TLS Record Header (5 bytes)
        ByteArrayOutputStream rec = new ByteArrayOutputStream();
        DataOutputStream recDos = new DataOutputStream(rec);
        try {
            recDos.writeByte(0x16); // Handshake
            recDos.writeShort(legacyVersion);
            recDos.writeShort(hsData.length);
            recDos.write(hsData);
        } catch (IOException ignored) {}

        return rec.toByteArray();
    }

    private static byte[] parseMac(String mac) {
        String[] parts = mac.split("[:-]");
        byte[] b = new byte[6];
        for (int i = 0; i < 6 && i < parts.length; i++) {
            b[i] = (byte) Integer.parseInt(parts[i], 16);
        }
        return b;
    }

    private static byte[] parseIpv4(String ip) {
        String[] parts = ip.split("\\.");
        byte[] b = new byte[4];
        for (int i = 0; i < 4 && i < parts.length; i++) {
            b[i] = (byte) Integer.parseInt(parts[i]);
        }
        return b;
    }

    public static void main(String[] args) throws IOException {
        File resFile = new File("src/main/resources/sample.pcap");
        generateFile(resFile);
        System.out.println("Generated sample.pcap at " + resFile.getAbsolutePath());

        File testResFile = new File("src/test/resources/sample.pcap");
        generateFile(testResFile);
        System.out.println("Generated sample.pcap at " + testResFile.getAbsolutePath());
    }
}
