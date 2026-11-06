package com.netguard.detect;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.model.Severity;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class InsecureProtocolDetectorTest {

    private InsecureProtocolDetector detector;

    @BeforeEach
    void setUp() {
        detector = new InsecureProtocolDetector();
    }

    private PacketRecord buildPacket(Protocol proto, String srcIp, String dstIp, int srcPort, int dstPort, byte[] payload) {
        return PacketRecord.builder()
                .id(200)
                .sessionId("test-session")
                .timestamp(Instant.now())
                .sourceIp(srcIp)
                .destIp(dstIp)
                .sourcePort(srcPort)
                .destPort(dstPort)
                .protocol(proto)
                .payloadOffset(0)
                .payloadLength(payload.length)
                .rawBytes(payload)
                .summary("Test " + proto)
                .build();
    }

    private PacketRecord buildPacket(Protocol proto, String srcIp, String dstIp, int srcPort, int dstPort, String payloadText) {
        byte[] payload = payloadText != null ? payloadText.getBytes(StandardCharsets.US_ASCII) : new byte[0];
        return buildPacket(proto, srcIp, dstIp, srcPort, dstPort, payload);
    }

    @Test
    void testTelnetTrafficGeneratesMediumSeverityAlert() {
        PacketRecord pkt = buildPacket(Protocol.TELNET, "192.168.1.10", "192.168.1.20", 50123, 23, "login: ");
        List<Alert> alerts = detector.analyze(pkt);

        assertThat(alerts).hasSize(1);
        assertThat(alerts.get(0).getSeverity()).isEqualTo(Severity.MEDIUM);
        assertThat(alerts.get(0).getTitle()).contains("TELNET");
    }

    @Test
    void testClientRequestAloneDoesNotMarkConnectionAsEncrypted() {
        // Step 1: Client issues STARTTLS command
        PacketRecord startTlsPkt = buildPacket(Protocol.SMTP, "192.168.1.10", "192.168.1.25", 50124, 587, "STARTTLS\r\n");
        detector.analyze(startTlsPkt);

        // Step 2: Next packet before server acceptance
        detector.reset(); // Clear cooldown for different test probe
        PacketRecord subsequentPkt = buildPacket(Protocol.SMTP, "192.168.1.10", "192.168.1.25", 50124, 587, "MAIL FROM:<alice@example.com>\r\n");
        List<Alert> alerts = detector.analyze(subsequentPkt);

        // Crucial test: Client request alone does NOT prevent cleartext alert
        assertThat(alerts).hasSize(1);
    }

    @Test
    void testRejectedStartTlsRemainsPlaintextAndInspectable() {
        // Step 1: Client sends STARTTLS
        detector.analyze(buildPacket(Protocol.SMTP, "192.168.1.10", "192.168.1.25", 50124, 587, "STARTTLS\r\n"));

        // Step 2: Server explicitly REJECTS upgrade (454 TLS not available)
        detector.analyze(buildPacket(Protocol.SMTP, "192.168.1.25", "192.168.1.10", 587, 50124, "454 TLS not available\r\n"));

        // Reset cooldown to verify subsequent cleartext packet triggers detection
        detector.reset();

        // Step 3: Client falls back or proceeds in cleartext
        PacketRecord cleartextPkt = buildPacket(Protocol.SMTP, "192.168.1.10", "192.168.1.25", 50124, 587, "AUTH PLAIN dXNlcg==\r\n");
        List<Alert> alerts = detector.analyze(cleartextPkt);

        // Cleartext remains inspectable!
        assertThat(alerts).hasSize(1);
    }

    @Test
    void testSuccessfulStartTlsAndTlsRecordSuppressesSubsequentInsecureAlerts() {
        // Step 1: Client sends STARTTLS
        detector.analyze(buildPacket(Protocol.SMTP, "192.168.1.10", "192.168.1.25", 50124, 587, "STARTTLS\r\n"));

        // Step 2: Server ACCEPTS upgrade
        detector.analyze(buildPacket(Protocol.SMTP, "192.168.1.25", "192.168.1.10", 587, 50124, "220 2.0.0 Ready to start TLS\r\n"));

        // Step 3: TLS Record framing begins (0x16 0x03 0x03 ...)
        byte[] tlsHandshake = new byte[] { 0x16, 0x03, 0x03, 0x00, 0x20, 0x01 };
        detector.analyze(buildPacket(Protocol.SMTP, "192.168.1.10", "192.168.1.25", 50124, 587, tlsHandshake));

        // Step 4: Subsequent traffic on this stream is fully encrypted
        detector.reset(); // even if cooldown is reset, stream state is TLS_ACTIVE
        // Re-inject the TLS stream state
        detector.analyze(buildPacket(Protocol.SMTP, "192.168.1.10", "192.168.1.25", 50124, 587, "STARTTLS\r\n"));
        detector.analyze(buildPacket(Protocol.SMTP, "192.168.1.25", "192.168.1.10", 587, 50124, "220 Ready\r\n"));
        detector.analyze(buildPacket(Protocol.SMTP, "192.168.1.10", "192.168.1.25", 50124, 587, tlsHandshake));

        List<Alert> alerts = detector.analyze(buildPacket(Protocol.SMTP, "192.168.1.10", "192.168.1.25", 50124, 587, "EncryptedApplicationData"));
        assertThat(alerts).isEmpty();
    }
}
