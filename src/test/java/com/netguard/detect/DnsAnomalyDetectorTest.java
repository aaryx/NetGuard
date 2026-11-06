package com.netguard.detect;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class DnsAnomalyDetectorTest {

    private PacketRecord buildDnsQueryPacket(String domain, int qtype, Instant time) {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        try {
            dos.writeShort(0x1234);
            dos.writeShort(0x0100); // Standard Query (QR=0)
            dos.writeShort(1);
            dos.writeShort(0);
            dos.writeShort(0);
            dos.writeShort(0);

            for (String label : domain.split("\\.")) {
                dos.writeByte(label.length());
                dos.write(label.getBytes(StandardCharsets.US_ASCII));
            }
            dos.writeByte(0);
            dos.writeShort(qtype);
            dos.writeShort(1);
        } catch (IOException ignored) {}

        byte[] payload = baos.toByteArray();
        return PacketRecord.builder()
                .id(700)
                .sessionId("test-session")
                .timestamp(time)
                .sourceIp("192.168.1.55")
                .destIp("8.8.8.8")
                .sourcePort(54321)
                .destPort(53)
                .protocol(Protocol.DNS)
                .payloadOffset(0)
                .payloadLength(payload.length)
                .rawBytes(payload)
                .summary("DNS query " + domain)
                .build();
    }

    @Test
    void testShannonEntropyCalculation() {
        // Uniform string "abcdefgh" has high entropy
        double entropyHigh = DnsAnomalyDetector.calculateShannonEntropy("v9q7z2m8k4p1w3x6j5n8b2c4d7f9g1h3");
        assertThat(entropyHigh).isGreaterThanOrEqualTo(4.0);

        // Low entropy string with repeated character
        double entropyLow = DnsAnomalyDetector.calculateShannonEntropy("aaaaaaaaaaaaaaaa");
        assertThat(entropyLow).isZero();
    }

    @Test
    void testHighEntropyTunnelingLabelGeneratesAlert() {
        DnsAnomalyDetector detector = new DnsAnomalyDetector(50, 120, 4.0, 15, 30, 10_000);
        // 32-char high-entropy label
        String suspiciousDomain = "v9q7z2m8k4p1w3x6j5n8b2c4d7f9g1h3.tunnel.evil.com";
        PacketRecord pkt = buildDnsQueryPacket(suspiciousDomain, 1, Instant.now());

        List<Alert> alerts = detector.analyze(pkt);
        assertThat(alerts).isNotEmpty();
        assertThat(alerts.get(0).getTitle()).contains("High-Entropy DNS Label");
    }

    @Test
    void testShortHighEntropyLabelDoesNotTriggerAlertDueToMinimumSampleLength() {
        // Short labels (e.g. 8 chars) might have high Shannon score mathematically but should not trigger tunneling alerts
        DnsAnomalyDetector detector = new DnsAnomalyDetector(50, 120, 4.0, 15, 30, 10_000);
        String shortDomain = "q7z2m8k4.example.com";
        PacketRecord pkt = buildDnsQueryPacket(shortDomain, 1, Instant.now());

        List<Alert> alerts = detector.analyze(pkt);
        assertThat(alerts).isEmpty();
    }

    @Test
    void testExcessiveTxtQueryRateGeneratesAlert() {
        // Threshold: 5 TXT queries within 10 seconds
        DnsAnomalyDetector detector = new DnsAnomalyDetector(50, 120, 4.0, 15, 5, 10_000);
        Instant now = Instant.now();

        List<Alert> allAlerts = new ArrayList<>();
        for (int i = 0; i < 6; i++) {
            PacketRecord pkt = buildDnsQueryPacket("txt-test-" + i + ".example.com", 16, now.plusSeconds(i));
            var res = detector.analyze(pkt);
            if (!res.isEmpty()) allAlerts.addAll(res);
        }

        assertThat(allAlerts).isNotEmpty();
        assertThat(allAlerts.get(0).getTitle()).contains("Excessive DNS TXT Query Volume");
    }
}
