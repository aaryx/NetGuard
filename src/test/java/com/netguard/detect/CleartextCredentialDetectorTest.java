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

class CleartextCredentialDetectorTest {

    private CleartextCredentialDetector detector;

    @BeforeEach
    void setUp() {
        detector = new CleartextCredentialDetector();
    }

    private PacketRecord buildPacket(Protocol proto, Integer srcPort, Integer dstPort, String payloadText) {
        byte[] payload = payloadText.getBytes(StandardCharsets.ISO_8859_1);
        byte[] raw = new byte[54 + payload.length];
        System.arraycopy(payload, 0, raw, 54, payload.length);

        return PacketRecord.builder()
                .id(101)
                .sessionId("test-session")
                .timestamp(Instant.now())
                .sourceIp("192.168.1.50")
                .destIp("192.168.1.10")
                .sourcePort(srcPort)
                .destPort(dstPort)
                .protocol(proto)
                .payloadOffset(54)
                .payloadLength(payload.length)
                .rawBytes(raw)
                .summary("Test packet")
                .build();
    }

    @Test
    void testHttpBasicAuthGeneratesAlertAndRedactsSecret() {
        String sensitiveSecret = "SuperSecretAdminPassword!";
        String req = "GET /admin HTTP/1.1\r\nHost: intranet\r\nAuthorization: Basic YWRtaW46U3VwZXJTZWNyZXRBZG1pblBhc3N3b3JkIQ==\r\n\r\n";
        PacketRecord pkt = buildPacket(Protocol.HTTP, 51234, 80, req);

        List<Alert> alerts = detector.analyze(pkt);
        assertThat(alerts).hasSize(1);

        Alert alert = alerts.get(0);
        assertThat(alert.getSeverity()).isEqualTo(Severity.HIGH);
        assertThat(alert.getTitle()).contains("HTTP Basic Authentication");

        // CRITICAL PRIVACY GUARANTEE: Neither cleartext nor decoded credentials must appear in alert
        assertThat(alert.getSafeDescription()).doesNotContain(sensitiveSecret);
        assertThat(alert.getExplanation()).doesNotContain(sensitiveSecret);
        assertThat(alert.getRemediation()).doesNotContain(sensitiveSecret);
    }

    @Test
    void testHttpFormPasswordGeneratesAlert() {
        String secret = "MyP@ssw0rd999";
        String form = "POST /login HTTP/1.1\r\nHost: site\r\n\r\nusername=user1&password=" + secret + "&submit=1";
        PacketRecord pkt = buildPacket(Protocol.HTTP, 51235, 80, form);

        List<Alert> alerts = detector.analyze(pkt);
        assertThat(alerts).hasSize(1);
        assertThat(alerts.get(0).getTitle()).contains("Form Password");
        assertThat(alerts.get(0).getSafeDescription()).doesNotContain(secret);
    }

    @Test
    void testJsonPasswordGeneratesAlert() {
        String secret = "ApiSecretKeyXYZ";
        String json = "POST /api/auth HTTP/1.1\r\nHost: api\r\n\r\n{\"user\": \"admin\", \"password\": \"" + secret + "\"}";
        PacketRecord pkt = buildPacket(Protocol.HTTP, 51236, 8080, json);

        List<Alert> alerts = detector.analyze(pkt);
        assertThat(alerts).hasSize(1);
        assertThat(alerts.get(0).getTitle()).contains("JSON Credential");
        assertThat(alerts.get(0).getSafeDescription()).doesNotContain(secret);
    }

    @Test
    void testFtpPasswordGeneratesAlert() {
        String secret = "VerySecretFtpPassword";
        String ftp = "PASS " + secret + "\r\n";
        PacketRecord pkt = buildPacket(Protocol.FTP, 51237, 21, ftp);

        List<Alert> alerts = detector.analyze(pkt);
        assertThat(alerts).hasSize(1);
        assertThat(alerts.get(0).getTitle()).contains("FTP Password");
        assertThat(alerts.get(0).getSafeDescription()).doesNotContain(secret);
    }

    @Test
    void testNormalHttpGetWithoutCredentialsDoesNotAlert() {
        String normalReq = "GET /logo.png HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla\r\n\r\n";
        PacketRecord pkt = buildPacket(Protocol.HTTP, 51238, 80, normalReq);

        List<Alert> alerts = detector.analyze(pkt);
        assertThat(alerts).isEmpty();
    }
}
