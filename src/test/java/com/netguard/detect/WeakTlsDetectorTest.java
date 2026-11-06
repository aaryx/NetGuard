package com.netguard.detect;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.model.Severity;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class WeakTlsDetectorTest {

    private WeakTlsDetector detector;

    @BeforeEach
    void setUp() {
        detector = new WeakTlsDetector();
    }

    private PacketRecord buildTlsPacket(byte[] tlsRecord) {
        return PacketRecord.builder()
                .id(301)
                .sessionId("test-session")
                .timestamp(Instant.now())
                .sourceIp("192.168.1.50")
                .destIp("192.168.1.100")
                .sourcePort(443)
                .destPort(54321)
                .protocol(Protocol.TLS)
                .payloadOffset(0)
                .payloadLength(tlsRecord.length)
                .rawBytes(tlsRecord)
                .summary("TLS Handshake")
                .build();
    }

    @Test
    void testDeprecatedTls10ServerHelloTriggersHighAlert() throws IOException {
        // Construct ServerHello selecting TLS 1.0 (0x0301)
        ByteArrayOutputStream shStream = new ByteArrayOutputStream();
        DataOutputStream shDos = new DataOutputStream(shStream);
        shDos.writeShort(0x0301); // legacy_version 0x0301 (TLS 1.0)
        shDos.write(new byte[32]);
        shDos.writeByte(0);
        shDos.writeShort(0x002F); // Cipher
        shDos.writeByte(0);
        shDos.writeShort(0); // No extensions

        byte[] shBytes = shStream.toByteArray();

        ByteArrayOutputStream hsStream = new ByteArrayOutputStream();
        DataOutputStream hsDos = new DataOutputStream(hsStream);
        hsDos.writeByte(2); // ServerHello
        hsDos.writeByte((shBytes.length >> 16) & 0xFF);
        hsDos.writeShort(shBytes.length & 0xFFFF);
        hsDos.write(shBytes);

        byte[] hsBytes = hsStream.toByteArray();

        ByteArrayOutputStream recStream = new ByteArrayOutputStream();
        DataOutputStream recDos = new DataOutputStream(recStream);
        recDos.writeByte(0x16); // Handshake
        recDos.writeShort(0x0301);
        recDos.writeShort(hsBytes.length);
        recDos.write(hsBytes);

        PacketRecord pkt = buildTlsPacket(recStream.toByteArray());
        List<Alert> alerts = detector.analyze(pkt);

        assertThat(alerts).hasSize(1);
        assertThat(alerts.get(0).getSeverity()).isEqualTo(Severity.HIGH);
        assertThat(alerts.get(0).getTitle()).contains("Deprecated TLS Version Negotiated: TLS 1.0");
    }

    @Test
    void testTls13WithLegacy0303MustNotTriggerAlert() throws IOException {
        // RFC 8446 ServerHello: legacy_version = 0x0303, supported_versions = 0x0304
        ByteArrayOutputStream extStream = new ByteArrayOutputStream();
        DataOutputStream extDos = new DataOutputStream(extStream);
        extDos.writeShort(0x002b); // supported_versions extension
        extDos.writeShort(2);
        extDos.writeShort(0x0304); // TLS 1.3 negotiated!

        byte[] extBytes = extStream.toByteArray();

        ByteArrayOutputStream shStream = new ByteArrayOutputStream();
        DataOutputStream shDos = new DataOutputStream(shStream);
        shDos.writeShort(0x0303); // legacy 0x0303
        shDos.write(new byte[32]);
        shDos.writeByte(0);
        shDos.writeShort(0x1301);
        shDos.writeByte(0);
        shDos.writeShort(extBytes.length);
        shDos.write(extBytes);

        byte[] shBytes = shStream.toByteArray();

        ByteArrayOutputStream hsStream = new ByteArrayOutputStream();
        DataOutputStream hsDos = new DataOutputStream(hsStream);
        hsDos.writeByte(2); // ServerHello
        hsDos.writeByte((shBytes.length >> 16) & 0xFF);
        hsDos.writeShort(shBytes.length & 0xFFFF);
        hsDos.write(shBytes);

        byte[] hsBytes = hsStream.toByteArray();

        ByteArrayOutputStream recStream = new ByteArrayOutputStream();
        DataOutputStream recDos = new DataOutputStream(recStream);
        recDos.writeByte(0x16);
        recDos.writeShort(0x0303);
        recDos.writeShort(hsBytes.length);
        recDos.write(hsBytes);

        PacketRecord pkt = buildTlsPacket(recStream.toByteArray());
        List<Alert> alerts = detector.analyze(pkt);

        // CRITICAL CHECK: Must NOT alert! TLS 1.3 is modern and secure!
        assertThat(alerts).isEmpty();
    }
}
