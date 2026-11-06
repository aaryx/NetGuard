package com.netguard.parser;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

class TlsHelloParserTest {

    @Test
    void testTls13ServerHelloWithLegacy0303CorrectlyIdentifiedAsTls13() throws IOException {
        // RFC 8446: ServerHello sets legacy_version to 0x0303, but includes
        // extension 0x002b (supported_versions) with 0x0304.
        ByteArrayOutputStream extStream = new ByteArrayOutputStream();
        DataOutputStream extDos = new DataOutputStream(extStream);
        extDos.writeShort(0x002b); // supported_versions extension
        extDos.writeShort(2);      // length 2
        extDos.writeShort(0x0304); // TLS 1.3!

        byte[] extBytes = extStream.toByteArray();

        ByteArrayOutputStream shStream = new ByteArrayOutputStream();
        DataOutputStream shDos = new DataOutputStream(shStream);
        shDos.writeShort(0x0303); // legacy_version 0x0303 (TLS 1.2)
        shDos.write(new byte[32]); // Random
        shDos.writeByte(0); // Session ID len
        shDos.writeShort(0x1301); // Cipher Suite TLS_AES_128_GCM_SHA256
        shDos.writeByte(0); // Compression method
        shDos.writeShort(extBytes.length); // Extensions length
        shDos.write(extBytes);

        byte[] shBytes = shStream.toByteArray();

        // Wrap in Handshake (Type 2 = ServerHello)
        ByteArrayOutputStream hsStream = new ByteArrayOutputStream();
        DataOutputStream hsDos = new DataOutputStream(hsStream);
        hsDos.writeByte(2); // ServerHello
        hsDos.writeByte((shBytes.length >> 16) & 0xFF);
        hsDos.writeShort(shBytes.length & 0xFFFF);
        hsDos.write(shBytes);

        byte[] hsBytes = hsStream.toByteArray();

        // Wrap in TLS Record (0x16 Handshake, version 0x0303)
        ByteArrayOutputStream recStream = new ByteArrayOutputStream();
        DataOutputStream recDos = new DataOutputStream(recStream);
        recDos.writeByte(0x16); // Handshake
        recDos.writeShort(0x0303); // Record version
        recDos.writeShort(hsBytes.length);
        recDos.write(hsBytes);

        byte[] rawTls = recStream.toByteArray();

        TlsHelloParser.TlsHelloInfo info = TlsHelloParser.parse(rawTls);
        assertThat(info).isNotNull();
        assertThat(info.isServerHello()).isTrue();
        assertThat(info.getLegacyVersion()).isEqualTo(0x0303);
        // CRITICAL: The negotiated version MUST be 0x0304 (TLS 1.3), NOT 0x0303!
        assertThat(info.getNegotiatedVersion()).isEqualTo(0x0304);
        assertThat(info.getEffectiveVersionName()).isEqualTo("TLS 1.3");
        assertThat(info.isSplitOrTruncated()).isFalse();
    }

    @Test
    void testClientHelloWithSniHostname() throws IOException {
        String sni = "secure.company.org";
        byte[] sniBytes = sni.getBytes(StandardCharsets.US_ASCII);

        ByteArrayOutputStream extStream = new ByteArrayOutputStream();
        DataOutputStream extDos = new DataOutputStream(extStream);
        extDos.writeShort(0x0000); // SNI
        extDos.writeShort(sniBytes.length + 5);
        extDos.writeShort(sniBytes.length + 3);
        extDos.writeByte(0); // HostName type
        extDos.writeShort(sniBytes.length);
        extDos.write(sniBytes);

        byte[] extBytes = extStream.toByteArray();

        ByteArrayOutputStream chStream = new ByteArrayOutputStream();
        DataOutputStream chDos = new DataOutputStream(chStream);
        chDos.writeShort(0x0303); // TLS 1.2 legacy
        chDos.write(new byte[32]); // Random
        chDos.writeByte(0); // Session ID
        chDos.writeShort(2); // Ciphers len
        chDos.writeShort(0x002F); // Cipher
        chDos.writeByte(1); // Comp len
        chDos.writeByte(0); // Comp null
        chDos.writeShort(extBytes.length);
        chDos.write(extBytes);

        byte[] chBytes = chStream.toByteArray();

        ByteArrayOutputStream hsStream = new ByteArrayOutputStream();
        DataOutputStream hsDos = new DataOutputStream(hsStream);
        hsDos.writeByte(1); // ClientHello
        hsDos.writeByte((chBytes.length >> 16) & 0xFF);
        hsDos.writeShort(chBytes.length & 0xFFFF);
        hsDos.write(chBytes);

        byte[] hsBytes = hsStream.toByteArray();

        ByteArrayOutputStream recStream = new ByteArrayOutputStream();
        DataOutputStream recDos = new DataOutputStream(recStream);
        recDos.writeByte(0x16);
        recDos.writeShort(0x0301); // Record version 0x0301
        recDos.writeShort(hsBytes.length);
        recDos.write(hsBytes);

        TlsHelloParser.TlsHelloInfo info = TlsHelloParser.parse(recStream.toByteArray());
        assertThat(info).isNotNull();
        assertThat(info.isClientHello()).isTrue();
        assertThat(info.getSniHostname()).isEqualTo("secure.company.org");
    }

    @Test
    void testExcessiveSniLengthRejected() throws IOException {
        // SNI hostname with 300 octets (> 255 RFC 6066 limit)
        byte[] bigSni = new byte[300];
        for (int i = 0; i < 300; i++) bigSni[i] = 'a';

        ByteArrayOutputStream extStream = new ByteArrayOutputStream();
        DataOutputStream extDos = new DataOutputStream(extStream);
        extDos.writeShort(0x0000); // SNI
        extDos.writeShort(bigSni.length + 5);
        extDos.writeShort(bigSni.length + 3);
        extDos.writeByte(0); // HostName type
        extDos.writeShort(bigSni.length);
        extDos.write(bigSni);

        byte[] extBytes = extStream.toByteArray();

        ByteArrayOutputStream chStream = new ByteArrayOutputStream();
        DataOutputStream chDos = new DataOutputStream(chStream);
        chDos.writeShort(0x0303);
        chDos.write(new byte[32]);
        chDos.writeByte(0);
        chDos.writeShort(2);
        chDos.writeShort(0x002F);
        chDos.writeByte(1);
        chDos.writeByte(0);
        chDos.writeShort(extBytes.length);
        chDos.write(extBytes);

        byte[] chBytes = chStream.toByteArray();

        ByteArrayOutputStream hsStream = new ByteArrayOutputStream();
        DataOutputStream hsDos = new DataOutputStream(hsStream);
        hsDos.writeByte(1);
        hsDos.writeByte((chBytes.length >> 16) & 0xFF);
        hsDos.writeShort(chBytes.length & 0xFFFF);
        hsDos.write(chBytes);

        byte[] hsBytes = hsStream.toByteArray();

        ByteArrayOutputStream recStream = new ByteArrayOutputStream();
        DataOutputStream recDos = new DataOutputStream(recStream);
        recDos.writeByte(0x16);
        recDos.writeShort(0x0301);
        recDos.writeShort(hsBytes.length);
        recDos.write(hsBytes);

        TlsHelloParser.TlsHelloInfo info = TlsHelloParser.parse(recStream.toByteArray());
        assertThat(info).isNotNull();
        // Sni must be null because length exceeded 255-octet RFC 6066 cap
        assertThat(info.getSniHostname()).isNull();
    }

    @Test
    void testSplitHandshakeMessageFlagged() throws IOException {
        // Handshake header declares length 500, but payload buffer only has 50 bytes
        ByteArrayOutputStream recStream = new ByteArrayOutputStream();
        DataOutputStream recDos = new DataOutputStream(recStream);
        recDos.writeByte(0x16); // Handshake
        recDos.writeShort(0x0303);
        recDos.writeShort(500); // Declared record length 500
        recDos.writeByte(1);    // ClientHello
        recDos.writeByte(0);
        recDos.writeShort(500); // Handshake length 500
        recDos.writeShort(0x0303);
        recDos.write(new byte[32]); // Random
        recDos.writeByte(0);    // Session ID len 0

        byte[] partialPayload = recStream.toByteArray();
        TlsHelloParser.TlsHelloInfo info = TlsHelloParser.parse(partialPayload);

        assertThat(info).isNotNull();
        assertThat(info.isSplitOrTruncated()).isTrue();
    }

    @Test
    void testTruncatedPayloadReturnsNullWithoutCrashing() {
        byte[] truncated = new byte[] { 0x16, 0x03, 0x01, 0x00, 0x20, 0x01 };
        TlsHelloParser.TlsHelloInfo info = TlsHelloParser.parse(truncated);
        assertThat(info).isNull();
    }

    @Test
    void testClientHelloWithAlpnAndCipherSuites() throws IOException {
        ByteArrayOutputStream extStream = new ByteArrayOutputStream();
        DataOutputStream extDos = new DataOutputStream(extStream);

        // ALPN extension (0x0010): "h2" (2 bytes), "http/1.1" (8 bytes)
        extDos.writeShort(0x0010);
        byte[] h2 = "h2".getBytes(StandardCharsets.US_ASCII);
        byte[] http11 = "http/1.1".getBytes(StandardCharsets.US_ASCII);
        int alpnDataLen = 2 + 1 + h2.length + 1 + http11.length;
        extDos.writeShort(alpnDataLen);
        extDos.writeShort(1 + h2.length + 1 + http11.length);
        extDos.writeByte(h2.length);
        extDos.write(h2);
        extDos.writeByte(http11.length);
        extDos.write(http11);

        byte[] extBytes = extStream.toByteArray();

        ByteArrayOutputStream chStream = new ByteArrayOutputStream();
        DataOutputStream chDos = new DataOutputStream(chStream);
        chDos.writeShort(0x0303);
        chDos.write(new byte[32]);
        chDos.writeByte(0); // session id len

        // 2 Cipher suites: TLS_AES_128_GCM_SHA256 (0x1301) and TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xC02F)
        chDos.writeShort(4);
        chDos.writeShort(0x1301);
        chDos.writeShort(0xC02F);

        chDos.writeByte(1); // comp len
        chDos.writeByte(0); // comp null
        chDos.writeShort(extBytes.length);
        chDos.write(extBytes);

        byte[] chBytes = chStream.toByteArray();

        ByteArrayOutputStream hsStream = new ByteArrayOutputStream();
        DataOutputStream hsDos = new DataOutputStream(hsStream);
        hsDos.writeByte(1);
        hsDos.writeByte((chBytes.length >> 16) & 0xFF);
        hsDos.writeShort(chBytes.length & 0xFFFF);
        hsDos.write(chBytes);

        byte[] hsBytes = hsStream.toByteArray();

        ByteArrayOutputStream recStream = new ByteArrayOutputStream();
        DataOutputStream recDos = new DataOutputStream(recStream);
        recDos.writeByte(0x16);
        recDos.writeShort(0x0301);
        recDos.writeShort(hsBytes.length);
        recDos.write(hsBytes);

        TlsHelloParser.TlsHelloInfo info = TlsHelloParser.parse(recStream.toByteArray());
        assertThat(info).isNotNull();
        assertThat(info.isClientHello()).isTrue();
        assertThat(info.getAlpnProtocols()).containsExactly("h2", "http/1.1");
        assertThat(info.getCipherSuites()).containsExactly("TLS_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
    }
}
