package com.netguard.parser;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

class DnsMessageParserTest {

    @Test
    void testStandardDnsQueryParsing() throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);

        dos.writeShort(0xABCD); // TxId
        dos.writeShort(0x0100); // Standard Query (QR=0, Opcode=0)
        dos.writeShort(1);      // QDCount
        dos.writeShort(0);      // ANCount
        dos.writeShort(0);      // NSCount
        dos.writeShort(0);      // ARCount

        // QNAME: "api.github.com"
        dos.writeByte(3); dos.write("api".getBytes(StandardCharsets.US_ASCII));
        dos.writeByte(6); dos.write("github".getBytes(StandardCharsets.US_ASCII));
        dos.writeByte(3); dos.write("com".getBytes(StandardCharsets.US_ASCII));
        dos.writeByte(0); // Root label

        dos.writeShort(1); // QTYPE A
        dos.writeShort(1); // QCLASS IN

        byte[] payload = baos.toByteArray();
        DnsMessageParser.DnsMessageInfo dns = DnsMessageParser.parse(payload, false);

        assertThat(dns).isNotNull();
        assertThat(dns.getTransactionId()).isEqualTo(0xABCD);
        assertThat(dns.isQuery()).isTrue();
        assertThat(dns.isResponse()).isFalse();
        assertThat(dns.getQuestions()).hasSize(1);

        DnsMessageParser.DnsQuestion q = dns.getQuestions().get(0);
        assertThat(q.getName()).isEqualTo("api.github.com");
        assertThat(q.getQtype()).isEqualTo(1);
        assertThat(q.getQtypeName()).isEqualTo("A");
        assertThat(q.getLabels()).containsExactly("api", "github", "com");
    }

    @Test
    void testDnsCompressionPointerLoopSafelyDetectedAndTerminated() throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);

        dos.writeShort(0x1122);
        dos.writeShort(0x0100);
        dos.writeShort(1);
        dos.writeShort(0);
        dos.writeShort(0);
        dos.writeShort(0);

        // At offset 12, write a pointer pointing to itself: 0xC00C
        dos.writeByte(0xC0);
        dos.writeByte(0x0C);

        dos.writeShort(1);
        dos.writeShort(1);

        byte[] craftedLoop = baos.toByteArray();

        // Must terminate safely and return question list without infinite loop
        DnsMessageParser.DnsMessageInfo dns = DnsMessageParser.parse(craftedLoop, false);
        assertThat(dns).isNotNull();
        assertThat(dns.getQuestions()).isEmpty(); // Malformed pointer loop was aborted safely
    }

    @Test
    void testPointerToHeaderOffsetRejected() throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);

        dos.writeShort(0x1122);
        dos.writeShort(0x0100);
        dos.writeShort(1);
        dos.writeShort(0);
        dos.writeShort(0);
        dos.writeShort(0);

        // At offset 12, write a pointer pointing into the 12-byte header: 0xC004
        dos.writeByte(0xC0);
        dos.writeByte(0x04);
        dos.writeShort(1);
        dos.writeShort(1);

        DnsMessageParser.DnsMessageInfo dns = DnsMessageParser.parse(baos.toByteArray(), false);
        assertThat(dns).isNotNull();
        assertThat(dns.getQuestions()).isEmpty();
    }

    @Test
    void testLabelLengthExceeding63OctetsProtocolLimitRejected() throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);

        dos.writeShort(0x2233);
        dos.writeShort(0x0100);
        dos.writeShort(1);
        dos.writeShort(0);
        dos.writeShort(0);
        dos.writeShort(0);

        // Write label length 64 (exceeds RFC 1035 max 63)
        dos.writeByte(64);
        for (int i = 0; i < 64; i++) dos.writeByte('a');
        dos.writeByte(0);
        dos.writeShort(1);
        dos.writeShort(1);

        DnsMessageParser.DnsMessageInfo dns = DnsMessageParser.parse(baos.toByteArray(), false);
        assertThat(dns).isNotNull();
        assertThat(dns.getQuestions()).isEmpty(); // RFC 1035 label violation was rejected
    }

    @Test
    void testTruncatedDnsPayloadReturnsNull() {
        byte[] truncated = new byte[] { 0x12, 0x34, 0x01 };
        DnsMessageParser.DnsMessageInfo dns = DnsMessageParser.parse(truncated, false);
        assertThat(dns).isNull();
    }
}
