package com.netguard.parser;

import com.netguard.model.Protocol;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

class ProtocolClassifierTest {

    @Test
    void testArpClassification() {
        Protocol p = ProtocolClassifier.classify(0x0806, null, null, null, null);
        assertThat(p).isEqualTo(Protocol.ARP);
    }

    @Test
    void testIcmpClassification() {
        Protocol p1 = ProtocolClassifier.classify(0x0800, 1, null, null, null);
        assertThat(p1).isEqualTo(Protocol.ICMP);

        Protocol p2 = ProtocolClassifier.classify(0x86DD, 58, null, null, null);
        assertThat(p2).isEqualTo(Protocol.ICMP);
    }

    @Test
    void testDnsPortClassification() {
        Protocol p = ProtocolClassifier.classify(0x0800, 17, 53421, 53, new byte[0]);
        assertThat(p).isEqualTo(Protocol.DNS);
    }

    @Test
    void testHttpMethodsClassification() {
        byte[] getReq = "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        Protocol p = ProtocolClassifier.classify(0x0800, 6, 45123, 80, getReq);
        assertThat(p).isEqualTo(Protocol.HTTP);

        byte[] postReq = "POST /api/login HTTP/1.1\r\nHost: example.com\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        assertThat(ProtocolClassifier.classify(0x0800, 6, 45123, 8080, postReq)).isEqualTo(Protocol.HTTP);

        byte[] httpResp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        assertThat(ProtocolClassifier.classify(0x0800, 6, 80, 45123, httpResp)).isEqualTo(Protocol.HTTP);
    }

    @Test
    void testTlsRecordClassification() {
        // Handshake record (0x16), TLS 1.2 (0x0303), length 40
        byte[] tlsRecord = new byte[] { 0x16, 0x03, 0x03, 0x00, 0x28, 0x01 };
        Protocol p = ProtocolClassifier.classify(0x0800, 6, 52000, 443, tlsRecord);
        assertThat(p).isEqualTo(Protocol.TLS);
    }

    @Test
    void testPort443WithoutTlsRecordIsNotClassifiedAsTls() {
        // Pure TCP handshake (e.g. empty payload on port 443) should be TCP, not verified TLS
        Protocol p = ProtocolClassifier.classify(0x0800, 6, 52000, 443, new byte[0]);
        assertThat(p).isEqualTo(Protocol.TCP);
    }

    @Test
    void testMailAndTerminalProtocols() {
        byte[] ftpPass = "PASS secret123\r\n".getBytes(StandardCharsets.US_ASCII);
        assertThat(ProtocolClassifier.classify(0x0800, 6, 40000, 21, ftpPass)).isEqualTo(Protocol.FTP);

        byte[] smtpHelo = "EHLO mail.example.com\r\n".getBytes(StandardCharsets.US_ASCII);
        assertThat(ProtocolClassifier.classify(0x0800, 6, 40001, 25, smtpHelo)).isEqualTo(Protocol.SMTP);

        byte[] pop3User = "USER bob\r\n".getBytes(StandardCharsets.US_ASCII);
        assertThat(ProtocolClassifier.classify(0x0800, 6, 40002, 110, pop3User)).isEqualTo(Protocol.POP3);

        byte[] imapLogin = "a01 LOGIN user pass\r\n".getBytes(StandardCharsets.US_ASCII);
        assertThat(ProtocolClassifier.classify(0x0800, 6, 40003, 143, imapLogin)).isEqualTo(Protocol.IMAP);
    }
}
