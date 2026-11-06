package com.netguard.parser;

import com.netguard.model.Protocol;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Protocol classification combining payload signatures and port hints.
 *
 * Adheres to defensive guidelines:
 * - Does not classify pure TCP handshake packets (without TLS records) on port 443 as verified TLS.
 * - Prioritizes direct payload evidence over port numbers alone.
 * - Tolerates truncated or partial payloads.
 */
public final class ProtocolClassifier {

    private ProtocolClassifier() {}

    public static Protocol classify(int etherType, Integer ipProto, Integer srcPort, Integer dstPort, byte[] payload) {
        // Link/Network layer protocols
        if (etherType == 0x0806) {
            return Protocol.ARP;
        }

        if (ipProto != null) {
            if (ipProto == 1 || ipProto == 58) {
                return Protocol.ICMP;
            }
        }

        // DNS checks (both UDP and TCP)
        if (isDns(srcPort, dstPort, payload, ipProto != null && ipProto == 6)) {
            return Protocol.DNS;
        }

        // Payload checks
        if (payload != null && payload.length > 0) {
            // Check TLS record header
            if (isTlsRecord(payload)) {
                return Protocol.TLS;
            }

            // Check HTTP payload
            if (isHttp(payload)) {
                return Protocol.HTTP;
            }

            // Mail and Terminal Protocols
            Protocol appProto = classifyTextProtocol(payload, srcPort, dstPort);
            if (appProto != null) {
                return appProto;
            }
        }

        // If no payload or unrecognized payload, check port-based hints or transport protocol
        if (ipProto != null) {
            if (ipProto == 6) { // TCP
                return Protocol.TCP;
            } else if (ipProto == 17) { // UDP
                return Protocol.UDP;
            }
        }

        return Protocol.OTHER;
    }

    private static boolean isDns(Integer srcPort, Integer dstPort, byte[] payload, boolean isTcp) {
        if ((srcPort != null && srcPort == 53) || (dstPort != null && dstPort == 53)) {
            return true;
        }
        if (payload != null && payload.length >= 12) {
            // Check if it parses as valid DNS header
            DnsMessageParser.DnsMessageInfo dns = DnsMessageParser.parse(payload, isTcp);
            return dns != null && dns.getQuestions().size() > 0 && dns.getOpcode() <= 5;
        }
        return false;
    }

    private static boolean isTlsRecord(byte[] payload) {
        if (payload.length < 5) return false;
        int contentType = payload[0] & 0xFF;
        // 20 = ChangeCipherSpec, 21 = Alert, 22 = Handshake, 23 = ApplicationData
        if (contentType < 20 || contentType > 23) {
            return false;
        }
        int major = payload[1] & 0xFF;
        int minor = payload[2] & 0xFF;
        // SSL 3.0 (0x0300) through TLS 1.3 (0x0304) or legacy 0x0301/0x0303
        if (major != 3 || minor > 4) {
            return false;
        }
        int recordLen = ((payload[3] & 0xFF) << 8) | (payload[4] & 0xFF);
        return recordLen >= 0 && recordLen <= 16384 + 2048; // Standard TLS max fragment size + overhead
    }

    private static boolean isHttp(byte[] payload) {
        if (payload.length < 4) return false;
        String prefix = new String(payload, 0, Math.min(payload.length, 16), StandardCharsets.US_ASCII).toUpperCase(Locale.ROOT);
        if (prefix.startsWith("GET ") || prefix.startsWith("POST ") || prefix.startsWith("HEAD ") ||
            prefix.startsWith("PUT ") || prefix.startsWith("DELETE ") || prefix.startsWith("OPTIONS ") ||
            prefix.startsWith("PATCH ") || prefix.startsWith("CONNECT ") || prefix.startsWith("TRACE ")) {
            return true;
        }
        return prefix.startsWith("HTTP/1.0 ") || prefix.startsWith("HTTP/1.1 ") || prefix.startsWith("HTTP/2.0 ");
    }

    private static Protocol classifyTextProtocol(byte[] payload, Integer srcPort, Integer dstPort) {
        // First check standard ports
        if ((srcPort != null && srcPort == 110) || (dstPort != null && dstPort == 110)) {
            return Protocol.POP3;
        }
        if ((srcPort != null && srcPort == 143) || (dstPort != null && dstPort == 143)) {
            return Protocol.IMAP;
        }
        if ((srcPort != null && (srcPort == 25 || srcPort == 587)) || (dstPort != null && (dstPort == 25 || dstPort == 587))) {
            return Protocol.SMTP;
        }
        if ((srcPort != null && srcPort == 21) || (dstPort != null && dstPort == 21)) {
            return Protocol.FTP;
        }
        if ((srcPort != null && srcPort == 23) || (dstPort != null && dstPort == 23)) {
            return Protocol.TELNET;
        }

        // Telnet IAC sequence: 0xFF followed by command byte (0xFB-0xFE)
        if (payload.length >= 2 && (payload[0] & 0xFF) == 0xFF) {
            int cmd = payload[1] & 0xFF;
            if (cmd >= 240 && cmd <= 254) {
                return Protocol.TELNET;
            }
        }

        // Inspect beginning of payload (up to 64 bytes)
        int len = Math.min(payload.length, 64);
        String text = new String(payload, 0, len, StandardCharsets.US_ASCII).toUpperCase(Locale.ROOT);

        // POP3 responses/commands
        if (text.startsWith("+OK ") || text.startsWith("-ERR ") || text.startsWith("STAT\r") ||
            text.startsWith("LIST\r") || text.startsWith("UIDL\r") || text.startsWith("STLS\r")) {
            return Protocol.POP3;
        }

        // IMAP tags/commands
        if (text.startsWith("* OK ") || text.startsWith("* BYE ") || text.contains(" LOGIN ") ||
            text.contains(" SELECT ") || text.contains(" CAPABILITY") || text.contains(" STARTTLS")) {
            return Protocol.IMAP;
        }

        // SMTP commands/responses
        if (text.startsWith("HELO ") || text.startsWith("EHLO ") || text.startsWith("MAIL FROM:") ||
            text.startsWith("RCPT TO:") || text.startsWith("DATA\r") || text.startsWith("STARTTLS") ||
            text.startsWith("250 ") || text.startsWith("354 ")) {
            return Protocol.SMTP;
        }

        // FTP command/response verbs
        if (text.startsWith("USER ") || text.startsWith("PASS ") || text.startsWith("QUIT\r") ||
            text.startsWith("PASV\r") || text.startsWith("PORT ") || text.startsWith("220 ") ||
            text.startsWith("331 ") || text.startsWith("230 ")) {
            return Protocol.FTP;
        }

        return null;
    }
}
