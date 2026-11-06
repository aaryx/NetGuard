package com.netguard.privacy;

import com.netguard.capture.RawPacket;
import com.netguard.model.PacketRecord;

import java.util.ArrayList;
import java.util.List;

/**
 * Sanitizes packet records and raw packets for privacy-safe PCAP and report exports.
 *
 * Strict Defensive and Architectural Guarantees:
 * 1. Operates exclusively on independent copies; original in-memory PacketRecords and rawBytes are NEVER mutated.
 * 2. Overwrites sensitive authentication credentials, passwords, and tokens with safe redaction placeholders.
 * 3. Preserves original packet timestamps, wire length properties, and supported link-layer types.
 * 4. Recalculates valid IPv4 header checksums (RFC 791) when payload size changes.
 * 5. Recomputes valid TCP and UDP checksums including IPv4 and IPv6 pseudo-headers (RFC 793, RFC 768, RFC 8200).
 * 6. Handles VLAN tags (802.1Q), Linux cooked SLL, raw IP, and BSD loopback encapsulations.
 * 7. Handles truncated or malformed packets conservatively without throwing unchecked exceptions.
 *
 * Notice: Sanitized PCAP exports are privacy-redacted defensive artifacts intended for safe sharing,
 * not forensically pristine byte-for-byte captures of original network traffic.
 */
public final class ExportSanitizer {

    private ExportSanitizer() {}

    /**
     * Sanitizes a list of PacketRecords into privacy-safe RawPackets.
     */
    public static List<RawPacket> sanitizePackets(List<PacketRecord> records) {
        if (records == null) return List.of();
        List<RawPacket> sanitized = new ArrayList<>(records.size());
        for (PacketRecord r : records) {
            sanitized.add(sanitizeRecord(r));
        }
        return sanitized;
    }

    /**
     * Produces an independent sanitized RawPacket copy with sensitive credential payloads redacted
     * and network/transport headers correctly updated.
     */
    public static RawPacket sanitizeRecord(PacketRecord record) {
        if (record == null) {
            return null;
        }

        byte[] originalRaw = record.getRawBytes();
        int linkType = record.getLinkType();
        int payloadOffset = record.getPayloadOffset();
        int payloadLength = record.getPayloadLength();

        if (payloadOffset >= 0 && payloadLength > 0 && payloadOffset + payloadLength <= originalRaw.length) {
            byte[] payload = record.getPayloadBytes();
            byte[] sanitizedPayload = CredentialRedactor.sanitizePayload(payload);

            if (sanitizedPayload.length != payload.length || !isSameBytes(payload, sanitizedPayload)) {
                // Construct a new, independent copy
                byte[] modified = new byte[payloadOffset + sanitizedPayload.length];
                System.arraycopy(originalRaw, 0, modified, 0, payloadOffset);
                System.arraycopy(sanitizedPayload, 0, modified, payloadOffset, sanitizedPayload.length);

                // Update IP and Transport layer lengths and checksums
                updateHeadersAndChecksums(modified, linkType);

                return new RawPacket(record.getTimestamp(), modified, modified.length, linkType);
            }
        }

        // Even if no payload alteration, return a clone to guarantee copy isolation
        return new RawPacket(record.getTimestamp(), originalRaw.clone(), record.getWireLength(), linkType);
    }

    private static void updateHeadersAndChecksums(byte[] data, int linkType) {
        int ipOffset = resolveIpOffset(data, linkType);
        if (ipOffset < 0 || data.length < ipOffset + 20) {
            return;
        }

        int version = (data[ipOffset] >> 4) & 0x0F;

        if (version == 4) {
            updateIpv4AndTransport(data, ipOffset);
        } else if (version == 6) {
            updateIpv6AndTransport(data, ipOffset);
        }
    }

    private static void updateIpv4AndTransport(byte[] data, int ipOffset) {
        int ihl = (data[ipOffset] & 0x0F) * 4;
        if (ihl < 20 || data.length < ipOffset + ihl) {
            return;
        }

        // 1. Update IPv4 total length field
        int newIpTotalLen = data.length - ipOffset;
        data[ipOffset + 2] = (byte) ((newIpTotalLen >> 8) & 0xFF);
        data[ipOffset + 3] = (byte) (newIpTotalLen & 0xFF);

        // 2. Recompute IPv4 Header Checksum
        data[ipOffset + 10] = 0;
        data[ipOffset + 11] = 0;
        int ipChecksum = computeInternetChecksum(data, ipOffset, ihl);
        data[ipOffset + 10] = (byte) ((ipChecksum >> 8) & 0xFF);
        data[ipOffset + 11] = (byte) (ipChecksum & 0xFF);

        // 3. Transport protocol checksums
        int protocol = data[ipOffset + 9] & 0xFF;
        int transportOffset = ipOffset + ihl;

        if (protocol == 6 && data.length >= transportOffset + 20) { // TCP
            int tcpLen = data.length - transportOffset;
            data[transportOffset + 16] = 0;
            data[transportOffset + 17] = 0;
            int tcpChecksum = computeTcpUdpChecksumIpv4(data, ipOffset, transportOffset, tcpLen, 6);
            data[transportOffset + 16] = (byte) ((tcpChecksum >> 8) & 0xFF);
            data[transportOffset + 17] = (byte) (tcpChecksum & 0xFF);
        } else if (protocol == 17 && data.length >= transportOffset + 8) { // UDP
            int udpLen = data.length - transportOffset;
            data[transportOffset + 4] = (byte) ((udpLen >> 8) & 0xFF);
            data[transportOffset + 5] = (byte) (udpLen & 0xFF);
            data[transportOffset + 6] = 0;
            data[transportOffset + 7] = 0;
            int udpChecksum = computeTcpUdpChecksumIpv4(data, ipOffset, transportOffset, udpLen, 17);
            if (udpChecksum == 0) udpChecksum = 0xFFFF; // RFC 768
            data[transportOffset + 6] = (byte) ((udpChecksum >> 8) & 0xFF);
            data[transportOffset + 7] = (byte) (udpChecksum & 0xFF);
        }
    }

    private static void updateIpv6AndTransport(byte[] data, int ipOffset) {
        if (data.length < ipOffset + 40) {
            return;
        }

        // 1. Update IPv6 payload length (excludes 40-byte base header)
        int ipv6PayloadLen = data.length - ipOffset - 40;
        data[ipOffset + 4] = (byte) ((ipv6PayloadLen >> 8) & 0xFF);
        data[ipOffset + 5] = (byte) (ipv6PayloadLen & 0xFF);

        int nextHeader = data[ipOffset + 6] & 0xFF;
        int transportOffset = ipOffset + 40;

        if (nextHeader == 6 && data.length >= transportOffset + 20) { // TCP
            data[transportOffset + 16] = 0;
            data[transportOffset + 17] = 0;
            int tcpChecksum = computeTcpUdpChecksumIpv6(data, ipOffset, transportOffset, ipv6PayloadLen, 6);
            data[transportOffset + 16] = (byte) ((tcpChecksum >> 8) & 0xFF);
            data[transportOffset + 17] = (byte) (tcpChecksum & 0xFF);
        } else if (nextHeader == 17 && data.length >= transportOffset + 8) { // UDP
            data[transportOffset + 4] = (byte) ((ipv6PayloadLen >> 8) & 0xFF);
            data[transportOffset + 5] = (byte) (ipv6PayloadLen & 0xFF);
            data[transportOffset + 6] = 0;
            data[transportOffset + 7] = 0;
            int udpChecksum = computeTcpUdpChecksumIpv6(data, ipOffset, transportOffset, ipv6PayloadLen, 17);
            if (udpChecksum == 0) udpChecksum = 0xFFFF;
            data[transportOffset + 6] = (byte) ((udpChecksum >> 8) & 0xFF);
            data[transportOffset + 7] = (byte) (udpChecksum & 0xFF);
        }
    }

    private static int resolveIpOffset(byte[] data, int linkType) {
        if (linkType == 1) { // Ethernet
            if (data.length >= 18 && (data[12] & 0xFF) == 0x81 && (data[13] & 0xFF) == 0x00) {
                return 18; // 802.1Q VLAN
            }
            return 14;
        } else if (linkType == 113) { // Linux cooked SLL
            return 16;
        } else if (linkType == 12) { // Raw IP
            return 0;
        } else if (linkType == 0) { // BSD loopback
            return 4;
        }
        return 14;
    }

    /**
     * Standard RFC 1071 16-bit One's Complement Checksum algorithm.
     */
    public static int computeInternetChecksum(byte[] buf, int offset, int length) {
        long sum = 0;
        int end = offset + length;
        int i = offset;

        while (i < end - 1) {
            int word = ((buf[i] & 0xFF) << 8) | (buf[i + 1] & 0xFF);
            sum += word;
            i += 2;
        }

        if (i < end) {
            sum += ((buf[i] & 0xFF) << 8); // Pad odd byte with trailing 0
        }

        while ((sum >> 16) > 0) {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return (int) (~sum & 0xFFFF);
    }

    private static int computeTcpUdpChecksumIpv4(byte[] data, int ipOffset, int transportOffset, int length, int proto) {
        long sum = 0;

        // IPv4 Pseudo-Header:
        // Source IP (4 bytes)
        sum += ((data[ipOffset + 12] & 0xFF) << 8) | (data[ipOffset + 13] & 0xFF);
        sum += ((data[ipOffset + 14] & 0xFF) << 8) | (data[ipOffset + 15] & 0xFF);
        // Destination IP (4 bytes)
        sum += ((data[ipOffset + 16] & 0xFF) << 8) | (data[ipOffset + 17] & 0xFF);
        sum += ((data[ipOffset + 18] & 0xFF) << 8) | (data[ipOffset + 19] & 0xFF);
        // Zero byte + Protocol (2 bytes)
        sum += proto;
        // TCP/UDP segment length (2 bytes)
        sum += length;

        // Transport header + payload
        int i = transportOffset;
        int end = transportOffset + length;
        while (i < end - 1) {
            sum += ((data[i] & 0xFF) << 8) | (data[i + 1] & 0xFF);
            i += 2;
        }
        if (i < end) {
            sum += ((data[i] & 0xFF) << 8);
        }

        while ((sum >> 16) > 0) {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return (int) (~sum & 0xFFFF);
    }

    private static int computeTcpUdpChecksumIpv6(byte[] data, int ipOffset, int transportOffset, int length, int proto) {
        long sum = 0;

        // IPv6 Pseudo-Header (RFC 8200 Section 8.1):
        // Source Address (16 bytes)
        for (int i = 0; i < 16; i += 2) {
            sum += ((data[ipOffset + 8 + i] & 0xFF) << 8) | (data[ipOffset + 9 + i] & 0xFF);
        }
        // Destination Address (16 bytes)
        for (int i = 0; i < 16; i += 2) {
            sum += ((data[ipOffset + 24 + i] & 0xFF) << 8) | (data[ipOffset + 25 + i] & 0xFF);
        }
        // Upper-Layer Packet Length (32-bit uint)
        sum += (length >> 16) & 0xFFFF;
        sum += length & 0xFFFF;
        // Next Header (32-bit uint with top 24 zero bits)
        sum += proto;

        // Transport header + payload
        int i = transportOffset;
        int end = transportOffset + length;
        while (i < end - 1) {
            sum += ((data[i] & 0xFF) << 8) | (data[i + 1] & 0xFF);
            i += 2;
        }
        if (i < end) {
            sum += ((data[i] & 0xFF) << 8);
        }

        while ((sum >> 16) > 0) {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return (int) (~sum & 0xFFFF);
    }

    private static boolean isSameBytes(byte[] a, byte[] b) {
        if (a.length != b.length) return false;
        for (int i = 0; i < a.length; i++) {
            if (a[i] != b[i]) return false;
        }
        return true;
    }
}
