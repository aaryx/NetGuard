package com.netguard.parser;

import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.privacy.CredentialRedactor;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;

/**
 * Defensive packet parser for Ethernet, IPv4, IPv6, ARP, ICMP, TCP, UDP, and application protocols.
 *
 * Guarantees:
 * 1. Safe parsing of truncated and malformed packets without throwing unchecked runtime exceptions.
 * 2. Correctly handles VLAN tags (802.1Q).
 * 3. Does NOT parse non-initial IP fragments as transport headers (RFC 791).
 * 4. Extracts structured layer metadata for the Packet Details view.
 * 5. Builds an immutable PacketRecord with clean, safe summary descriptions.
 */
public final class PacketParser {

    private PacketParser() {}

    public static PacketRecord parse(long packetId, String sessionId, Instant timestamp,
                                     byte[] rawBytes, int wireLength, int linkType) {
        if (rawBytes == null) {
            rawBytes = new byte[0];
        }

        PacketRecord.Builder builder = PacketRecord.builder()
                .id(packetId)
                .sessionId(sessionId)
                .timestamp(timestamp != null ? timestamp : Instant.now())
                .capturedLength(rawBytes.length)
                .wireLength(wireLength > 0 ? wireLength : rawBytes.length)
                .linkType(linkType)
                .rawBytes(rawBytes);

        // Link type 1 = DLT_EN10MB (Standard 10/100/1000 Ethernet)
        // Link type 0 = DLT_NULL / BSD loopback
        // Link type 12 = DLT_RAW (Raw IP)
        // Link type 113 = DLT_LINUX_SLL (Linux "cooked" capture encapsulation)
        if (linkType != 1 && linkType != 113 && linkType != 0 && linkType != 12) {
            builder.linkLayerType("DLT_" + linkType)
                   .protocol(Protocol.OTHER)
                   .summary("Unsupported link-layer type: " + linkType);
            return builder.build();
        }

        builder.linkLayerType(linkType == 1 ? "Ethernet" : "LinkType-" + linkType);

        if (rawBytes.length < 14 && linkType == 1) {
            builder.protocol(Protocol.OTHER)
                   .summary("Truncated packet (" + rawBytes.length + " bytes)");
            return builder.build();
        }

        try {
            int offset = 0;
            int etherType = 0;

            if (linkType == 1) { // Standard Ethernet
                String destMac = formatMac(rawBytes, 0);
                String srcMac = formatMac(rawBytes, 6);
                builder.sourceMac(srcMac).destMac(destMac);

                Map<String, String> ethDetails = new LinkedHashMap<>();
                ethDetails.put("Destination MAC", destMac);
                ethDetails.put("Source MAC", srcMac);

                etherType = ((rawBytes[12] & 0xFF) << 8) | (rawBytes[13] & 0xFF);
                offset = 14;

                // Handle 802.1Q VLAN Tagging
                if (etherType == 0x8100 && rawBytes.length >= 18) {
                    int vlanId = (((rawBytes[14] & 0xFF) << 8) | (rawBytes[15] & 0xFF)) & 0x0FFF;
                    ethDetails.put("VLAN ID", String.valueOf(vlanId));
                    etherType = ((rawBytes[16] & 0xFF) << 8) | (rawBytes[17] & 0xFF);
                    offset = 18;
                }
                ethDetails.put("EtherType", String.format("0x%04X", etherType));
                builder.addLayer("Ethernet II", ethDetails);
            } else if (linkType == 113 && rawBytes.length >= 16) { // Linux cooked SLL
                etherType = ((rawBytes[14] & 0xFF) << 8) | (rawBytes[15] & 0xFF);
                offset = 16;
            } else if (linkType == 12 || linkType == 0) { // Raw IP or loopback
                offset = (linkType == 0) ? 4 : 0;
                if (rawBytes.length > offset) {
                    int ver = (rawBytes[offset] >> 4) & 0x0F;
                    etherType = (ver == 6) ? 0x86DD : 0x0800;
                }
            }

            // Layer 3 parsing
            if (etherType == 0x0806) { // ARP
                parseArp(rawBytes, offset, builder);
            } else if (etherType == 0x0800) { // IPv4
                parseIpv4(rawBytes, offset, builder);
            } else if (etherType == 0x86DD) { // IPv6
                parseIpv6(rawBytes, offset, builder);
            } else {
                builder.protocol(Protocol.OTHER)
                       .summary(String.format("Ethernet frame (Type 0x%04X, len %d)", etherType, rawBytes.length));
            }
        } catch (Exception e) {
            // Malformed packet fallback
            builder.protocol(Protocol.OTHER)
                   .summary("Malformed packet structure: " + e.getMessage());
        }

        return builder.build();
    }

    private static void parseArp(byte[] raw, int offset, PacketRecord.Builder builder) {
        if (raw.length < offset + 28) {
            builder.protocol(Protocol.ARP).summary("Truncated ARP packet");
            return;
        }

        int hwType = ((raw[offset] & 0xFF) << 8) | (raw[offset + 1] & 0xFF);
        int protoType = ((raw[offset + 2] & 0xFF) << 8) | (raw[offset + 3] & 0xFF);
        int hwSize = raw[offset + 4] & 0xFF;
        int protoSize = raw[offset + 5] & 0xFF;
        int opcode = ((raw[offset + 6] & 0xFF) << 8) | (raw[offset + 7] & 0xFF);

        if (hwSize == 6 && protoSize == 4) {
            String senderMac = formatMac(raw, offset + 8);
            String senderIp = formatIpv4(raw, offset + 14);
            String targetMac = formatMac(raw, offset + 18);
            String targetIp = formatIpv4(raw, offset + 24);

            builder.sourceMac(senderMac).sourceIp(senderIp);
            builder.destMac(targetMac).destIp(targetIp);
            builder.protocol(Protocol.ARP);

            Map<String, String> arpDetails = new LinkedHashMap<>();
            arpDetails.put("Hardware Type", String.valueOf(hwType));
            arpDetails.put("Protocol Type", String.format("0x%04X", protoType));
            arpDetails.put("Opcode", opcode == 1 ? "1 (Request)" : (opcode == 2 ? "2 (Reply)" : String.valueOf(opcode)));
            arpDetails.put("Sender MAC", senderMac);
            arpDetails.put("Sender IP", senderIp);
            arpDetails.put("Target MAC", targetMac);
            arpDetails.put("Target IP", targetIp);
            builder.addLayer("Address Resolution Protocol", arpDetails);

            if (opcode == 1) {
                builder.summary(String.format("Who has %s? Tell %s", targetIp, senderIp));
            } else if (opcode == 2) {
                builder.summary(String.format("%s is at %s", senderIp, senderMac));
            } else {
                builder.summary(String.format("ARP opcode %d", opcode));
            }
        } else {
            builder.protocol(Protocol.ARP).summary("ARP packet (non-IPv4 hardware/proto)");
        }
    }

    private static void parseIpv4(byte[] raw, int offset, PacketRecord.Builder builder) {
        if (raw.length < offset + 20) {
            builder.protocol(Protocol.OTHER).summary("Truncated IPv4 header");
            return;
        }

        int versionIhl = raw[offset] & 0xFF;
        int version = (versionIhl >> 4) & 0x0F;
        int ihl = (versionIhl & 0x0F) * 4;
        if (version != 4 || ihl < 20 || raw.length < offset + ihl) {
            builder.protocol(Protocol.OTHER).summary("Invalid IPv4 header length or version");
            return;
        }

        int totalLen = ((raw[offset + 2] & 0xFF) << 8) | (raw[offset + 3] & 0xFF);
        int identification = ((raw[offset + 4] & 0xFF) << 8) | (raw[offset + 5] & 0xFF);
        int flagsAndFrag = ((raw[offset + 6] & 0xFF) << 8) | (raw[offset + 7] & 0xFF);
        int ttl = raw[offset + 8] & 0xFF;
        int protocol = raw[offset + 9] & 0xFF;

        int fragOffset = (flagsAndFrag & 0x1FFF) * 8;
        boolean moreFragments = (flagsAndFrag & 0x2000) != 0;

        String srcIp = formatIpv4(raw, offset + 12);
        String dstIp = formatIpv4(raw, offset + 16);
        builder.sourceIp(srcIp).destIp(dstIp);

        Map<String, String> ipDetails = new LinkedHashMap<>();
        ipDetails.put("Version", "4");
        ipDetails.put("Header Length", ihl + " bytes");
        ipDetails.put("Total Length", totalLen + " bytes");
        ipDetails.put("Identification", String.format("0x%04X (%d)", identification, identification));
        ipDetails.put("TTL", String.valueOf(ttl));
        ipDetails.put("Protocol", String.valueOf(protocol));
        ipDetails.put("Fragment Offset", String.valueOf(fragOffset));
        ipDetails.put("Source IP", srcIp);
        ipDetails.put("Destination IP", dstIp);
        builder.addLayer("IPv4", ipDetails);

        int transportOffset = offset + ihl;

        // CRITICAL: Non-initial IP fragments do not have transport headers!
        if (fragOffset > 0) {
            builder.protocol(Protocol.OTHER)
                   .summary(String.format("IPv4 Fragment [offset=%d, more=%b, id=0x%04X]",
                           fragOffset, moreFragments, identification));
            return;
        }

        parseTransport(raw, transportOffset, protocol, srcIp, dstIp, builder);
    }

    private static void parseIpv6(byte[] raw, int offset, PacketRecord.Builder builder) {
        if (raw.length < offset + 40) {
            builder.protocol(Protocol.OTHER).summary("Truncated IPv6 header");
            return;
        }

        int version = (raw[offset] >> 4) & 0x0F;
        int payloadLen = ((raw[offset + 4] & 0xFF) << 8) | (raw[offset + 5] & 0xFF);
        int nextHeader = raw[offset + 6] & 0xFF;
        int hopLimit = raw[offset + 7] & 0xFF;

        String srcIp = formatIpv6(raw, offset + 8);
        String dstIp = formatIpv6(raw, offset + 24);
        builder.sourceIp(srcIp).destIp(dstIp);

        Map<String, String> ipDetails = new LinkedHashMap<>();
        ipDetails.put("Version", "6");
        ipDetails.put("Payload Length", payloadLen + " bytes");
        ipDetails.put("Next Header", String.valueOf(nextHeader));
        ipDetails.put("Hop Limit", String.valueOf(hopLimit));
        ipDetails.put("Source IP", srcIp);
        ipDetails.put("Destination IP", dstIp);
        builder.addLayer("IPv6", ipDetails);

        int transportOffset = offset + 40;
        parseTransport(raw, transportOffset, nextHeader, srcIp, dstIp, builder);
    }

    private static void parseTransport(byte[] raw, int offset, int ipProto,
                                       String srcIp, String dstIp, PacketRecord.Builder builder) {
        if (ipProto == 6) { // TCP
            parseTcp(raw, offset, srcIp, dstIp, builder);
        } else if (ipProto == 17) { // UDP
            parseUdp(raw, offset, srcIp, dstIp, builder);
        } else if (ipProto == 1 || ipProto == 58) { // ICMP
            parseIcmp(raw, offset, ipProto, builder);
        } else {
            builder.protocol(Protocol.OTHER)
                   .summary(String.format("IP Protocol %d from %s to %s", ipProto, srcIp, dstIp));
        }
    }

    private static void parseTcp(byte[] raw, int offset, String srcIp, String dstIp, PacketRecord.Builder builder) {
        if (raw.length < offset + 20) {
            builder.protocol(Protocol.TCP).summary("Truncated TCP header");
            return;
        }

        int srcPort = ((raw[offset] & 0xFF) << 8) | (raw[offset + 1] & 0xFF);
        int dstPort = ((raw[offset + 2] & 0xFF) << 8) | (raw[offset + 3] & 0xFF);
        long seqNum = Integer.toUnsignedLong(ByteBuffer.wrap(raw, offset + 4, 4).getInt());
        long ackNum = Integer.toUnsignedLong(ByteBuffer.wrap(raw, offset + 8, 4).getInt());

        int dataOffsetFlags = ((raw[offset + 12] & 0xFF) << 8) | (raw[offset + 13] & 0xFF);
        int dataOffset = ((dataOffsetFlags >> 12) & 0x0F) * 4;
        if (dataOffset < 20 || raw.length < offset + dataOffset) {
            dataOffset = 20;
        }

        boolean urg = (dataOffsetFlags & 0x0020) != 0;
        boolean ack = (dataOffsetFlags & 0x0010) != 0;
        boolean psh = (dataOffsetFlags & 0x0008) != 0;
        boolean rst = (dataOffsetFlags & 0x0004) != 0;
        boolean syn = (dataOffsetFlags & 0x0002) != 0;
        boolean fin = (dataOffsetFlags & 0x0001) != 0;

        List<String> flagNames = new ArrayList<>();
        if (syn) flagNames.add("SYN");
        if (ack) flagNames.add("ACK");
        if (fin) flagNames.add("FIN");
        if (rst) flagNames.add("RST");
        if (psh) flagNames.add("PSH");
        if (urg) flagNames.add("URG");
        String flagsStr = "[" + String.join(", ", flagNames) + "]";

        int window = ((raw[offset + 14] & 0xFF) << 8) | (raw[offset + 15] & 0xFF);

        builder.sourcePort(srcPort)
               .destPort(dstPort)
               .tcpSequenceNumber(seqNum)
               .tcpAcknowledgmentNumber(ack ? ackNum : null)
               .tcpFlagsSummary(flagsStr)
               .syn(syn).ack(ack).fin(fin).rst(rst).psh(psh).urg(urg);

        int appOffset = offset + dataOffset;
        int appLen = Math.max(0, raw.length - appOffset);
        builder.payloadOffset(appOffset).payloadLength(appLen);

        byte[] payload = new byte[appLen];
        if (appLen > 0) {
            System.arraycopy(raw, appOffset, payload, 0, appLen);
        }

        Map<String, String> tcpDetails = new LinkedHashMap<>();
        tcpDetails.put("Source Port", String.valueOf(srcPort));
        tcpDetails.put("Destination Port", String.valueOf(dstPort));
        tcpDetails.put("Sequence Number", String.valueOf(seqNum));
        tcpDetails.put("Acknowledgment Number", ack ? String.valueOf(ackNum) : "None");
        tcpDetails.put("Flags", flagsStr);
        tcpDetails.put("Window Size", String.valueOf(window));
        tcpDetails.put("Payload Length", appLen + " bytes");
        builder.addLayer("TCP", tcpDetails);

        // Classify application layer
        Protocol proto = ProtocolClassifier.classify(0x0800, 6, srcPort, dstPort, payload);
        builder.protocol(proto);

        // Application summary & details
        buildApplicationDetails(proto, payload, true, srcPort, dstPort, flagsStr, seqNum, ackNum, appLen, builder);
    }

    private static void parseUdp(byte[] raw, int offset, String srcIp, String dstIp, PacketRecord.Builder builder) {
        if (raw.length < offset + 8) {
            builder.protocol(Protocol.UDP).summary("Truncated UDP header");
            return;
        }

        int srcPort = ((raw[offset] & 0xFF) << 8) | (raw[offset + 1] & 0xFF);
        int dstPort = ((raw[offset + 2] & 0xFF) << 8) | (raw[offset + 3] & 0xFF);
        int length = ((raw[offset + 4] & 0xFF) << 8) | (raw[offset + 5] & 0xFF);

        int appOffset = offset + 8;
        int appLen = Math.max(0, raw.length - appOffset);
        builder.sourcePort(srcPort).destPort(dstPort)
               .payloadOffset(appOffset).payloadLength(appLen);

        byte[] payload = new byte[appLen];
        if (appLen > 0) {
            System.arraycopy(raw, appOffset, payload, 0, appLen);
        }

        Map<String, String> udpDetails = new LinkedHashMap<>();
        udpDetails.put("Source Port", String.valueOf(srcPort));
        udpDetails.put("Destination Port", String.valueOf(dstPort));
        udpDetails.put("Length", length + " bytes");
        udpDetails.put("Payload Length", appLen + " bytes");
        builder.addLayer("UDP", udpDetails);

        Protocol proto = ProtocolClassifier.classify(0x0800, 17, srcPort, dstPort, payload);
        builder.protocol(proto);

        buildApplicationDetails(proto, payload, false, srcPort, dstPort, "", null, null, appLen, builder);
    }

    private static void parseIcmp(byte[] raw, int offset, int ipProto, PacketRecord.Builder builder) {
        builder.protocol(Protocol.ICMP);
        if (raw.length < offset + 4) {
            builder.summary("Truncated ICMP packet");
            return;
        }
        int type = raw[offset] & 0xFF;
        int code = raw[offset + 1] & 0xFF;

        Map<String, String> icmpDetails = new LinkedHashMap<>();
        icmpDetails.put("Type", String.valueOf(type));
        icmpDetails.put("Code", String.valueOf(code));
        builder.addLayer(ipProto == 58 ? "ICMPv6" : "ICMP", icmpDetails);

        String typeDesc = switch (type) {
            case 0 -> "Echo Reply";
            case 3 -> "Destination Unreachable";
            case 8 -> "Echo Request";
            case 11 -> "Time Exceeded";
            case 128 -> "ICMPv6 Echo Request";
            case 129 -> "ICMPv6 Echo Reply";
            default -> "ICMP Type " + type + " Code " + code;
        };
        builder.summary(typeDesc);
    }

    private static void buildApplicationDetails(Protocol proto, byte[] payload, boolean isTcp,
                                                int srcPort, int dstPort, String flagsStr,
                                                Long seqNum, Long ackNum, int payloadLen,
                                                PacketRecord.Builder builder) {
        if (proto == Protocol.DNS && payload.length >= 12) {
            DnsMessageParser.DnsMessageInfo dns = DnsMessageParser.parse(payload, isTcp);
            if (dns != null) {
                Map<String, String> dnsDetails = new LinkedHashMap<>();
                dnsDetails.put("Transaction ID", String.format("0x%04X", dns.getTransactionId()));
                dnsDetails.put("Type", dns.isResponse() ? "Response" : "Query");
                dnsDetails.put("Questions Count", String.valueOf(dns.getQuestions().size()));
                dnsDetails.put("Answers Count", String.valueOf(dns.getAnswerCount()));

                StringBuilder qsb = new StringBuilder();
                for (DnsMessageParser.DnsQuestion q : dns.getQuestions()) {
                    if (qsb.length() > 0) qsb.append("; ");
                    qsb.append(q.getQtypeName()).append(" ").append(q.getName());
                }
                dnsDetails.put("Queries", qsb.toString());
                builder.addLayer("DNS", dnsDetails);

                builder.summary(String.format("Standard query%s 0x%04X %s",
                        dns.isResponse() ? " response" : "", dns.getTransactionId(), qsb));
                return;
            }
        }

        if (proto == Protocol.TLS) {
            TlsHelloParser.TlsHelloInfo tls = TlsHelloParser.parse(payload);
            if (tls != null) {
                Map<String, String> tlsDetails = new LinkedHashMap<>();
                tlsDetails.put("Handshake Type", tls.getHandshakeType().name());
                tlsDetails.put("Record Version", TlsHelloParser.formatTlsVersion(tls.getRecordVersion()));
                tlsDetails.put("Legacy Version", TlsHelloParser.formatTlsVersion(tls.getLegacyVersion()));
                tlsDetails.put("Effective/Negotiated Version", tls.getEffectiveVersionName());
                if (tls.getSniHostname() != null) {
                    tlsDetails.put("Server Name (SNI)", tls.getSniHostname());
                }
                builder.addLayer("TLS Handshake", tlsDetails);

                String sniStr = tls.getSniHostname() != null ? " SNI=" + tls.getSniHostname() : "";
                builder.summary(String.format("%s (%s)%s", tls.getHandshakeType().name(), tls.getEffectiveVersionName(), sniStr));
                return;
            } else {
                builder.summary(String.format("TLS Application Data (%d bytes)", payloadLen));
                return;
            }
        }

        if (proto == Protocol.HTTP && payload.length > 0) {
            String firstLine = getFirstLine(payload);
            String safeFirstLine = CredentialRedactor.redactText(firstLine);
            Map<String, String> httpDetails = new LinkedHashMap<>();
            httpDetails.put("Headline", safeFirstLine);
            builder.addLayer("HTTP", httpDetails);
            builder.summary(safeFirstLine);
            return;
        }

        if (proto == Protocol.FTP || proto == Protocol.TELNET || proto == Protocol.SMTP ||
            proto == Protocol.POP3 || proto == Protocol.IMAP) {
            String firstLine = getFirstLine(payload);
            if (!firstLine.isBlank()) {
                String safeFirstLine = CredentialRedactor.redactText(firstLine);
                builder.summary(proto.getDisplayName() + ": " + safeFirstLine);
                return;
            }
        }

        if (isTcp) {
            builder.summary(String.format("%d -> %d %s Seq=%d Ack=%s Len=%d",
                    srcPort, dstPort, flagsStr, seqNum, ackNum != null ? ackNum : "None", payloadLen));
        } else {
            builder.summary(String.format("%d -> %d Len=%d", srcPort, dstPort, payloadLen));
        }
    }

    private static String getFirstLine(byte[] bytes) {
        if (bytes == null || bytes.length == 0) return "";
        int max = Math.min(bytes.length, 120);
        int end = 0;
        while (end < max && bytes[end] != '\r' && bytes[end] != '\n') {
            end++;
        }
        return new String(bytes, 0, end, StandardCharsets.US_ASCII).trim();
    }

    private static String formatMac(byte[] b, int offset) {
        if (b.length < offset + 6) return "00:00:00:00:00:00";
        return String.format("%02x:%02x:%02x:%02x:%02x:%02x",
                b[offset], b[offset + 1], b[offset + 2], b[offset + 3], b[offset + 4], b[offset + 5]);
    }

    private static String formatIpv4(byte[] b, int offset) {
        if (b.length < offset + 4) return "0.0.0.0";
        return (b[offset] & 0xFF) + "." + (b[offset + 1] & 0xFF) + "." +
               (b[offset + 2] & 0xFF) + "." + (b[offset + 3] & 0xFF);
    }

    private static String formatIpv6(byte[] b, int offset) {
        if (b.length < offset + 16) return "::";
        try {
            byte[] ipBytes = new byte[16];
            System.arraycopy(b, offset, ipBytes, 0, 16);
            return InetAddress.getByAddress(ipBytes).getHostAddress();
        } catch (Exception e) {
            return "::";
        }
    }
}
