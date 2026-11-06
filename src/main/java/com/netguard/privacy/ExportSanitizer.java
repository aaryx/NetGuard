package com.netguard.privacy;

import com.netguard.capture.RawPacket;
import com.netguard.model.PacketRecord;

import java.security.SecureRandom;
import java.util.*;

/**
 * Sanitizes packet records and raw packets for privacy-safe PCAP and report exports.
 *
 * Strict Defensive and Architectural Guarantees:
 * 1. Operates exclusively on independent copies; original in-memory PacketRecords and rawBytes are NEVER mutated.
 * 2. Overwrites sensitive authentication credentials, passwords, and tokens with safe redaction placeholders.
 * 3. Preserves original packet timestamps, wire length properties, and supported link-layer types.
 * 4. Recalculates valid IPv4 header checksums (RFC 791) when payload size or addresses change.
 * 5. Recomputes valid TCP and UDP checksums including IPv4 and IPv6 pseudo-headers (RFC 793, RFC 768, RFC 8200).
 * 6. Supports VLAN tags (802.1Q), Linux cooked SLL, raw IP, and BSD loopback encapsulations.
 * 7. In Anonymized mode, consistently transforms IPv4, IPv6, MAC, and ARP payload addresses across the export session.
 * 8. Rejects or skips unsupported link layers or truncated frames in anonymization mode to prevent raw identity leaks.
 *
 * Notice: Sanitized PCAP exports are privacy-redacted defensive artifacts intended for safe sharing,
 * not forensically pristine byte-for-byte captures of original network traffic.
 */
public final class ExportSanitizer {

    public enum ExportProfile {
        CREDENTIAL_SANITIZED("Credential-Sanitized"),
        HEADERS_ONLY("Headers-Only"),
        ANONYMIZED_HEADERS_ONLY("Anonymized Headers-Only");

        private final String label;
        ExportProfile(String label) { this.label = label; }
        public String getLabel() { return label; }
    }

    /**
     * Thrown when the number of distinct endpoints exceeds configured pseudonymization capacity limits.
     */
    public static class AnonymizationCapacityException extends RuntimeException {
        public AnonymizationCapacityException(String message) {
            super(message);
        }
    }

    /**
     * Detailed result of an export sanitization pass, including skipped packets and transformation logs.
     */
    public static final class SanitizationResult {
        private final List<RawPacket> packets;
        private final int originalCount;
        private final int exportedCount;
        private final int skippedCount;
        private final List<String> skipReasons;
        private final List<String> appliedTransformations;

        public SanitizationResult(List<RawPacket> packets, int originalCount, int exportedCount,
                                  int skippedCount, List<String> skipReasons, List<String> appliedTransformations) {
            this.packets = packets != null ? List.copyOf(packets) : Collections.emptyList();
            this.originalCount = originalCount;
            this.exportedCount = exportedCount;
            this.skippedCount = skippedCount;
            this.skipReasons = skipReasons != null ? List.copyOf(skipReasons) : Collections.emptyList();
            this.appliedTransformations = appliedTransformations != null ? List.copyOf(appliedTransformations) : Collections.emptyList();
        }

        public List<RawPacket> getPackets() { return packets; }
        public int getOriginalCount() { return originalCount; }
        public int getExportedCount() { return exportedCount; }
        public int getSkippedCount() { return skippedCount; }
        public List<String> getSkipReasons() { return skipReasons; }
        public List<String> getAppliedTransformations() { return appliedTransformations; }
    }

    private ExportSanitizer() {}

    /**
     * Sanitizes a list of PacketRecords into privacy-safe RawPackets using default Credential-Sanitized profile.
     */
    public static List<RawPacket> sanitizePackets(List<PacketRecord> records) {
        return sanitizePackets(records, ExportProfile.CREDENTIAL_SANITIZED);
    }

    /**
     * Sanitizes a list of PacketRecords into privacy-safe RawPackets according to specified ExportProfile.
     */
    public static List<RawPacket> sanitizePackets(List<PacketRecord> records, ExportProfile profile) {
        return sanitizePacketsDetailed(records, profile).getPackets();
    }

    /**
     * Detailed sanitization returning transformed packets and complete manifest metrics using default capacity.
     */
    public static SanitizationResult sanitizePacketsDetailed(List<PacketRecord> records, ExportProfile profile) {
        return sanitizePacketsDetailed(records, profile, AnonymizerContext.DEFAULT_MAX_CAPACITY);
    }

    /**
     * Detailed sanitization returning transformed packets with a configurable endpoint capacity limit.
     */
    public static SanitizationResult sanitizePacketsDetailed(List<PacketRecord> records, ExportProfile profile, int maxCapacity) {
        if (records == null || records.isEmpty()) {
            return new SanitizationResult(List.of(), 0, 0, 0, List.of(), List.of());
        }

        int originalCount = records.size();
        List<RawPacket> sanitizedPackets = new ArrayList<>(originalCount);
        List<String> skipReasons = new ArrayList<>();
        List<String> transformations = new ArrayList<>();

        if (profile == ExportProfile.ANONYMIZED_HEADERS_ONLY) {
            transformations.add("Stripped application payloads to 0 bytes");
            transformations.add("Pseudonymized IPv4 addresses to bounded RFC 1918 10.0.0.0/8 prefix with collision detection");
            transformations.add("Pseudonymized IPv6 addresses to RFC 4193 ULA fd00::/8 prefix with randomized Global ID");
            transformations.add("Pseudonymized MAC addresses to IEEE 802 locally administered unicast prefix 02:xx:xx:xx:xx:xx");
            transformations.add("Preserved special address categories (0.0.0.0, 255.255.255.255, multicast, broadcast, and unspecified MACs)");
            transformations.add("Rewrote ARP protocol addresses consistently with Ethernet and IP mappings");
            transformations.add("Recalculated IPv4, TCP, and UDP checksums");

            AnonymizerContext ctx = new AnonymizerContext(maxCapacity);

            try {
                for (PacketRecord r : records) {
                    int linkType = r.getLinkType();

                    // Check supported link layers
                    if (linkType != 1 && linkType != 113 && linkType != 12 && linkType != 101 && linkType != 0) {
                        skipReasons.add(String.format("Frame #%d: Unsupported link-type %d skipped to prevent identity leak", r.getId(), linkType));
                        continue;
                    }

                    byte[] originalRaw = r.getRawBytes();
                    int payloadOffset = r.getPayloadOffset();
                    int payloadLength = r.getPayloadLength();

                    // Check minimum length for link layers to prevent un-anonymized identity leaks
                    if (linkType == 1 && originalRaw.length < 14 && (r.getSourceMac() != null || r.getSourceIp() != null)) {
                        skipReasons.add(String.format("Frame #%d: Truncated Ethernet frame (%d bytes) skipped to prevent identity leak", r.getId(), originalRaw.length));
                        continue;
                    }

                    byte[] data;
                    if (r.getProtocol() != com.netguard.model.Protocol.ARP && payloadOffset > 0 && payloadLength > 0 && payloadOffset <= originalRaw.length) {
                        data = new byte[payloadOffset];
                        System.arraycopy(originalRaw, 0, data, 0, payloadOffset);
                    } else {
                        data = originalRaw.clone();
                    }

                    // 1. Ethernet Link Type (1)
                    if (linkType == 1 && data.length >= 14) {
                        int etherType = ((data[12] & 0xFF) << 8) | (data[13] & 0xFF);
                        int ethHeaderLen = 14;
                        if (etherType == 0x8100 && data.length >= 18) { // 802.1Q VLAN
                            ethHeaderLen = 18;
                            etherType = ((data[16] & 0xFF) << 8) | (data[17] & 0xFF);
                        }

                        // Pseudonymize Ethernet MACs
                        if (r.getDestMac() != null && !r.getDestMac().isBlank()) {
                            byte[] pseudoDst = ctx.getPseudonymMac(r.getDestMac());
                            System.arraycopy(pseudoDst, 0, data, 0, 6);
                        }
                        if (r.getSourceMac() != null && !r.getSourceMac().isBlank()) {
                            byte[] pseudoSrc = ctx.getPseudonymMac(r.getSourceMac());
                            System.arraycopy(pseudoSrc, 0, data, 6, 6);
                        }

                        // ARP Packet Pseudonymization (EtherType 0x0806)
                        if (etherType == 0x0806 && data.length >= ethHeaderLen + 28) {
                            int hType = ((data[ethHeaderLen] & 0xFF) << 8) | (data[ethHeaderLen + 1] & 0xFF);
                            int pType = ((data[ethHeaderLen + 2] & 0xFF) << 8) | (data[ethHeaderLen + 3] & 0xFF);
                            int hLen = data[ethHeaderLen + 4] & 0xFF;
                            int pLen = data[ethHeaderLen + 5] & 0xFF;

                            if (hType == 1 && pType == 0x0800 && hLen == 6 && pLen == 4) {
                                // Sender MAC (bytes 8-13 from ARP start)
                                byte[] origSenderMac = Arrays.copyOfRange(data, ethHeaderLen + 8, ethHeaderLen + 14);
                                byte[] pseudoSenderMac = ctx.getPseudonymMac(formatMac(origSenderMac));
                                System.arraycopy(pseudoSenderMac, 0, data, ethHeaderLen + 8, 6);

                                // Sender IP (bytes 14-17 from ARP start)
                                byte[] origSenderIp = Arrays.copyOfRange(data, ethHeaderLen + 14, ethHeaderLen + 18);
                                byte[] pseudoSenderIp = ctx.getPseudonymIpv4(formatIpv4(origSenderIp));
                                System.arraycopy(pseudoSenderIp, 0, data, ethHeaderLen + 14, 4);

                                // Target MAC (bytes 18-23 from ARP start)
                                byte[] origTargetMac = Arrays.copyOfRange(data, ethHeaderLen + 18, ethHeaderLen + 24);
                                byte[] pseudoTargetMac = ctx.getPseudonymMac(formatMac(origTargetMac));
                                System.arraycopy(pseudoTargetMac, 0, data, ethHeaderLen + 18, 6);

                                // Target IP (bytes 24-27 from ARP start)
                                byte[] origTargetIp = Arrays.copyOfRange(data, ethHeaderLen + 24, ethHeaderLen + 28);
                                byte[] pseudoTargetIp = ctx.getPseudonymIpv4(formatIpv4(origTargetIp));
                                System.arraycopy(pseudoTargetIp, 0, data, ethHeaderLen + 24, 4);
                            }
                        }
                    }

                    // 2. IP Layer Pseudonymization
                    int ipOffset = resolveIpOffset(data, linkType);
                    if (ipOffset >= 0) {
                        if (data.length < ipOffset + 20) {
                            skipReasons.add(String.format("Frame #%d: Truncated IP header skipped to prevent identity leak", r.getId()));
                            continue;
                        }
                        int version = (data[ipOffset] >> 4) & 0x0F;
                        if (version == 4) {
                            if (r.getSourceIp() != null && !r.getSourceIp().isBlank()) {
                                byte[] pseudoSrcIp = ctx.getPseudonymIpv4(r.getSourceIp());
                                System.arraycopy(pseudoSrcIp, 0, data, ipOffset + 12, 4);
                            }
                            if (r.getDestIp() != null && !r.getDestIp().isBlank()) {
                                byte[] pseudoDstIp = ctx.getPseudonymIpv4(r.getDestIp());
                                System.arraycopy(pseudoDstIp, 0, data, ipOffset + 16, 4);
                            }
                        } else if (version == 6) {
                            if (data.length < ipOffset + 40) {
                                skipReasons.add(String.format("Frame #%d: Truncated IPv6 header skipped to prevent identity leak", r.getId()));
                                continue;
                            }
                            if (r.getSourceIp() != null && !r.getSourceIp().isBlank()) {
                                byte[] pseudoSrcIpv6 = ctx.getPseudonymIpv6(r.getSourceIp());
                                System.arraycopy(pseudoSrcIpv6, 0, data, ipOffset + 8, 16);
                            }
                            if (r.getDestIp() != null && !r.getDestIp().isBlank()) {
                                byte[] pseudoDstIpv6 = ctx.getPseudonymIpv6(r.getDestIp());
                                System.arraycopy(pseudoDstIpv6, 0, data, ipOffset + 24, 16);
                            }
                        }
                    }

                    // 3. Recalculate checksums with pseudonymized addresses
                    updateHeadersAndChecksums(data, linkType);
                    sanitizedPackets.add(new RawPacket(r.getTimestamp(), data, data.length, linkType));
                }
            } catch (AnonymizationCapacityException e) {
                // Safe cancellation: abort export to prevent identity reuse or collision
                skipReasons.add("Anonymization aborted: " + e.getMessage());
                return new SanitizationResult(Collections.emptyList(), originalCount, 0, originalCount, skipReasons, transformations);
            }
        } else if (profile == ExportProfile.HEADERS_ONLY) {
            transformations.add("Stripped application payloads to 0 bytes");
            transformations.add("Preserved original link, network, and transport headers");
            transformations.add("Recalculated IPv4, TCP, and UDP checksums");

            for (PacketRecord r : records) {
                sanitizedPackets.add(sanitizeHeadersOnly(r));
            }
        } else {
            // CREDENTIAL_SANITIZED
            transformations.add("Redacted sensitive credential payloads (HTTP Basic/Bearer/Forms, FTP, Telnet, SMTP, POP3, IMAP)");
            transformations.add("Preserved unaffected payload bytes and network headers");
            transformations.add("Recalculated IPv4 and Transport checksums for redacted frames");

            for (PacketRecord r : records) {
                sanitizedPackets.add(sanitizeRecord(r));
            }
        }

        int skipped = originalCount - sanitizedPackets.size();
        return new SanitizationResult(sanitizedPackets, originalCount, sanitizedPackets.size(), skipped, skipReasons, transformations);
    }

    /**
     * Strict variant that throws AnonymizationCapacityException instead of returning a cancelled result.
     */
    public static SanitizationResult sanitizePacketsDetailedStrict(List<PacketRecord> records, ExportProfile profile, int maxCapacity) {
        if (profile == ExportProfile.ANONYMIZED_HEADERS_ONLY) {
            AnonymizerContext ctx = new AnonymizerContext(maxCapacity);
            // Verify capacity proactively or let AnonymizationCapacityException propagate
            for (PacketRecord r : records) {
                if (r.getSourceIp() != null) ctx.getPseudonymIpv4(r.getSourceIp());
                if (r.getDestIp() != null) ctx.getPseudonymIpv4(r.getDestIp());
                if (r.getSourceMac() != null) ctx.getPseudonymMac(r.getSourceMac());
                if (r.getDestMac() != null) ctx.getPseudonymMac(r.getDestMac());
            }
        }
        return sanitizePacketsDetailed(records, profile, maxCapacity);
    }

    /**
     * Truncates transport payload to 0 bytes, preserving link, network, and transport headers with valid checksums.
     */
    public static RawPacket sanitizeHeadersOnly(PacketRecord record) {
        if (record == null) return null;
        byte[] originalRaw = record.getRawBytes();
        int linkType = record.getLinkType();
        int payloadOffset = record.getPayloadOffset();
        int payloadLength = record.getPayloadLength();

        if (payloadOffset > 0 && payloadLength > 0 && payloadOffset <= originalRaw.length) {
            byte[] headersOnly = new byte[payloadOffset];
            System.arraycopy(originalRaw, 0, headersOnly, 0, payloadOffset);
            updateHeadersAndChecksums(headersOnly, linkType);
            return new RawPacket(record.getTimestamp(), headersOnly, headersOnly.length, linkType);
        }

        return new RawPacket(record.getTimestamp(), originalRaw.clone(), originalRaw.length, linkType);
    }

    /**
     * Backward-compatible alias for sanitizeAnonymized.
     */
    public static List<RawPacket> sanitizeAnonymized(List<PacketRecord> records) {
        return sanitizePackets(records, ExportProfile.ANONYMIZED_HEADERS_ONLY);
    }

    static final class AnonymizerContext {
        public static final int DEFAULT_MAX_CAPACITY = 500_000;

        private final int maxCapacity;
        private final SecureRandom rng = new SecureRandom();
        private final Map<String, byte[]> ipv4Map = new HashMap<>();
        private final Map<String, byte[]> ipv6Map = new HashMap<>();
        private final Map<String, byte[]> macMap = new HashMap<>();

        private final Set<Integer> allocatedIpv4 = new HashSet<>();
        private final Set<Long> allocatedMac = new HashSet<>();

        // Randomized fresh starting offsets per export context
        private final int ipv4BaseOffset;
        private final long macBaseOffset;
        private final byte[] ipv6GlobalId = new byte[5];

        private int nextIpv4Index = 1;
        private int nextMacIndex = 1;
        private int nextIpv6Index = 1;

        AnonymizerContext() {
            this(DEFAULT_MAX_CAPACITY);
        }

        AnonymizerContext(int maxCapacity) {
            this.maxCapacity = Math.max(1, maxCapacity);
            // 24-bit base offset for IPv4 within 10.0.0.0/8
            this.ipv4BaseOffset = rng.nextInt(0x00FD0000) + 1;
            // 40-bit base offset for MAC
            this.macBaseOffset = (rng.nextLong() & 0x0000007FFFFFFFL) + 1;
            // 40-bit RFC 4193 random global ID for IPv6 ULA
            rng.nextBytes(ipv6GlobalId);
        }

        public int getMaxCapacity() {
            return maxCapacity;
        }

        byte[] getPseudonymIpv4(String ipStr) {
            if (ipStr == null || ipStr.isBlank()) return new byte[]{10, 0, 0, 1};

            // 1. Unspecified address 0.0.0.0
            if ("0.0.0.0".equals(ipStr)) {
                return new byte[]{0, 0, 0, 0};
            }

            // 2. Limited broadcast 255.255.255.255
            if ("255.255.255.255".equals(ipStr)) {
                return new byte[]{(byte) 255, (byte) 255, (byte) 255, (byte) 255};
            }

            // 3. IPv4 Multicast 224.0.0.0/4 (224.0.0.0 - 239.255.255.255)
            try {
                String[] parts = ipStr.split("\\.");
                if (parts.length == 4) {
                    int first = Integer.parseInt(parts[0]);
                    if (first >= 224 && first <= 239) {
                        return new byte[]{
                                (byte) first,
                                (byte) Integer.parseInt(parts[1]),
                                (byte) Integer.parseInt(parts[2]),
                                (byte) Integer.parseInt(parts[3])
                        };
                    }
                }
            } catch (Exception ignored) {}

            byte[] cached = ipv4Map.get(ipStr);
            if (cached != null) return cached;

            if (ipv4Map.size() >= maxCapacity) {
                throw new AnonymizationCapacityException(
                        "IPv4 pseudonymization capacity limit (" + maxCapacity + ") reached. Export halted to prevent identity reuse.");
            }

            // Generate unique 24-bit pseudonym in 10.0.0.0/8
            int candidate = (ipv4BaseOffset + nextIpv4Index++) & 0x00FFFFFF;
            if (candidate == 0 || candidate == 0x00FFFFFF) {
                candidate = (nextIpv4Index++) & 0x00FFFFFF;
                if (candidate == 0) candidate = 1;
            }

            int attempts = 0;
            while (allocatedIpv4.contains(candidate)) {
                candidate = (candidate + 1) & 0x00FFFFFF;
                if (candidate == 0 || candidate == 0x00FFFFFF) candidate = 1;
                attempts++;
                if (attempts > 0x00FFFFFF) {
                    throw new AnonymizationCapacityException("IPv4 address space fully exhausted.");
                }
            }

            allocatedIpv4.add(candidate);
            byte b2 = (byte) ((candidate >> 16) & 0xFF);
            byte b3 = (byte) ((candidate >> 8) & 0xFF);
            byte b4 = (byte) (candidate & 0xFF);
            byte[] pseudo = new byte[]{10, b2, b3, b4};
            ipv4Map.put(ipStr, pseudo);
            return pseudo;
        }

        byte[] getPseudonymMac(String macStr) {
            if (macStr == null || macStr.isBlank()) return new byte[]{0x02, 0, 0, 0, 0, 1};

            String normalized = macStr.toLowerCase().trim();

            // 1. Broadcast MAC ff:ff:ff:ff:ff:ff
            if ("ff:ff:ff:ff:ff:ff".equals(normalized)) {
                return new byte[]{(byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF};
            }

            // 2. Unspecified MAC 00:00:00:00:00:00
            if ("00:00:00:00:00:00".equals(normalized)) {
                return new byte[]{0, 0, 0, 0, 0, 0};
            }

            // 3. Multicast MACs (least significant bit of first octet is 1, e.g. 01:00:5e:xx or 33:33:xx)
            try {
                String[] parts = normalized.split("[:-]");
                if (parts.length == 6) {
                    int octet0 = Integer.parseInt(parts[0], 16);
                    if ((octet0 & 0x01) == 1) {
                        byte[] m = new byte[6];
                        for (int i = 0; i < 6; i++) {
                            m[i] = (byte) Integer.parseInt(parts[i], 16);
                        }
                        return m;
                    }
                }
            } catch (Exception ignored) {}

            byte[] cached = macMap.get(normalized);
            if (cached != null) return cached;

            if (macMap.size() >= maxCapacity) {
                throw new AnonymizationCapacityException(
                        "MAC pseudonymization capacity limit (" + maxCapacity + ") reached. Export halted to prevent identity reuse.");
            }

            long candidate = (macBaseOffset + nextMacIndex++) & 0x000000FFFFFFFFFFL;
            if (candidate == 0) candidate = 1;

            int attempts = 0;
            while (allocatedMac.contains(candidate)) {
                candidate = (candidate + 1) & 0x000000FFFFFFFFFFL;
                if (candidate == 0) candidate = 1;
                attempts++;
                if (attempts > 1_000_000) {
                    throw new AnonymizationCapacityException("MAC address space collision limit reached.");
                }
            }

            allocatedMac.add(candidate);
            byte b2 = (byte) ((candidate >> 32) & 0xFF);
            byte b3 = (byte) ((candidate >> 24) & 0xFF);
            byte b4 = (byte) ((candidate >> 16) & 0xFF);
            byte b5 = (byte) ((candidate >> 8) & 0xFF);
            byte b6 = (byte) (candidate & 0xFF);

            // 0x02 enforces IEEE 802 Locally Administered (b1=1) and Unicast (b0=0)
            byte[] pseudo = new byte[]{0x02, b2, b3, b4, b5, b6};
            macMap.put(normalized, pseudo);
            return pseudo;
        }

        byte[] getPseudonymIpv6(String ipStr) {
            if (ipStr == null || ipStr.isBlank()) {
                byte[] d = new byte[16];
                d[0] = (byte) 0xFD;
                d[15] = 1;
                return d;
            }

            String normalized = ipStr.toLowerCase().trim();

            // 1. Unspecified IPv6 ::
            if ("::".equals(normalized) || "0:0:0:0:0:0:0:0".equals(normalized)) {
                return new byte[16];
            }

            // 2. Multicast IPv6 ff00::/8
            if (normalized.startsWith("ff") || normalized.startsWith("FF")) {
                try {
                    java.net.InetAddress addr = java.net.InetAddress.getByName(ipStr);
                    return addr.getAddress();
                } catch (Exception ignored) {}
            }

            byte[] cached = ipv6Map.get(normalized);
            if (cached != null) return cached;

            if (ipv6Map.size() >= maxCapacity) {
                throw new AnonymizationCapacityException(
                        "IPv6 pseudonymization capacity limit (" + maxCapacity + ") reached. Export halted to prevent identity reuse.");
            }

            int idx = nextIpv6Index++;
            byte[] v6 = new byte[16];
            v6[0] = (byte) 0xFD; // RFC 4193 ULA
            System.arraycopy(ipv6GlobalId, 0, v6, 1, 5); // 40-bit random Global ID
            v6[6] = 0; // Subnet ID
            v6[7] = 1;
            v6[12] = (byte) ((idx >> 24) & 0xFF);
            v6[13] = (byte) ((idx >> 16) & 0xFF);
            v6[14] = (byte) ((idx >> 8) & 0xFF);
            v6[15] = (byte) (idx & 0xFF);

            ipv6Map.put(normalized, v6);
            return v6;
        }
    }

    private static String formatMac(byte[] b) {
        if (b == null || b.length < 6) return "00:00:00:00:00:00";
        return String.format("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5]);
    }

    private static String formatIpv4(byte[] b) {
        if (b == null || b.length < 4) return "0.0.0.0";
        return (b[0] & 0xFF) + "." + (b[1] & 0xFF) + "." + (b[2] & 0xFF) + "." + (b[3] & 0xFF);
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
        if (data == null) return -1;
        if (linkType == 1) { // Ethernet
            if (data.length < 14) return -1;
            int etherType = ((data[12] & 0xFF) << 8) | (data[13] & 0xFF);
            if (etherType == 0x8100) { // 802.1Q VLAN
                if (data.length < 18) return -1;
                int vlanType = ((data[16] & 0xFF) << 8) | (data[17] & 0xFF);
                if (vlanType == 0x0800 || vlanType == 0x86DD) return 18;
                return -1;
            }
            if (etherType == 0x0800 || etherType == 0x86DD) return 14;
            return -1;
        } else if (linkType == 113) { // Linux cooked SLL
            if (data.length < 16) return -1;
            int proto = ((data[14] & 0xFF) << 8) | (data[15] & 0xFF);
            if (proto == 0x0800 || proto == 0x86DD) return 16;
            return -1;
        } else if (linkType == 12 || linkType == 101) { // Raw IP
            if (data.length < 1) return -1;
            int ver = (data[0] >> 4) & 0x0F;
            if (ver == 4 || ver == 6) return 0;
            return -1;
        } else if (linkType == 0) { // BSD loopback
            if (data.length < 4) return -1;
            return 4;
        }
        return -1;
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
            int word = ((data[i] & 0xFF) << 8) | (data[i + 1] & 0xFF);
            sum += word;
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

        // IPv6 Pseudo-Header:
        // Source IPv6 (16 bytes)
        for (int i = 0; i < 16; i += 2) {
            sum += ((data[ipOffset + 8 + i] & 0xFF) << 8) | (data[ipOffset + 9 + i] & 0xFF);
        }
        // Destination IPv6 (16 bytes)
        for (int i = 0; i < 16; i += 2) {
            sum += ((data[ipOffset + 24 + i] & 0xFF) << 8) | (data[ipOffset + 25 + i] & 0xFF);
        }
        // Upper-Layer Packet Length (4 bytes in IPv6 pseudo-header)
        sum += (length >> 16) & 0xFFFF;
        sum += length & 0xFFFF;
        // Next Header / Protocol (4 bytes in IPv6 pseudo-header)
        sum += proto;

        // Transport header + payload
        int i = transportOffset;
        int end = transportOffset + length;

        while (i < end - 1) {
            int word = ((data[i] & 0xFF) << 8) | (data[i + 1] & 0xFF);
            sum += word;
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
        if (a == b) return true;
        if (a == null || b == null || a.length != b.length) return false;
        return Arrays.equals(a, b);
    }
}
