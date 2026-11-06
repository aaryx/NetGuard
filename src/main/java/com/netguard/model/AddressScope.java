package com.netguard.model;

import java.net.InetAddress;

/**
 * Classifies the topological address scope of an IP address.
 * Distinguishes scope (private/link-local/loopback/public) from host ownership.
 */
public enum AddressScope {
    LOOPBACK("Loopback"),
    LINK_LOCAL("Link-Local"),
    PRIVATE("Private / Site-Local"),
    PUBLIC("Public / Internet");

    private final String label;

    AddressScope(String label) {
        this.label = label;
    }

    public String getLabel() {
        return label;
    }

    /**
     * Classifies an IPv4 or IPv6 string address into its topological scope.
     */
    public static AddressScope classify(String ip) {
        if (ip == null || ip.isBlank()) {
            return PUBLIC;
        }

        try {
            // Strip IPv6 interface zone/scope identifier if present (e.g. fe80::1%eth0)
            int zoneIdx = ip.indexOf('%');
            String cleanIp = (zoneIdx >= 0) ? ip.substring(0, zoneIdx) : ip;

            InetAddress addr = InetAddress.getByName(cleanIp);

            if (addr.isLoopbackAddress()) {
                return LOOPBACK;
            }
            if (addr.isLinkLocalAddress()) {
                return LINK_LOCAL;
            }
            if (addr.isSiteLocalAddress()) {
                return PRIVATE;
            }

            byte[] bytes = addr.getAddress();
            if (bytes.length == 16) {
                // IPv6 RFC 4193 Unique Local Address (ULA) fc00::/7 (fc00... or fd00...)
                if ((bytes[0] & 0xFE) == 0xFC) {
                    return PRIVATE;
                }
                // IPv6 link-local fe80::/10
                if ((bytes[0] & 0xFF) == 0xFE && (bytes[1] & 0xC0) == 0x80) {
                    return LINK_LOCAL;
                }
                // IPv6 loopback ::1
                boolean isLoopback = true;
                for (int i = 0; i < 15; i++) {
                    if (bytes[i] != 0) { isLoopback = false; break; }
                }
                if (isLoopback && bytes[15] == 1) {
                    return LOOPBACK;
                }
            } else if (bytes.length == 4) {
                int b0 = bytes[0] & 0xFF;
                int b1 = bytes[1] & 0xFF;

                // 127.0.0.0/8 Loopback
                if (b0 == 127) return LOOPBACK;
                // 169.254.0.0/16 Link-Local
                if (b0 == 169 && b1 == 254) return LINK_LOCAL;
                // 10.0.0.0/8 Private
                if (b0 == 10) return PRIVATE;
                // 172.16.0.0/12 Private
                if (b0 == 172 && b1 >= 16 && b1 <= 31) return PRIVATE;
                // 192.168.0.0/16 Private
                if (b0 == 192 && b1 == 168) return PRIVATE;
            }

            return PUBLIC;
        } catch (Exception e) {
            // String fallback heuristics if DNS lookup failed
            if (ip.startsWith("127.") || "::1".equals(ip)) return LOOPBACK;
            if (ip.startsWith("169.254.") || ip.toLowerCase().startsWith("fe80:")) return LINK_LOCAL;
            if (ip.startsWith("10.") || ip.startsWith("192.168.") || ip.toLowerCase().startsWith("fc") || ip.toLowerCase().startsWith("fd")) {
                return PRIVATE;
            }
            if (ip.startsWith("172.")) {
                String[] parts = ip.split("\\.");
                if (parts.length >= 2) {
                    try {
                        int octet = Integer.parseInt(parts[1]);
                        if (octet >= 16 && octet <= 31) return PRIVATE;
                    } catch (NumberFormatException ignored) {}
                }
            }
            return PUBLIC;
        }
    }
}
