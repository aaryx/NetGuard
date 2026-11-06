package com.netguard.analysis;

import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;

import java.util.Locale;
import java.util.function.Predicate;

/**
 * Predicate-based display filter for the Packet Table.
 * Uses the Java Stream API for real-time search across retained packet records.
 * Note: Display filtering modifies only table visualization, not what packets are captured or analyzed.
 */
public final class PacketFilter implements Predicate<PacketRecord> {

    private final Protocol protocol;
    private final String ipAddress;
    private final Integer port;
    private final String searchKeyword;

    public PacketFilter(Protocol protocol, String ipAddress, Integer port, String searchKeyword) {
        this.protocol = protocol;
        this.ipAddress = (ipAddress != null && !ipAddress.isBlank()) ? ipAddress.trim() : null;
        this.port = (port != null && port > 0) ? port : null;
        this.searchKeyword = (searchKeyword != null && !searchKeyword.isBlank()) ? searchKeyword.trim().toLowerCase(Locale.ROOT) : null;
    }

    public static PacketFilter all() {
        return new PacketFilter(null, null, null, null);
    }

    @Override
    public boolean test(PacketRecord record) {
        if (record == null) return false;

        // Protocol match
        if (protocol != null && record.getProtocol() != protocol) {
            return false;
        }

        // IP address match (either source or destination)
        if (ipAddress != null) {
            boolean srcMatches = record.getSourceIp() != null && record.getSourceIp().contains(ipAddress);
            boolean dstMatches = record.getDestIp() != null && record.getDestIp().contains(ipAddress);
            if (!srcMatches && !dstMatches) {
                return false;
            }
        }

        // Port match (either source or destination)
        if (port != null) {
            boolean srcPortMatch = record.getSourcePort() != null && record.getSourcePort().equals(port);
            boolean dstPortMatch = record.getDestPort() != null && record.getDestPort().equals(port);
            if (!srcPortMatch && !dstPortMatch) {
                return false;
            }
        }

        // Free-text keyword match across summary and endpoint details
        if (searchKeyword != null) {
            String summary = record.getSummary().toLowerCase(Locale.ROOT);
            if (summary.contains(searchKeyword)) {
                return true;
            }
            if (record.getSourceIp() != null && record.getSourceIp().toLowerCase(Locale.ROOT).contains(searchKeyword)) {
                return true;
            }
            if (record.getDestIp() != null && record.getDestIp().toLowerCase(Locale.ROOT).contains(searchKeyword)) {
                return true;
            }
            if (record.getProtocol().getDisplayName().toLowerCase(Locale.ROOT).contains(searchKeyword)) {
                return true;
            }
            return false;
        }

        return true;
    }
}
