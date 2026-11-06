package com.netguard.analysis;

import com.netguard.filter.FilterExpression;
import com.netguard.filter.FilterParseException;
import com.netguard.filter.FilterParser;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;

import java.util.Locale;
import java.util.function.Predicate;

/**
 * Display filter for the Packet Table.
 * Supports structured filter expressions (e.g. "ip.src == 192.168.1.1 and tcp.port == 443")
 * as well as legacy discrete parameters.
 */
public final class PacketFilter implements Predicate<PacketRecord> {

    private final String expressionString;
    private final FilterExpression compiledExpression;

    // Legacy fields for backward compatibility
    private final Protocol protocol;
    private final String ipAddress;
    private final Integer port;
    private final String searchKeyword;

    public PacketFilter(Protocol protocol, String ipAddress, Integer port, String searchKeyword) {
        this.protocol = protocol;
        this.ipAddress = (ipAddress != null && !ipAddress.isBlank()) ? ipAddress.trim() : null;
        this.port = (port != null && port > 0) ? port : null;
        this.searchKeyword = (searchKeyword != null && !searchKeyword.isBlank()) ? searchKeyword.trim().toLowerCase(Locale.ROOT) : null;

        // Build equivalent structured filter string
        StringBuilder sb = new StringBuilder();
        if (protocol != null) {
            sb.append("protocol == ").append(protocol.name());
        }
        if (this.ipAddress != null) {
            if (sb.length() > 0) sb.append(" and ");
            sb.append("ip.addr contains \"").append(this.ipAddress).append("\"");
        }
        if (this.port != null) {
            if (sb.length() > 0) sb.append(" and ");
            sb.append("port == ").append(this.port);
        }
        if (this.searchKeyword != null) {
            if (sb.length() > 0) sb.append(" and ");
            sb.append("text contains \"").append(this.searchKeyword).append("\"");
        }
        this.expressionString = sb.toString();
        this.compiledExpression = null; // Will use legacy evaluate in test() if compiledExpression is null
    }

    public PacketFilter(String expression) {
        this.expressionString = (expression != null) ? expression.trim() : "";
        this.compiledExpression = FilterParser.parse(this.expressionString);
        this.protocol = null;
        this.ipAddress = null;
        this.port = null;
        this.searchKeyword = null;
    }

    public static PacketFilter compile(String expression) throws FilterParseException {
        return new PacketFilter(expression);
    }

    public static PacketFilter all() {
        return new PacketFilter("");
    }

    public String getExpression() {
        return expressionString;
    }

    @Override
    public boolean test(PacketRecord record) {
        if (record == null) return false;

        if (compiledExpression != null) {
            return compiledExpression.evaluate(record);
        }

        // Legacy evaluation fallback
        if (protocol != null && record.getProtocol() != protocol) {
            return false;
        }

        if (ipAddress != null) {
            boolean srcMatches = record.getSourceIp() != null && record.getSourceIp().contains(ipAddress);
            boolean dstMatches = record.getDestIp() != null && record.getDestIp().contains(ipAddress);
            if (!srcMatches && !dstMatches) {
                return false;
            }
        }

        if (port != null) {
            boolean srcPortMatch = record.getSourcePort() != null && record.getSourcePort().equals(port);
            boolean dstPortMatch = record.getDestPort() != null && record.getDestPort().equals(port);
            if (!srcPortMatch && !dstPortMatch) {
                return false;
            }
        }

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
