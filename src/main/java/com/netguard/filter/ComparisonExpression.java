package com.netguard.filter;

import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.model.Severity;

import java.util.Locale;
import java.util.Objects;

/**
 * Evaluates a single field against a typed literal using comparison operators.
 */
public final class ComparisonExpression implements FilterExpression {

    private final FieldDefinition field;
    private final TokenType operator;
    private final Object literal;
    private final int position;

    public ComparisonExpression(FieldDefinition field, TokenType operator, Object literal, int position) {
        this.field = Objects.requireNonNull(field, "field cannot be null");
        this.operator = Objects.requireNonNull(operator, "operator cannot be null");
        this.literal = literal;
        this.position = position;
    }

    public FieldDefinition getField() {
        return field;
    }

    public TokenType getOperator() {
        return operator;
    }

    public Object getLiteral() {
        return literal;
    }

    public int getPosition() {
        return position;
    }

    @Override
    public boolean evaluate(PacketRecord packet) {
        if (packet == null) return false;

        String fieldName = field.getName();
        switch (field.getType()) {
            case IP_ADDRESS:
                return evaluateIp(packet, fieldName);
            case PORT:
                return evaluatePort(packet, fieldName);
            case PROTOCOL:
                return evaluateProtocol(packet);
            case NUMBER:
                return evaluateNumber(packet, fieldName);
            case BOOLEAN:
                return evaluateBoolean(packet, fieldName);
            case SEVERITY:
                return evaluateSeverity(packet);
            case STRING:
                return evaluateString(packet);
            default:
                return false;
        }
    }

    private boolean evaluateIp(PacketRecord packet, String fieldName) {
        String target = String.valueOf(literal).trim();
        String src = packet.getSourceIp();
        String dst = packet.getDestIp();

        if (fieldName.equals("ip.src")) {
            return matchString(src, target);
        } else if (fieldName.equals("ip.dst")) {
            return matchString(dst, target);
        } else if (fieldName.equals("ip.addr")) {
            boolean srcMatch = matchString(src, target);
            boolean dstMatch = matchString(dst, target);
            if (operator == TokenType.NE) {
                return srcMatch && dstMatch; // Neither matches
            }
            return srcMatch || dstMatch;
        }
        return false;
    }

    private boolean matchString(String actual, String target) {
        if (actual == null) {
            return operator == TokenType.NE;
        }
        if (operator == TokenType.EQ) {
            return actual.equalsIgnoreCase(target);
        } else if (operator == TokenType.NE) {
            return !actual.equalsIgnoreCase(target);
        } else if (operator == TokenType.CONTAINS) {
            return actual.toLowerCase(Locale.ROOT).contains(target.toLowerCase(Locale.ROOT));
        }
        return false;
    }

    private boolean evaluatePort(PacketRecord packet, String fieldName) {
        if (!(literal instanceof Number)) return false;
        int target = ((Number) literal).intValue();

        Integer srcPort = packet.getSourcePort();
        Integer dstPort = packet.getDestPort();
        Protocol proto = packet.getProtocol();

        boolean isTcp = (proto == Protocol.TCP || proto == Protocol.HTTP || proto == Protocol.TLS || proto == Protocol.FTP || proto == Protocol.SSH);
        boolean isUdp = (proto == Protocol.UDP || proto == Protocol.DNS);

        if (fieldName.startsWith("tcp.")) {
            if (!isTcp) return operator == TokenType.NE;
            if (fieldName.equals("tcp.srcport")) return srcPort != null && compareNumber(srcPort, target);
            if (fieldName.equals("tcp.dstport")) return dstPort != null && compareNumber(dstPort, target);
            if (fieldName.equals("tcp.port")) {
                boolean srcOk = srcPort != null && compareNumber(srcPort, target);
                boolean dstOk = dstPort != null && compareNumber(dstPort, target);
                return operator == TokenType.NE ? (srcOk && dstOk) : (srcOk || dstOk);
            }
        } else if (fieldName.startsWith("udp.")) {
            if (!isUdp) return operator == TokenType.NE;
            if (fieldName.equals("udp.srcport")) return srcPort != null && compareNumber(srcPort, target);
            if (fieldName.equals("udp.dstport")) return dstPort != null && compareNumber(dstPort, target);
            if (fieldName.equals("udp.port")) {
                boolean srcOk = srcPort != null && compareNumber(srcPort, target);
                boolean dstOk = dstPort != null && compareNumber(dstPort, target);
                return operator == TokenType.NE ? (srcOk && dstOk) : (srcOk || dstOk);
            }
        } else if (fieldName.equals("port")) {
            boolean srcOk = srcPort != null && compareNumber(srcPort, target);
            boolean dstOk = dstPort != null && compareNumber(dstPort, target);
            return operator == TokenType.NE ? (srcOk && dstOk) : (srcOk || dstOk);
        }
        return false;
    }

    private boolean evaluateProtocol(PacketRecord packet) {
        String target = String.valueOf(literal).trim();
        Protocol proto = packet.getProtocol();
        boolean match = proto.name().equalsIgnoreCase(target) || proto.getDisplayName().equalsIgnoreCase(target);
        return operator == TokenType.EQ ? match : !match;
    }

    private boolean evaluateNumber(PacketRecord packet, String fieldName) {
        if (!(literal instanceof Number)) return false;
        long target = ((Number) literal).longValue();
        long actual;

        if (fieldName.equals("frame.len")) {
            actual = packet.getWireLength();
        } else if (fieldName.equals("payload.len")) {
            actual = packet.getPayloadLength();
        } else {
            return false;
        }
        return compareNumber(actual, target);
    }

    private boolean compareNumber(long actual, long target) {
        switch (operator) {
            case EQ: return actual == target;
            case NE: return actual != target;
            case LT: return actual < target;
            case LE: return actual <= target;
            case GT: return actual > target;
            case GE: return actual >= target;
            default: return false;
        }
    }

    private boolean evaluateBoolean(PacketRecord packet, String fieldName) {
        boolean target = (literal instanceof Boolean) ? (Boolean) literal : Boolean.parseBoolean(String.valueOf(literal));
        boolean actual;

        switch (fieldName) {
            case "tcp.flags.syn": actual = packet.isSyn(); break;
            case "tcp.flags.ack": actual = packet.isAck(); break;
            case "tcp.flags.fin": actual = packet.isFin(); break;
            case "tcp.flags.rst": actual = packet.isRst(); break;
            case "tcp.flags.psh": actual = packet.isPsh(); break;
            case "tcp.flags.urg": actual = packet.isUrg(); break;
            case "bookmarked":    actual = packet.isBookmarked(); break;
            default: return false;
        }
        return operator == TokenType.EQ ? (actual == target) : (actual != target);
    }

    private boolean evaluateSeverity(PacketRecord packet) {
        Severity actual = packet.getAlertSeverity();
        Severity target = null;
        if (literal instanceof Severity) {
            target = (Severity) literal;
        } else if (literal != null) {
            try {
                target = Severity.valueOf(String.valueOf(literal).trim().toUpperCase(Locale.ROOT));
            } catch (Exception ignored) {
                return false;
            }
        }

        if (actual == null) {
            return operator == TokenType.NE;
        }
        if (target == null) return false;

        int cmp = Integer.compare(actual.getRank(), target.getRank());
        switch (operator) {
            case EQ: return cmp == 0;
            case NE: return cmp != 0;
            case LT: return cmp < 0;
            case LE: return cmp <= 0;
            case GT: return cmp > 0;
            case GE: return cmp >= 0;
            default: return false;
        }
    }

    private boolean evaluateString(PacketRecord packet) {
        String target = String.valueOf(literal).toLowerCase(Locale.ROOT);
        String fieldName = field.getName();

        if (fieldName.equals("direction") || fieldName.equals("traffic.direction")) {
            String dir = packet.getTrafficDirection() != null ? packet.getTrafficDirection().name() : "";
            String disp = packet.getTrafficDirection() != null ? packet.getTrafficDirection().getDisplay() : "";
            boolean matches = dir.equalsIgnoreCase(target) || disp.equalsIgnoreCase(target) || dir.toLowerCase(Locale.ROOT).contains(target);
            return operator == TokenType.NE ? !matches : matches;
        }

        String summary = packet.getSummary().toLowerCase(Locale.ROOT);
        String srcIp = packet.getSourceIp() != null ? packet.getSourceIp().toLowerCase(Locale.ROOT) : "";
        String dstIp = packet.getDestIp() != null ? packet.getDestIp().toLowerCase(Locale.ROOT) : "";
        String proto = packet.getProtocol().getDisplayName().toLowerCase(Locale.ROOT);
        String note = packet.getBookmarkNote().toLowerCase(Locale.ROOT);

        boolean found = summary.contains(target) || srcIp.contains(target) || dstIp.contains(target) || proto.contains(target) || note.contains(target);
        return operator == TokenType.NE ? !found : found;
    }

    @Override
    public String toString() {
        return field.getName() + " " + operator.name() + " " + literal;
    }
}
