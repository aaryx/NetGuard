package com.netguard.filter;

import java.util.*;

/**
 * Registry of supported display filter fields, valid operators, and data types.
 */
public final class FieldDefinition {

    public enum FieldType {
        IP_ADDRESS,
        PORT,
        NUMBER,
        BOOLEAN,
        PROTOCOL,
        SEVERITY,
        STRING
    }

    private final String name;
    private final FieldType type;
    private final String description;
    private final Set<TokenType> allowedOperators;

    public FieldDefinition(String name, FieldType type, String description, TokenType... allowedOps) {
        this.name = name.toLowerCase(Locale.ROOT);
        this.type = type;
        this.description = description;
        this.allowedOperators = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(allowedOps)));
    }

    public String getName() {
        return name;
    }

    public FieldType getType() {
        return type;
    }

    public String getDescription() {
        return description;
    }

    public boolean isOperatorAllowed(TokenType op) {
        return allowedOperators.contains(op);
    }

    // Static registry
    private static final Map<String, FieldDefinition> REGISTRY = new LinkedHashMap<>();

    static {
        register(new FieldDefinition("ip.src", FieldType.IP_ADDRESS, "Source IPv4 or IPv6 address",
                TokenType.EQ, TokenType.NE, TokenType.CONTAINS));
        register(new FieldDefinition("ip.dst", FieldType.IP_ADDRESS, "Destination IPv4 or IPv6 address",
                TokenType.EQ, TokenType.NE, TokenType.CONTAINS));
        register(new FieldDefinition("ip.addr", FieldType.IP_ADDRESS, "Source or destination IP address",
                TokenType.EQ, TokenType.NE, TokenType.CONTAINS));

        register(new FieldDefinition("tcp.port", FieldType.PORT, "TCP source or destination port",
                TokenType.EQ, TokenType.NE, TokenType.LT, TokenType.LE, TokenType.GT, TokenType.GE));
        register(new FieldDefinition("tcp.srcport", FieldType.PORT, "TCP source port",
                TokenType.EQ, TokenType.NE, TokenType.LT, TokenType.LE, TokenType.GT, TokenType.GE));
        register(new FieldDefinition("tcp.dstport", FieldType.PORT, "TCP destination port",
                TokenType.EQ, TokenType.NE, TokenType.LT, TokenType.LE, TokenType.GT, TokenType.GE));

        register(new FieldDefinition("udp.port", FieldType.PORT, "UDP source or destination port",
                TokenType.EQ, TokenType.NE, TokenType.LT, TokenType.LE, TokenType.GT, TokenType.GE));
        register(new FieldDefinition("udp.srcport", FieldType.PORT, "UDP source port",
                TokenType.EQ, TokenType.NE, TokenType.LT, TokenType.LE, TokenType.GT, TokenType.GE));
        register(new FieldDefinition("udp.dstport", FieldType.PORT, "UDP destination port",
                TokenType.EQ, TokenType.NE, TokenType.LT, TokenType.LE, TokenType.GT, TokenType.GE));

        register(new FieldDefinition("port", FieldType.PORT, "Any TCP or UDP port",
                TokenType.EQ, TokenType.NE, TokenType.LT, TokenType.LE, TokenType.GT, TokenType.GE));

        register(new FieldDefinition("protocol", FieldType.PROTOCOL, "Application or transport protocol (e.g. DNS, HTTP, TLS, TCP)",
                TokenType.EQ, TokenType.NE));

        register(new FieldDefinition("frame.len", FieldType.NUMBER, "Packet on-the-wire length in bytes",
                TokenType.EQ, TokenType.NE, TokenType.LT, TokenType.LE, TokenType.GT, TokenType.GE));
        register(new FieldDefinition("payload.len", FieldType.NUMBER, "Payload length in bytes",
                TokenType.EQ, TokenType.NE, TokenType.LT, TokenType.LE, TokenType.GT, TokenType.GE));

        register(new FieldDefinition("tcp.flags.syn", FieldType.BOOLEAN, "TCP SYN flag is set",
                TokenType.EQ, TokenType.NE));
        register(new FieldDefinition("tcp.flags.ack", FieldType.BOOLEAN, "TCP ACK flag is set",
                TokenType.EQ, TokenType.NE));
        register(new FieldDefinition("tcp.flags.fin", FieldType.BOOLEAN, "TCP FIN flag is set",
                TokenType.EQ, TokenType.NE));
        register(new FieldDefinition("tcp.flags.rst", FieldType.BOOLEAN, "TCP RST flag is set",
                TokenType.EQ, TokenType.NE));
        register(new FieldDefinition("tcp.flags.psh", FieldType.BOOLEAN, "TCP PSH flag is set",
                TokenType.EQ, TokenType.NE));
        register(new FieldDefinition("tcp.flags.urg", FieldType.BOOLEAN, "TCP URG flag is set",
                TokenType.EQ, TokenType.NE));

        register(new FieldDefinition("alert.severity", FieldType.SEVERITY, "Alert severity (INFO, LOW, MEDIUM, HIGH, CRITICAL)",
                TokenType.EQ, TokenType.NE, TokenType.LT, TokenType.LE, TokenType.GT, TokenType.GE));

        register(new FieldDefinition("bookmarked", FieldType.BOOLEAN, "Packet is bookmarked by analyst",
                TokenType.EQ, TokenType.NE));
        register(new FieldDefinition("is.bookmarked", FieldType.BOOLEAN, "Packet is bookmarked alias",
                TokenType.EQ, TokenType.NE));

        register(new FieldDefinition("dns.query", FieldType.STRING, "DNS query domain name",
                TokenType.CONTAINS, TokenType.EQ, TokenType.NE));
        register(new FieldDefinition("dns.domain", FieldType.STRING, "DNS domain name alias for dns.query",
                TokenType.CONTAINS, TokenType.EQ, TokenType.NE));
        register(new FieldDefinition("dns.rcode", FieldType.STRING, "DNS response code (NOERROR, NXDOMAIN, etc.)",
                TokenType.CONTAINS, TokenType.EQ, TokenType.NE));

        register(new FieldDefinition("direction", FieldType.STRING, "Traffic direction (INCOMING, OUTGOING, LOCAL_TO_LOCAL, TRANSIT_OR_UNKNOWN)",
                TokenType.CONTAINS, TokenType.EQ, TokenType.NE));
        register(new FieldDefinition("traffic.direction", FieldType.STRING, "Alias for direction",
                TokenType.CONTAINS, TokenType.EQ, TokenType.NE));

        register(new FieldDefinition("text", FieldType.STRING, "Free text matching summary or addresses",
                TokenType.CONTAINS, TokenType.EQ, TokenType.NE));
    }

    private static void register(FieldDefinition def) {
        REGISTRY.put(def.getName(), def);
    }

    public static FieldDefinition get(String name) {
        if (name == null) return null;
        return REGISTRY.get(name.toLowerCase(Locale.ROOT));
    }

    public static boolean isField(String name) {
        if (name == null) return false;
        return REGISTRY.containsKey(name.toLowerCase(Locale.ROOT));
    }

    public static Collection<FieldDefinition> getAllFields() {
        return Collections.unmodifiableCollection(REGISTRY.values());
    }

    public static List<String> getSuggestions(String prefix) {
        String clean = (prefix != null) ? prefix.toLowerCase(Locale.ROOT).trim() : "";
        List<String> list = new ArrayList<>();
        for (String field : REGISTRY.keySet()) {
            if (field.startsWith(clean)) {
                list.add(field);
            }
        }
        return list;
    }
}
