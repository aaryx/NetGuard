package com.netguard.model;

/**
 * Recognized network protocol classifications in NetGuard.
 */
public enum Protocol {
    HTTP("HTTP", "Hypertext Transfer Protocol"),
    TLS("HTTPS/TLS", "Transport Layer Security"),
    FTP("FTP", "File Transfer Protocol"),
    TELNET("TELNET", "Telnet Remote Terminal Protocol"),
    SMTP("SMTP", "Simple Mail Transfer Protocol"),
    POP3("POP3", "Post Office Protocol v3"),
    IMAP("IMAP", "Internet Message Access Protocol"),
    SSH("SSH", "Secure Shell Protocol"),
    DNS("DNS", "Domain Name System"),
    ARP("ARP", "Address Resolution Protocol"),
    ICMP("ICMP", "Internet Control Message Protocol"),
    TCP("TCP", "Transmission Control Protocol"),
    UDP("UDP", "User Datagram Protocol"),
    OTHER("OTHER", "Other Protocol");

    private final String displayName;
    private final String description;

    Protocol(String displayName, String description) {
        this.displayName = displayName;
        this.description = description;
    }

    public String getDisplayName() {
        return displayName;
    }

    public String getDescription() {
        return description;
    }

    @Override
    public String toString() {
        return displayName;
    }
}
