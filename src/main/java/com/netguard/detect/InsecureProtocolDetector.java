package com.netguard.detect;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.model.Severity;

import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Defensive detector for cleartext and legacy protocols in transit (HTTP, FTP, Telnet, POP3, IMAP, SMTP).
 *
 * Implements a strict STARTTLS transition state machine:
 * 1. Do not mark a connection encrypted simply because a client sends STARTTLS/STLS/AUTH TLS.
 * 2. Track server acceptance (e.g. SMTP 220, POP3 +OK, IMAP OK, FTP 234).
 * 3. Track server rejection (e.g. SMTP 454/5xx, POP3 -ERR, IMAP NO/BAD). On rejection, connection reverts
 *    to cleartext and subsequent plaintext traffic remains inspectable.
 * 4. Only mark stream encrypted once TLS record framing (0x16 0x03) is observed following server acceptance.
 */
public final class InsecureProtocolDetector implements Detector {
    public static final String ID = "DET-INSECURE-PROTO";

    public enum UpgradeState {
        NONE,
        CLIENT_REQUESTED,
        SERVER_ACCEPTED,
        TLS_ACTIVE
    }

    private static final class StreamState {
        UpgradeState state = UpgradeState.NONE;
        long lastSeenTime;

        StreamState(long now) {
            this.lastSeenTime = now;
        }
    }

    // StreamKey -> StreamState
    private final Map<String, StreamState> streamStates = new HashMap<>();
    private final Map<String, Long> alertCooldowns = new HashMap<>();
    private static final long COOLDOWN_MS = 15000;
    private static final int MAX_TRACKED_STREAMS = 2000;

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Insecure Protocol Usage";
    }

    @Override
    public synchronized List<Alert> analyze(PacketRecord packet) {
        if (packet == null || packet.getSourceIp() == null || packet.getDestIp() == null) {
            return Collections.emptyList();
        }

        Protocol proto = packet.getProtocol();
        if (proto != Protocol.HTTP && proto != Protocol.FTP && proto != Protocol.TELNET &&
            proto != Protocol.SMTP && proto != Protocol.POP3 && proto != Protocol.IMAP) {
            return Collections.emptyList();
        }

        String streamKey = getStreamKey(packet);
        long now = System.currentTimeMillis();

        cleanupExpired(now);

        StreamState sState = streamStates.computeIfAbsent(streamKey, k -> new StreamState(now));
        sState.lastSeenTime = now;

        // Inspect payload for STARTTLS negotiation or TLS framing
        if (packet.getPayloadLength() > 0) {
            byte[] payload = packet.getPayloadBytes();

            // Check if TLS record layer framing (0x16 0x03) is present
            if (payload.length >= 5 && (payload[0] & 0xFF) == 0x16 && (payload[1] & 0xFF) == 0x03) {
                if (sState.state == UpgradeState.SERVER_ACCEPTED || sState.state == UpgradeState.CLIENT_REQUESTED) {
                    sState.state = UpgradeState.TLS_ACTIVE;
                    return Collections.emptyList();
                }
            }

            int sampleLen = Math.min(payload.length, 256);
            String text = new String(payload, 0, sampleLen, StandardCharsets.US_ASCII).toUpperCase(Locale.ROOT);

            // 1. Client upgrade request
            if (isClientUpgradeRequest(text, proto)) {
                sState.state = UpgradeState.CLIENT_REQUESTED;
            }
            // 2. Server upgrade acceptance
            else if (sState.state == UpgradeState.CLIENT_REQUESTED && isServerUpgradeAccepted(text, proto)) {
                sState.state = UpgradeState.SERVER_ACCEPTED;
            }
            // 3. Server upgrade rejection
            else if (sState.state == UpgradeState.CLIENT_REQUESTED && isServerUpgradeRejected(text, proto)) {
                sState.state = UpgradeState.NONE; // Plaintext remains active!
            }
        }

        // If TLS handshake has actively begun on this stream, do not alert
        if (sState.state == UpgradeState.TLS_ACTIVE) {
            return Collections.emptyList();
        }

        // Apply cooldown per protocol & endpoint pair
        String alertKey = proto.name() + ":" + packet.getDestIp() + ":" + packet.getDestPort();
        Long lastAlert = alertCooldowns.get(alertKey);
        if (lastAlert != null && now - lastAlert < COOLDOWN_MS) {
            return Collections.emptyList();
        }

        alertCooldowns.put(alertKey, now);

        Severity severity = (proto == Protocol.TELNET || proto == Protocol.FTP) ? Severity.MEDIUM : Severity.LOW;
        String title = "Insecure " + proto.getDisplayName() + " Traffic Observed";
        String desc = String.format("Observed unencrypted %s communication between %s and %s:%d.",
                proto.getDisplayName(), packet.getSourceIp(), packet.getDestIp(), packet.getDestPort());

        String explanation = switch (proto) {
            case TELNET -> "Telnet transmits all data, commands, and credentials unencrypted over TCP port 23.";
            case FTP -> "Standard FTP control and data channels are unencrypted, leaving transferred files and commands vulnerable to passive interception.";
            case HTTP -> "Unencrypted HTTP traffic allows network observers to view requested URLs, page content, cookies, and session headers.";
            case SMTP -> "Cleartext SMTP transmits email headers and body text across the network without transport security.";
            case POP3 -> "Unencrypted POP3 allows eavesdroppers to intercept downloaded email messages and metadata.";
            case IMAP -> "Unencrypted IMAP allows network eavesdroppers to inspect mailbox operations and message contents.";
            default -> "Legacy cleartext protocol detected in transit.";
        };

        String remediation = switch (proto) {
            case TELNET -> "Decommission Telnet service and migrate to SSH (Secure Shell).";
            case FTP -> "Migrate to SFTP (SSH File Transfer Protocol) or FTPS (FTP over TLS).";
            case HTTP -> "Enable HTTPS (TLS 1.2 or TLS 1.3) and redirect all HTTP traffic.";
            case SMTP -> "Enforce STARTTLS on port 587 or configure SMTPS on port 465.";
            case POP3 -> "Configure POP3 over TLS (POP3S) on port 995.";
            case IMAP -> "Configure IMAP over TLS (IMAPS) on port 993.";
            default -> "Enforce modern transport layer encryption (TLS 1.2+).";
        };

        Alert alert = new Alert(
                UUID.randomUUID().toString(),
                packet.getSessionId(),
                severity,
                ID,
                title,
                desc,
                explanation,
                remediation,
                packet.getId(),
                packet.getTimestamp()
        );

        return List.of(alert);
    }

    private boolean isClientUpgradeRequest(String text, Protocol proto) {
        if (proto == Protocol.SMTP && (text.startsWith("STARTTLS") || text.contains("\r\nSTARTTLS"))) return true;
        if (proto == Protocol.POP3 && (text.startsWith("STLS") || text.contains("\r\nSTLS"))) return true;
        if (proto == Protocol.IMAP && (text.contains("STARTTLS"))) return true;
        if (proto == Protocol.FTP && (text.startsWith("AUTH TLS") || text.startsWith("AUTH SSL") || text.contains("\r\nAUTH TLS"))) return true;
        return false;
    }

    private boolean isServerUpgradeAccepted(String text, Protocol proto) {
        if (proto == Protocol.SMTP && (text.startsWith("220 ") || text.startsWith("220-"))) return true;
        if (proto == Protocol.POP3 && text.startsWith("+OK")) return true;
        if (proto == Protocol.IMAP && (text.contains(" OK ") || text.contains(" OK\r\n"))) return true;
        if (proto == Protocol.FTP && text.startsWith("234")) return true;
        return false;
    }

    private boolean isServerUpgradeRejected(String text, Protocol proto) {
        if (proto == Protocol.SMTP && (text.startsWith("454 ") || text.startsWith("500 ") || text.startsWith("502 ") || text.startsWith("504 "))) return true;
        if (proto == Protocol.POP3 && text.startsWith("-ERR")) return true;
        if (proto == Protocol.IMAP && (text.contains(" NO ") || text.contains(" BAD "))) return true;
        if (proto == Protocol.FTP && (text.startsWith("500 ") || text.startsWith("502 ") || text.startsWith("504 ") || text.startsWith("534 "))) return true;
        return false;
    }

    private String getStreamKey(PacketRecord p) {
        String ip1 = p.getSourceIp() != null ? p.getSourceIp() : "";
        String ip2 = p.getDestIp() != null ? p.getDestIp() : "";
        int p1 = p.getSourcePort() != null ? p.getSourcePort() : 0;
        int p2 = p.getDestPort() != null ? p.getDestPort() : 0;
        if (ip1.compareTo(ip2) > 0 || (ip1.equals(ip2) && p1 > p2)) {
            return ip2 + ":" + p2 + "<->" + ip1 + ":" + p1;
        }
        return ip1 + ":" + p1 + "<->" + ip2 + ":" + p2;
    }

    private void cleanupExpired(long now) {
        if (streamStates.size() > MAX_TRACKED_STREAMS) {
            long cutoff = now - 300_000; // 5 min idle
            streamStates.entrySet().removeIf(e -> e.getValue().lastSeenTime < cutoff);
        }
    }

    @Override
    public synchronized void reset() {
        streamStates.clear();
        alertCooldowns.clear();
    }
}
