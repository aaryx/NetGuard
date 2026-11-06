package com.netguard.detect;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.model.Severity;
import com.netguard.privacy.CredentialRedactor;

import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Defensive heuristic detector for exposed cleartext credentials across application protocols
 * (HTTP Basic Auth, form password submissions, JSON credentials, FTP USER/PASS, POP3, IMAP, SMTP).
 *
 * Guarantees:
 * - Alerts NEVER contain recovered passwords or secret tokens.
 * - Inspects bounded initial payload slice.
 * - Suggests encrypted alternatives (HTTPS, SFTP, SSH, TLS-wrapped mail).
 */
public final class CleartextCredentialDetector implements Detector {
    public static final String ID = "DET-CLEARTEXT-CRED";

    // Track recently alerted endpoints to apply cooldown and avoid redundant alerts
    private final Map<String, Long> alertCooldowns = new HashMap<>();
    private static final long COOLDOWN_MS = 5000;

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Cleartext Credential Exposure";
    }

    @Override
    public List<Alert> analyze(PacketRecord packet) {
        if (packet == null || packet.getPayloadLength() <= 0) {
            return Collections.emptyList();
        }

        byte[] payload = packet.getPayloadBytes();
        int inspectLen = Math.min(payload.length, 4096); // Bounded inspection
        String text = new String(payload, 0, inspectLen, StandardCharsets.ISO_8859_1);

        List<Alert> alerts = new ArrayList<>();
        String flowKey = packet.getSourceIp() + "->" + packet.getDestIp() + ":" + packet.getDestPort();
        long now = System.currentTimeMillis();

        // 1. HTTP Basic Auth
        if (text.contains("Authorization: Basic") || text.contains("authorization: basic") ||
            text.contains("Proxy-Authorization: Basic") || text.contains("proxy-authorization: basic")) {
            if (checkCooldown("HTTP-BASIC:" + flowKey, now)) {
                alerts.add(createAlert(packet, "HTTP Basic Authentication Observed",
                        "Observed unencrypted HTTP Basic Authorization header in transit.",
                        "HTTP Basic authentication transmits Base64-encoded credentials without encryption, allowing passive eavesdroppers on the local network segment to capture usernames and passwords.",
                        "Migrate to HTTPS (TLS 1.2+). Never submit credentials over plain HTTP. Ensure strict HSTS is enabled."));
            }
        }

        // 2. HTTP Form Fields / URL query
        if (containsFormPassword(text)) {
            if (checkCooldown("HTTP-FORM:" + flowKey, now)) {
                alerts.add(createAlert(packet, "Cleartext Form Password Field Submitted",
                        "Observed plaintext form field named 'password', 'pass', or 'pwd' in HTTP payload.",
                        "Form submission transmitted cleartext password parameters across the network without transport layer encryption.",
                        "Enforce HTTPS across all login and authentication web endpoints."));
            }
        }

        // 3. JSON password fields
        if (containsJsonPassword(text)) {
            if (checkCooldown("JSON-PWD:" + flowKey, now)) {
                alerts.add(createAlert(packet, "Cleartext JSON Credential Payload",
                        "Observed JSON authentication payload containing credential field.",
                        "Application REST API or JSON service transmitted credentials over an unencrypted connection.",
                        "Configure API gateways and endpoints to reject non-TLS HTTP traffic."));
            }
        }

        // 4. FTP USER and PASS
        if (packet.getProtocol() == Protocol.FTP || (packet.getDestPort() != null && packet.getDestPort() == 21)) {
            if (text.startsWith("PASS ") || text.contains("\r\nPASS ") || text.contains("\nPASS ")) {
                if (checkCooldown("FTP-PASS:" + flowKey, now)) {
                    alerts.add(createAlert(packet, "Cleartext FTP Password Transmitted",
                            "Observed unencrypted FTP PASS command on control port.",
                            "Standard FTP transmits account passwords across the network in cleartext.",
                            "Replace legacy FTP with SFTP (SSH File Transfer Protocol) or FTPS with explicit TLS."));
                }
            }
        }

        // 5. POP3 USER / PASS
        if (packet.getProtocol() == Protocol.POP3 || (packet.getDestPort() != null && packet.getDestPort() == 110)) {
            if (text.startsWith("PASS ") || text.contains("\r\nPASS ") || text.startsWith("AUTH PLAIN") || text.startsWith("AUTH LOGIN")) {
                if (checkCooldown("POP3-PASS:" + flowKey, now)) {
                    alerts.add(createAlert(packet, "Cleartext POP3 Credentials",
                            "Observed unencrypted POP3 authentication command.",
                            "POP3 credentials sent in cleartext without TLS.",
                            "Use POP3S (port 995) or enable STLS negotiation before transmitting credentials."));
                }
            }
        }

        // 6. IMAP LOGIN
        if (packet.getProtocol() == Protocol.IMAP || (packet.getDestPort() != null && packet.getDestPort() == 143)) {
            if (text.contains(" LOGIN ") || text.contains(" AUTHENTICATE PLAIN")) {
                if (checkCooldown("IMAP-LOGIN:" + flowKey, now)) {
                    alerts.add(createAlert(packet, "Cleartext IMAP Authentication",
                            "Observed unencrypted IMAP LOGIN command.",
                            "IMAP authentication command transmitted credentials across the network in cleartext.",
                            "Use IMAPS (port 993) or enforce STARTTLS before authentication."));
                }
            }
        }

        // 7. SMTP AUTH
        if (packet.getProtocol() == Protocol.SMTP || (packet.getDestPort() != null && (packet.getDestPort() == 25 || packet.getDestPort() == 587))) {
            if (text.startsWith("AUTH PLAIN") || text.startsWith("AUTH LOGIN") || text.contains("\r\nAUTH PLAIN") || text.contains("\r\nAUTH LOGIN")) {
                if (checkCooldown("SMTP-AUTH:" + flowKey, now)) {
                    alerts.add(createAlert(packet, "Cleartext SMTP Authentication",
                            "Observed unencrypted SMTP AUTH command.",
                            "Mail submission credentials transmitted prior to or without TLS encryption.",
                            "Enforce STARTTLS on SMTP submission port 587 or use SMTPS port 465."));
                }
            }
        }

        // 8. Telnet credential prompt heuristic
        if (packet.getProtocol() == Protocol.TELNET || (packet.getDestPort() != null && packet.getDestPort() == 23)) {
            String lower = text.toLowerCase(Locale.ROOT);
            if (lower.contains("login:") || lower.contains("password:") || lower.contains("username:")) {
                if (checkCooldown("TELNET-PROMPT:" + flowKey, now)) {
                    alerts.add(createAlert(packet, "Telnet Authentication Banner/Prompt",
                            "Observed Telnet interactive authentication prompt.",
                            "Telnet is an inherently unencrypted protocol where all keystrokes and credentials are sent in cleartext.",
                            "Decommission Telnet service and migrate to SSH (Secure Shell)."));
                }
            }
        }

        return alerts;
    }

    private boolean containsFormPassword(String text) {
        String lower = text.toLowerCase(Locale.ROOT);
        return lower.contains("password=") || lower.contains("passwd=") ||
               lower.contains("pass=") || lower.contains("&pwd=");
    }

    private boolean containsJsonPassword(String text) {
        String lower = text.toLowerCase(Locale.ROOT);
        return lower.contains("\"password\"") || lower.contains("\"passwd\"") || lower.contains("\"pwd\"");
    }

    private boolean checkCooldown(String key, long now) {
        Long last = alertCooldowns.get(key);
        if (last == null || now - last > COOLDOWN_MS) {
            alertCooldowns.put(key, now);
            return true;
        }
        return false;
    }

    private Alert createAlert(PacketRecord packet, String title, String safeDesc, String explanation, String remediation) {
        return new Alert(
                UUID.randomUUID().toString(),
                packet.getSessionId(),
                Severity.HIGH,
                ID,
                title,
                safeDesc,
                explanation,
                remediation,
                packet.getId(),
                packet.getTimestamp()
        );
    }

    @Override
    public synchronized void reset() {
        alertCooldowns.clear();
    }
}
