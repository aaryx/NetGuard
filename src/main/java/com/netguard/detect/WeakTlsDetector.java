package com.netguard.detect;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.model.Severity;
import com.netguard.parser.TlsHandshakeReassembler;
import com.netguard.parser.TlsHelloParser;

import java.util.*;

/**
 * Defensive detector for deprecated and cryptographically weak TLS/SSL versions
 * (SSL 3.0, TLS 1.0, and TLS 1.1 - RFC 8996).
 *
 * Implements strict TLS 1.3 compliance:
 * - Checks supported_versions extension (0x002b) so TLS 1.3 handshakes with legacy 0x0303
 *   are NEVER incorrectly flagged as weak TLS.
 * - Supports bounded reassembly of split TLS ClientHello/ServerHello records across TCP segments.
 * - Distinguishes server negotiation (HIGH severity) from client offers (MEDIUM severity).
 */
public final class WeakTlsDetector implements Detector {
    public static final String ID = "DET-WEAK-TLS";

    private final TlsHandshakeReassembler reassembler = new TlsHandshakeReassembler();
    private final Map<String, Long> alertCooldowns = new HashMap<>();
    private static final long COOLDOWN_MS = 10000;

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Weak TLS/SSL Version";
    }

    @Override
    public List<Alert> analyze(PacketRecord packet) {
        if (packet == null || packet.getPayloadLength() <= 0) {
            return Collections.emptyList();
        }
        boolean isTlsCandidate = (packet.getProtocol() == Protocol.TLS) ||
                (packet.getProtocol() == Protocol.TCP && (
                        (packet.getSourcePort() != null && (packet.getSourcePort() == 443 || packet.getSourcePort() == 8443)) ||
                        (packet.getDestPort() != null && (packet.getDestPort() == 443 || packet.getDestPort() == 8443)) ||
                        reassembler.getPendingFlowCount() > 0
                ));
        if (!isTlsCandidate) {
            return Collections.emptyList();
        }

        TlsHelloParser.TlsHelloInfo tls = reassembler.processPacket(packet);
        if (tls == null) {
            return Collections.emptyList();
        }

        long now = System.currentTimeMillis();
        String flowKey = packet.getSourceIp() + "->" + packet.getDestIp();

        if (tls.isServerHello()) {
            Integer negotiated = tls.getNegotiatedVersion();
            if (negotiated != null && isDeprecatedVersion(negotiated)) {
                String key = "SERVER-WEAK:" + flowKey + ":" + negotiated;
                if (checkCooldown(key, now)) {
                    String vName = TlsHelloParser.formatTlsVersion(negotiated);
                    return List.of(new Alert(
                            UUID.randomUUID().toString(),
                            packet.getSessionId(),
                            Severity.HIGH,
                            ID,
                            "Deprecated TLS Version Negotiated: " + vName,
                            String.format("Server selected %s for TLS handshake with %s.", vName, packet.getDestIp()),
                            "SSL 3.0, TLS 1.0, and TLS 1.1 have known cryptographic vulnerabilities (e.g. POODLE, BEAST) and are deprecated under IETF RFC 8996.",
                            "Disable TLS 1.0 and TLS 1.1 on the server. Enforce TLS 1.2 or TLS 1.3.",
                            packet.getId(),
                            packet.getTimestamp()
                    ));
                }
            }
        } else if (tls.isClientHello()) {
            // Check if client is ONLY offering weak versions (does not offer TLS 1.2 or TLS 1.3)
            List<Integer> offered = tls.getSupportedVersions();
            boolean offersModernTls = false;

            if (!offered.isEmpty()) {
                for (int v : offered) {
                    if (v >= 0x0303) { // TLS 1.2 (0x0303) or TLS 1.3 (0x0304)
                        offersModernTls = true;
                        break;
                    }
                }
            } else {
                // If supported_versions extension is absent, legacy version in ClientHello is the max version offered
                if (tls.getLegacyVersion() >= 0x0303) {
                    offersModernTls = true;
                }
            }

            if (!offersModernTls && isDeprecatedVersion(tls.getLegacyVersion())) {
                String vName = TlsHelloParser.formatTlsVersion(tls.getLegacyVersion());
                String key = "CLIENT-WEAK:" + flowKey + ":" + tls.getLegacyVersion();
                if (checkCooldown(key, now)) {
                    return List.of(new Alert(
                            UUID.randomUUID().toString(),
                            packet.getSessionId(),
                            Severity.MEDIUM,
                            ID,
                            "Client Offering Only Legacy TLS: " + vName,
                            String.format("Client at %s initiated TLS ClientHello offering max version %s.", packet.getSourceIp(), vName),
                            "Client system does not support or advertise modern TLS 1.2+ cipher suites.",
                            "Update client software, operating system libraries, or JVM configuration to enable TLS 1.2 and TLS 1.3.",
                            packet.getId(),
                            packet.getTimestamp()
                    ));
                }
            }
        }

        return Collections.emptyList();
    }

    private boolean isDeprecatedVersion(int version) {
        return version == 0x0300 || version == 0x0301 || version == 0x0302; // SSL 3.0, TLS 1.0, TLS 1.1
    }

    private boolean checkCooldown(String key, long now) {
        Long last = alertCooldowns.get(key);
        if (last == null || now - last > COOLDOWN_MS) {
            alertCooldowns.put(key, now);
            return true;
        }
        return false;
    }

    @Override
    public synchronized void reset() {
        alertCooldowns.clear();
    }
}
