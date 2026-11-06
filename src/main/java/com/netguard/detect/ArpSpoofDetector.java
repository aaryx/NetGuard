package com.netguard.detect;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.model.Severity;

import java.util.*;

/**
 * Defensive heuristic detector for ARP cache poisoning / spoofing attempts.
 *
 * Tracks IPv4-to-MAC bindings extracted from ARP messages.
 * Flags MAC address changes for an established IP, noting legitimate causes such as
 * DHCP reassignment, server failover, or NIC replacement alongside malicious spoofing.
 */
public final class ArpSpoofDetector implements Detector {
    public static final String ID = "DET-ARP-SPOOF";

    private static final class BindingRecord {
        final String macAddress;
        long lastSeenTime;

        BindingRecord(String macAddress, long lastSeenTime) {
            this.macAddress = macAddress;
            this.lastSeenTime = lastSeenTime;
        }
    }

    private final Map<String, BindingRecord> arpBindings = new HashMap<>();
    private final Map<String, Long> alertCooldowns = new HashMap<>();
    private final long bindingTtlMillis;
    private final long cooldownMillis;

    public ArpSpoofDetector() {
        this(300_000, 30_000); // 5 minute TTL, 30s cooldown
    }

    public ArpSpoofDetector(long bindingTtlMillis, long cooldownMillis) {
        this.bindingTtlMillis = bindingTtlMillis;
        this.cooldownMillis = cooldownMillis;
    }

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "ARP Poisoning / Binding Change";
    }

    @Override
    public synchronized List<Alert> analyze(PacketRecord packet) {
        if (packet == null || packet.getProtocol() != Protocol.ARP) {
            return Collections.emptyList();
        }

        // Must extract sender IP and sender MAC from parsed ARP fields
        String senderIp = packet.getSourceIp();
        String senderMac = packet.getSourceMac();

        // Ignore unspecified or broadcast sender IP/MAC
        if (senderIp == null || senderIp.isBlank() || "0.0.0.0".equals(senderIp) ||
            senderMac == null || senderMac.isBlank() || "00:00:00:00:00:00".equalsIgnoreCase(senderMac) ||
            "ff:ff:ff:ff:ff:ff".equalsIgnoreCase(senderMac)) {
            return Collections.emptyList();
        }

        long now = packet.getTimestamp().toEpochMilli();

        // Bounded state maintenance
        if (arpBindings.size() > 1000) {
            long cutoff = now - bindingTtlMillis;
            arpBindings.entrySet().removeIf(e -> e.getValue().lastSeenTime < cutoff);
        }

        BindingRecord existing = arpBindings.get(senderIp);
        if (existing == null) {
            arpBindings.put(senderIp, new BindingRecord(senderMac, now));
            return Collections.emptyList();
        }

        // Check if MAC address changed for this IP
        if (!existing.macAddress.equalsIgnoreCase(senderMac)) {
            // Check if existing record expired
            if (now - existing.lastSeenTime > bindingTtlMillis) {
                // Expired binding, safely update
                arpBindings.put(senderIp, new BindingRecord(senderMac, now));
                return Collections.emptyList();
            }

            Long lastAlert = alertCooldowns.get(senderIp);
            if (lastAlert == null || now - lastAlert > cooldownMillis) {
                alertCooldowns.put(senderIp, now);

                String oldMac = existing.macAddress;
                // Update binding
                arpBindings.put(senderIp, new BindingRecord(senderMac, now));

                String safeDesc = String.format("IP %s changed hardware binding from %s to %s.",
                        senderIp, oldMac, senderMac);
                String explanation = "An ARP reply or gratuitous ARP announced a new MAC address for an existing IP. While this can indicate malicious ARP cache poisoning (MITM attack), it can also be caused by DHCP reassignment, high-availability router failover (e.g. VRRP/CARP), or device replacement.";
                String remediation = "Verify whether router failover or network maintenance took place. Enable Dynamic ARP Inspection (DAI) on managed switches or inspect host ARP tables.";

                Alert alert = new Alert(
                        UUID.randomUUID().toString(),
                        packet.getSessionId(),
                        Severity.HIGH,
                        ID,
                        "ARP Binding Changed (Possible ARP Spoofing)",
                        safeDesc,
                        explanation,
                        remediation,
                        packet.getId(),
                        packet.getTimestamp()
                );
                return List.of(alert);
            }
        } else {
            // Refresh timestamp
            existing.lastSeenTime = now;
        }

        return Collections.emptyList();
    }

    @Override
    public synchronized void reset() {
        arpBindings.clear();
        alertCooldowns.clear();
    }
}
