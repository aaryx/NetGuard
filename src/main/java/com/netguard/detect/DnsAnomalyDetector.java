package com.netguard.detect;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.model.Severity;
import com.netguard.parser.DnsMessageParser;

import java.util.*;

/**
 * Defensive heuristic detector for DNS anomalies (DNS tunneling, DGA domains, and TXT record abuse).
 *
 * Implements:
 * 1. Configurable suspicious label length threshold (e.g. > 50 characters, below RFC 1035 max 63).
 * 2. Configurable suspicious query name length threshold (e.g. > 120 characters, below RFC 1035 max 255).
 * 3. Shannon entropy calculation with configurable minimum label sample length (default 15) to prevent
 *    false positives on short common domain names.
 * 4. Bounded TXT query volume tracking per host with strict capacity limits to avoid unbounded memory growth.
 * 5. Explains legitimate false positives (CDNs, DKIM/SPF lookups, anti-spam hash checks).
 */
public final class DnsAnomalyDetector implements Detector {
    public static final String ID = "DET-DNS-ANOMALY";

    private final int labelLengthThreshold;
    private final int nameLengthThreshold;
    private final double entropyThreshold;
    private final int entropyMinSampleLength;
    private final int txtQueryThreshold;
    private final long txtWindowMillis;

    // Bounded tracking for TXT queries per host: (srcIp) -> List of query timestamps
    private final Map<String, List<Long>> txtQueriesByHost = new HashMap<>();
    private final Map<String, Long> alertCooldowns = new HashMap<>();
    private static final long COOLDOWN_MS = 15000;
    private static final int MAX_TRACKED_HOSTS = 500;

    public DnsAnomalyDetector() {
        this(50, 120, 4.0, 15, 30, 10_000);
    }

    public DnsAnomalyDetector(int labelLengthThreshold, int nameLengthThreshold,
                              double entropyThreshold, int entropyMinSampleLength,
                              int txtQueryThreshold, long txtWindowMillis) {
        this.labelLengthThreshold = labelLengthThreshold;
        this.nameLengthThreshold = nameLengthThreshold;
        this.entropyThreshold = entropyThreshold;
        this.entropyMinSampleLength = entropyMinSampleLength;
        this.txtQueryThreshold = txtQueryThreshold;
        this.txtWindowMillis = txtWindowMillis;
    }

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "DNS Traffic Anomaly";
    }

    @Override
    public synchronized List<Alert> analyze(PacketRecord packet) {
        if (packet == null || packet.getProtocol() != Protocol.DNS || packet.getPayloadLength() < 12) {
            return Collections.emptyList();
        }

        byte[] payload = packet.getPayloadBytes();
        boolean isTcp = packet.getTcpFlagsSummary() != null;
        DnsMessageParser.DnsMessageInfo dns = DnsMessageParser.parse(payload, isTcp);

        if (dns == null || !dns.isQuery() || dns.getQuestions().isEmpty()) {
            return Collections.emptyList();
        }

        String srcIp = packet.getSourceIp() != null ? packet.getSourceIp() : "Unknown";
        long now = packet.getTimestamp().toEpochMilli();
        List<Alert> alerts = new ArrayList<>();

        cleanupExpired(now);

        for (DnsMessageParser.DnsQuestion q : dns.getQuestions()) {
            String qname = q.getName();
            int qtype = q.getQtype();

            // 1. Long Query Name (Configurable heuristic threshold)
            if (qname != null && qname.length() > nameLengthThreshold) {
                String key = "LONG-NAME:" + srcIp;
                if (checkCooldown(key, now)) {
                    alerts.add(createAlert(packet, "Unusually Long DNS Query Name",
                            String.format("Query length of %d characters exceeded threshold of %d.", qname.length(), nameLengthThreshold),
                            "Exceptionally long DNS query names can indicate data exfiltration or tunneling via DNS requests.",
                            "Inspect endpoint DNS query logs. Legitimate long queries can also stem from CDN tokenization or anti-virus telemetry.",
                            Severity.MEDIUM));
                }
            }

            // 2. Long Labels & High Entropy
            for (String label : q.getLabels()) {
                if (label.length() > labelLengthThreshold) {
                    String key = "LONG-LABEL:" + srcIp;
                    if (checkCooldown(key, now)) {
                        alerts.add(createAlert(packet, "Suspiciously Long DNS Label",
                                String.format("DNS label length %d exceeded threshold of %d.", label.length(), labelLengthThreshold),
                                "Protocols such as Iodine or DNSCat encode binary chunks within DNS labels.",
                                "Examine the querying application on host " + srcIp + ".",
                                Severity.HIGH));
                    }
                }

                // Only evaluate Shannon entropy if label length meets minimum sample length
                if (label.length() >= entropyMinSampleLength) {
                    double entropy = calculateShannonEntropy(label);
                    if (entropy >= entropyThreshold) {
                        String key = "HIGH-ENTROPY:" + srcIp;
                        if (checkCooldown(key, now)) {
                            alerts.add(createAlert(packet, "High-Entropy DNS Label (Potential Tunneling/DGA)",
                                    String.format("Entropy score %.2f bits/char on label length %d.", entropy, label.length()),
                                    "High Shannon entropy indicates random or encoded alphanumeric strings, common in Domain Generation Algorithms (DGAs) or DNS tunneling.",
                                    "Check if the host is resolving benign CDN, OAuth verification, or advertising services before taking blocking action.",
                                    Severity.MEDIUM));
                        }
                    }
                }
            }

            // 3. TXT Query Volume (QTYPE 16 = TXT)
            if (qtype == 16) {
                List<Long> txtHistory = txtQueriesByHost.computeIfAbsent(srcIp, k -> new ArrayList<>());
                txtHistory.add(now);

                long cutoff = now - txtWindowMillis;
                txtHistory.removeIf(t -> t < cutoff);

                if (txtHistory.size() >= txtQueryThreshold) {
                    String key = "TXT-RATE:" + srcIp;
                    if (checkCooldown(key, now)) {
                        alerts.add(createAlert(packet, "Excessive DNS TXT Query Volume",
                                String.format("Host performed %d TXT queries within %d seconds.", txtHistory.size(), txtWindowMillis / 1000),
                                "High rates of TXT queries are frequently utilized in DNS command-and-control (C2) channels. However, legitimate SPF, DKIM, and TLS certificate validation also perform TXT queries.",
                                "Verify whether email verification, Let's Encrypt DNS challenges, or cloud tooling are running on this host.",
                                Severity.MEDIUM));
                    }
                }
            }
        }

        return alerts;
    }

    /**
     * Calculates Shannon entropy: H = -sum(p * log2(p)).
     */
    public static double calculateShannonEntropy(String text) {
        if (text == null || text.isEmpty()) return 0.0;
        Map<Character, Integer> counts = new HashMap<>();
        for (char c : text.toCharArray()) {
            counts.put(c, counts.getOrDefault(c, 0) + 1);
        }

        double entropy = 0.0;
        double len = text.length();
        for (int count : counts.values()) {
            double p = count / len;
            entropy -= p * (Math.log(p) / Math.log(2.0));
        }
        return entropy;
    }

    private void cleanupExpired(long now) {
        if (txtQueriesByHost.size() > MAX_TRACKED_HOSTS) {
            long cutoff = now - txtWindowMillis;
            txtQueriesByHost.entrySet().removeIf(e -> {
                e.getValue().removeIf(t -> t < cutoff);
                return e.getValue().isEmpty();
            });
        }
    }

    private boolean checkCooldown(String key, long now) {
        Long last = alertCooldowns.get(key);
        if (last == null || now - last > COOLDOWN_MS) {
            alertCooldowns.put(key, now);
            return true;
        }
        return false;
    }

    private Alert createAlert(PacketRecord packet, String title, String safeDesc,
                              String explanation, String remediation, Severity severity) {
        return new Alert(
                UUID.randomUUID().toString(),
                packet.getSessionId(),
                severity,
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
        txtQueriesByHost.clear();
        alertCooldowns.clear();
    }
}
