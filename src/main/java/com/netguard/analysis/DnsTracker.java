package com.netguard.analysis;

import com.netguard.model.DnsTransaction;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.parser.DnsMessageParser;

import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Tracks passive DNS transactions, matches queries to responses using 4-tuple endpoints
 * and transaction IDs, calculates latency, handles retransmissions and repeated TxIDs,
 * and maintains a bounded history of DNS activity with unanswered query expiration.
 */
public final class DnsTracker {
    public static final int MAX_TRANSACTIONS = 2_000;
    public static final long DEFAULT_PENDING_TIMEOUT_MS = 10_000;

    private long pendingTimeoutMs = DEFAULT_PENDING_TIMEOUT_MS;
    private final Map<String, DnsTransaction> pendingQueries = new ConcurrentHashMap<>();
    private final List<DnsTransaction> transactions = Collections.synchronizedList(new ArrayList<>());
    private final HostProfileTracker hostProfileTracker;

    private long totalQueries = 0;
    private long totalResponses = 0;
    private long totalNxdomain = 0;
    private long totalUnanswered = 0;
    private long lastCleanupEpochMs = 0;

    public DnsTracker(HostProfileTracker hostProfileTracker) {
        this.hostProfileTracker = hostProfileTracker;
    }

    public synchronized void setPendingTimeoutMs(long ms) {
        this.pendingTimeoutMs = Math.max(500, ms);
    }

    public synchronized long getPendingTimeoutMs() {
        return pendingTimeoutMs;
    }

    public synchronized DnsTransaction processPacket(PacketRecord packet) {
        if (packet == null || packet.getPayloadLength() <= 0) {
            return null;
        }

        boolean isDns = (packet.getProtocol() == Protocol.DNS) ||
                (packet.getSourcePort() != null && packet.getSourcePort() == 53) ||
                (packet.getDestPort() != null && packet.getDestPort() == 53);

        if (!isDns) return null;

        boolean isTcp = packet.getTcpFlagsSummary() != null;
        DnsMessageParser.DnsMessageInfo dnsInfo = DnsMessageParser.parse(packet.getPayloadBytes(), isTcp);
        if (dnsInfo == null) return null;

        Instant packetTime = packet.getTimestamp() != null ? packet.getTimestamp() : Instant.now();
        long nowMs = packetTime.toEpochMilli();

        // Periodically expire unanswered pending queries
        if (nowMs - lastCleanupEpochMs > 1_000 || pendingQueries.size() > 100) {
            cleanExpiredQueries(packetTime);
            lastCleanupEpochMs = nowMs;
        }

        int txId = dnsInfo.getTransactionId();
        String srcIp = packet.getSourceIp() != null ? packet.getSourceIp() : "";
        int srcPort = packet.getSourcePort() != null ? packet.getSourcePort() : 0;
        String dstIp = packet.getDestIp() != null ? packet.getDestIp() : "";
        int dstPort = packet.getDestPort() != null ? packet.getDestPort() : 0;

        String qname = !dnsInfo.getQuestions().isEmpty() ? dnsInfo.getQuestions().get(0).getName() : "";
        String qtype = !dnsInfo.getQuestions().isEmpty() ? dnsInfo.getQuestions().get(0).getQtypeName() : "A";

        if (dnsInfo.isQuery()) {
            totalQueries++;

            // Check for repeated TxID or retransmission from same client endpoint
            String clientPrefix = txId + ":" + srcIp + ":" + srcPort + "->" + dstIp + ":" + dstPort;
            DnsTransaction existingPending = null;
            String existingKey = null;

            for (Map.Entry<String, DnsTransaction> entry : pendingQueries.entrySet()) {
                if (entry.getKey().startsWith(clientPrefix)) {
                    existingPending = entry.getValue();
                    existingKey = entry.getKey();
                    break;
                }
            }

            if (existingPending != null) {
                if (existingPending.getQueryName().equalsIgnoreCase(qname)) {
                    // Retransmission of identical query while awaiting response
                    return existingPending;
                } else {
                    // Client reused transaction ID for a different query; prior query is unanswered
                    pendingQueries.remove(existingKey);
                    existingPending.markUnanswered();
                    totalUnanswered++;
                }
            }

            DnsTransaction tx = new DnsTransaction(txId, qname, qtype,
                    srcIp, srcPort, dstIp, dstPort, packetTime);

            String pendingKey = makeKey(txId, srcIp, srcPort, dstIp, dstPort, qname);
            pendingQueries.put(pendingKey, tx);

            if (transactions.size() >= MAX_TRANSACTIONS) {
                transactions.remove(0);
            }
            transactions.add(tx);
            return tx;
        } else {
            // DNS Response
            totalResponses++;
            if ("NXDOMAIN".equalsIgnoreCase(dnsInfo.getRcodeName())) {
                totalNxdomain++;
            }

            // In response: client is dstIp:dstPort, server is srcIp:srcPort
            String exactKey = makeKey(txId, dstIp, dstPort, srcIp, srcPort, qname);
            DnsTransaction tx = pendingQueries.remove(exactKey);

            if (tx == null) {
                // Secondary match: 4-tuple and TxID without strict qname matching
                for (Iterator<Map.Entry<String, DnsTransaction>> it = pendingQueries.entrySet().iterator(); it.hasNext(); ) {
                    Map.Entry<String, DnsTransaction> entry = it.next();
                    DnsTransaction cand = entry.getValue();
                    if (cand.getTransactionId() == txId &&
                            cand.getClientIp().equals(dstIp) &&
                            cand.getClientPort() == dstPort &&
                            cand.getServerIp().equals(srcIp) &&
                            cand.getServerPort() == srcPort) {
                        tx = cand;
                        it.remove();
                        break;
                    }
                }
            }

            if (tx == null) {
                // Fallback match: client IP and TxID
                for (Iterator<Map.Entry<String, DnsTransaction>> it = pendingQueries.entrySet().iterator(); it.hasNext(); ) {
                    Map.Entry<String, DnsTransaction> entry = it.next();
                    DnsTransaction cand = entry.getValue();
                    if (cand.getTransactionId() == txId && cand.getClientIp().equals(dstIp)) {
                        tx = cand;
                        it.remove();
                        break;
                    }
                }
            }

            if (tx != null) {
                tx.recordResponse(dnsInfo.getRcodeName(), dnsInfo.getAnswers(), packetTime);
            } else {
                // Unsolicited or standalone response
                tx = new DnsTransaction(txId, qname, qtype,
                        dstIp, dstPort, srcIp, srcPort, packetTime);
                tx.recordResponse(dnsInfo.getRcodeName(), dnsInfo.getAnswers(), packetTime);

                if (transactions.size() >= MAX_TRANSACTIONS) {
                    transactions.remove(0);
                }
                transactions.add(tx);
            }

            // Record IP -> domain mapping in host profiles
            if (hostProfileTracker != null && !dnsInfo.getAnswers().isEmpty() && !qname.isBlank()) {
                for (String ans : dnsInfo.getAnswers()) {
                    hostProfileTracker.recordDnsMapping(ans, qname);
                }
            }

            return tx;
        }
    }

    public synchronized void cleanExpiredQueries(Instant now) {
        if (now == null) now = Instant.now();
        long nowMs = now.toEpochMilli();
        for (Iterator<Map.Entry<String, DnsTransaction>> it = pendingQueries.entrySet().iterator(); it.hasNext(); ) {
            Map.Entry<String, DnsTransaction> entry = it.next();
            DnsTransaction tx = entry.getValue();
            long queryMs = tx.getQueryTime().toEpochMilli();
            if (nowMs - queryMs > pendingTimeoutMs) {
                it.remove();
                tx.markUnanswered();
                totalUnanswered++;
            }
        }
    }

    public void cleanExpiredQueries() {
        cleanExpiredQueries(Instant.now());
    }

    private static String makeKey(int txId, String clientIp, int clientPort,
                                  String serverIp, int serverPort, String qname) {
        return txId + ":" + clientIp + ":" + clientPort + "->" + serverIp + ":" + serverPort + ":" + (qname != null ? qname.toLowerCase() : "");
    }

    public synchronized List<DnsTransaction> getTransactions() {
        return new ArrayList<>(transactions);
    }

    public synchronized int getPendingCount() {
        return pendingQueries.size();
    }

    public synchronized long getTotalQueries() { return totalQueries; }
    public synchronized long getTotalResponses() { return totalResponses; }
    public synchronized long getTotalNxdomain() { return totalNxdomain; }
    public synchronized long getTotalUnanswered() { return totalUnanswered; }

    public synchronized void clear() {
        pendingQueries.clear();
        transactions.clear();
        totalQueries = 0;
        totalResponses = 0;
        totalNxdomain = 0;
        totalUnanswered = 0;
        lastCleanupEpochMs = 0;
    }
}
