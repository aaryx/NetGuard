package com.netguard.analysis;

import com.netguard.model.DnsTransaction;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.parser.DnsMessageParser;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Tracks passive DNS transactions, matches queries to responses, calculates latency,
 * and maintains a bounded history of DNS activity.
 */
public final class DnsTracker {
    public static final int MAX_TRANSACTIONS = 2_000;
    public static final long PENDING_TIMEOUT_MS = 10_000;

    private final Map<String, DnsTransaction> pendingQueries = new ConcurrentHashMap<>();
    private final List<DnsTransaction> transactions = Collections.synchronizedList(new ArrayList<>());
    private final HostProfileTracker hostProfileTracker;

    private long totalQueries = 0;
    private long totalResponses = 0;
    private long totalNxdomain = 0;

    public DnsTracker(HostProfileTracker hostProfileTracker) {
        this.hostProfileTracker = hostProfileTracker;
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

        long now = packet.getTimestamp().toEpochMilli();
        // Clean up timed out pending queries
        if (pendingQueries.size() > 500) {
            pendingQueries.entrySet().removeIf(e -> (now - e.getValue().getQueryTime().toEpochMilli()) > PENDING_TIMEOUT_MS);
        }

        if (dnsInfo.isQuery()) {
            totalQueries++;
            String qname = !dnsInfo.getQuestions().isEmpty() ? dnsInfo.getQuestions().get(0).getName() : "unknown";
            String qtype = !dnsInfo.getQuestions().isEmpty() ? dnsInfo.getQuestions().get(0).getQtypeName() : "A";

            DnsTransaction tx = new DnsTransaction(dnsInfo.getTransactionId(), qname, qtype,
                    packet.getSourceIp(), packet.getDestIp(), packet.getTimestamp());

            String pendingKey = dnsInfo.getTransactionId() + ":" + packet.getSourceIp() + ":" + qname;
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

            String qname = !dnsInfo.getQuestions().isEmpty() ? dnsInfo.getQuestions().get(0).getName() : "";
            // Find corresponding query (client IP of query was packet dest IP)
            String pendingKey = dnsInfo.getTransactionId() + ":" + packet.getDestIp() + ":" + qname;
            DnsTransaction tx = pendingQueries.remove(pendingKey);

            if (tx == null) {
                // If not found by full key, search by transaction ID and client IP
                for (Iterator<Map.Entry<String, DnsTransaction>> it = pendingQueries.entrySet().iterator(); it.hasNext(); ) {
                    Map.Entry<String, DnsTransaction> entry = it.next();
                    DnsTransaction cand = entry.getValue();
                    if (cand.getTransactionId() == dnsInfo.getTransactionId() &&
                            cand.getClientIp().equals(packet.getDestIp())) {
                        tx = cand;
                        it.remove();
                        break;
                    }
                }
            }

            if (tx != null) {
                tx.recordResponse(dnsInfo.getRcodeName(), dnsInfo.getAnswers(), packet.getTimestamp());
            } else {
                // Unsolicited or standalone response
                String qtype = !dnsInfo.getQuestions().isEmpty() ? dnsInfo.getQuestions().get(0).getQtypeName() : "A";
                tx = new DnsTransaction(dnsInfo.getTransactionId(), qname, qtype,
                        packet.getDestIp(), packet.getSourceIp(), packet.getTimestamp());
                tx.recordResponse(dnsInfo.getRcodeName(), dnsInfo.getAnswers(), packet.getTimestamp());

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

    public synchronized List<DnsTransaction> getTransactions() {
        return new ArrayList<>(transactions);
    }

    public synchronized long getTotalQueries() { return totalQueries; }
    public synchronized long getTotalResponses() { return totalResponses; }
    public synchronized long getTotalNxdomain() { return totalNxdomain; }

    public synchronized void clear() {
        pendingQueries.clear();
        transactions.clear();
        totalQueries = 0;
        totalResponses = 0;
        totalNxdomain = 0;
    }
}
