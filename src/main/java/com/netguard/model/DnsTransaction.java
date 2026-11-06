package com.netguard.model;

import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.List;

/**
 * Represents a DNS transaction pair (query and response).
 */
public final class DnsTransaction {
    private final int transactionId;
    private final String queryName;
    private final String queryType;
    private final String clientIp;
    private final String serverIp;
    private final Instant queryTime;
    private Instant responseTime;
    private Long latencyMs;
    private String rcode; // NOERROR, NXDOMAIN, SERVFAIL, etc.
    private List<String> answers;
    private boolean answered;

    public DnsTransaction(int transactionId, String queryName, String queryType,
                          String clientIp, String serverIp, Instant queryTime) {
        this.transactionId = transactionId;
        this.queryName = queryName != null ? queryName : "N/A";
        this.queryType = queryType != null ? queryType : "A";
        this.clientIp = clientIp != null ? clientIp : "N/A";
        this.serverIp = serverIp != null ? serverIp : "N/A";
        this.queryTime = queryTime != null ? queryTime : Instant.now();
        this.rcode = "PENDING";
        this.answers = Collections.emptyList();
        this.answered = false;
    }

    public synchronized void recordResponse(String rcode, List<String> answers, Instant responseTime) {
        this.responseTime = responseTime != null ? responseTime : Instant.now();
        this.rcode = rcode != null ? rcode : "UNKNOWN";
        this.answers = answers != null ? List.copyOf(answers) : Collections.emptyList();
        this.answered = true;
        if (queryTime != null) {
            this.latencyMs = Math.max(0, Duration.between(queryTime, this.responseTime).toMillis());
        }
    }

    public int getTransactionId() { return transactionId; }
    public String getQueryName() { return queryName; }
    public String getQueryType() { return queryType; }
    public String getClientIp() { return clientIp; }
    public String getServerIp() { return serverIp; }
    public Instant getQueryTime() { return queryTime; }
    public synchronized Instant getResponseTime() { return responseTime; }
    public synchronized Long getLatencyMs() { return latencyMs; }
    public synchronized String getRcode() { return rcode; }
    public synchronized List<String> getAnswers() { return answers; }
    public synchronized boolean isAnswered() { return answered; }

    public synchronized String getAnswersSummary() {
        if (answers == null || answers.isEmpty()) {
            return answered ? "No records" : "Awaiting response...";
        }
        return String.join(", ", answers);
    }
}
