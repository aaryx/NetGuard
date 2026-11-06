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
    private final int clientPort;
    private final String serverIp;
    private final int serverPort;
    private final Instant queryTime;
    private Instant responseTime;
    private Long latencyMs;
    private String rcode; // NOERROR, NXDOMAIN, SERVFAIL, UNANSWERED, PENDING
    private List<String> answers;
    private boolean answered;

    public DnsTransaction(int transactionId, String queryName, String queryType,
                          String clientIp, String serverIp, Instant queryTime) {
        this(transactionId, queryName, queryType, clientIp, 0, serverIp, 53, queryTime);
    }

    public DnsTransaction(int transactionId, String queryName, String queryType,
                          String clientIp, int clientPort, String serverIp, int serverPort, Instant queryTime) {
        this.transactionId = transactionId;
        this.queryName = queryName != null ? queryName : "N/A";
        this.queryType = queryType != null ? queryType : "A";
        this.clientIp = clientIp != null ? clientIp : "N/A";
        this.clientPort = clientPort;
        this.serverIp = serverIp != null ? serverIp : "N/A";
        this.serverPort = serverPort;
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

    public synchronized void markUnanswered() {
        if (!this.answered) {
            this.rcode = "UNANSWERED";
        }
    }

    public int getTransactionId() { return transactionId; }
    public String getQueryName() { return queryName; }
    public String getQueryType() { return queryType; }
    public String getClientIp() { return clientIp; }
    public int getClientPort() { return clientPort; }
    public String getServerIp() { return serverIp; }
    public int getServerPort() { return serverPort; }
    public Instant getQueryTime() { return queryTime; }
    public synchronized Instant getResponseTime() { return responseTime; }
    public synchronized Long getLatencyMs() { return latencyMs; }
    public synchronized String getRcode() { return rcode; }
    public synchronized List<String> getAnswers() { return answers; }
    public synchronized boolean isAnswered() { return answered; }
    public synchronized boolean isUnanswered() { return "UNANSWERED".equalsIgnoreCase(rcode); }

    public synchronized String getAnswersSummary() {
        if ("UNANSWERED".equalsIgnoreCase(rcode)) {
            return "No response (Timeout / Unanswered)";
        }
        if ("PENDING".equalsIgnoreCase(rcode)) {
            return "Awaiting response...";
        }
        if (answers == null || answers.isEmpty()) {
            return answered ? "No records (" + rcode + ")" : "Awaiting response...";
        }
        return String.join(", ", answers);
    }
}
