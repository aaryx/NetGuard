package com.netguard.model;

import java.time.Instant;
import java.util.Objects;

/**
 * Immutable security alert produced by defensive detection heuristics.
 * Alert descriptions and explanations must NEVER contain recovered cleartext secret values.
 */
public final class Alert {
    private final String id;
    private final String sessionId;
    private final Severity severity;
    private final String detectorId;
    private final String title;
    private final String safeDescription;
    private final String explanation;
    private final String remediation;
    private final long relatedPacketId;
    private final Instant timestamp;
    private final AlertReview.Status reviewStatus;
    private final String analystNotes;

    public Alert(String id, String sessionId, Severity severity, String detectorId,
                 String title, String safeDescription, String explanation,
                 String remediation, long relatedPacketId, Instant timestamp) {
        this(id, sessionId, severity, detectorId, title, safeDescription, explanation, remediation, relatedPacketId, timestamp, AlertReview.Status.NEW, "");
    }

    public Alert(String id, String sessionId, Severity severity, String detectorId,
                 String title, String safeDescription, String explanation,
                 String remediation, long relatedPacketId, Instant timestamp,
                 AlertReview.Status reviewStatus, String analystNotes) {
        this.id = Objects.requireNonNull(id, "id cannot be null");
        this.sessionId = Objects.requireNonNull(sessionId, "sessionId cannot be null");
        this.severity = Objects.requireNonNull(severity, "severity cannot be null");
        this.detectorId = Objects.requireNonNull(detectorId, "detectorId cannot be null");
        this.title = Objects.requireNonNull(title, "title cannot be null");
        this.safeDescription = Objects.requireNonNull(safeDescription, "safeDescription cannot be null");
        this.explanation = Objects.requireNonNull(explanation, "explanation cannot be null");
        this.remediation = Objects.requireNonNull(remediation, "remediation cannot be null");
        this.relatedPacketId = relatedPacketId;
        this.timestamp = Objects.requireNonNull(timestamp, "timestamp cannot be null");
        this.reviewStatus = reviewStatus != null ? reviewStatus : AlertReview.Status.NEW;
        this.analystNotes = analystNotes != null ? analystNotes : "";
    }

    public Alert withReview(AlertReview.Status newStatus, String newNotes) {
        return new Alert(id, sessionId, severity, detectorId, title, safeDescription, explanation, remediation, relatedPacketId, timestamp, newStatus, newNotes);
    }

    public AlertReview.Status getReviewStatus() {
        return reviewStatus;
    }

    public String getAnalystNotes() {
        return analystNotes;
    }

    public String getId() {
        return id;
    }

    public String getSessionId() {
        return sessionId;
    }

    public Severity getSeverity() {
        return severity;
    }

    public String getDetectorId() {
        return detectorId;
    }

    public String getTitle() {
        return title;
    }

    public String getSafeDescription() {
        return safeDescription;
    }

    public String getExplanation() {
        return explanation;
    }

    public String getRemediation() {
        return remediation;
    }

    public long getRelatedPacketId() {
        return relatedPacketId;
    }

    public Instant getTimestamp() {
        return timestamp;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof Alert alert)) return false;
        return relatedPacketId == alert.relatedPacketId && id.equals(alert.id)
                && sessionId.equals(alert.sessionId) && severity == alert.severity
                && detectorId.equals(alert.detectorId) && title.equals(alert.title)
                && safeDescription.equals(alert.safeDescription)
                && explanation.equals(alert.explanation)
                && remediation.equals(alert.remediation)
                && timestamp.equals(alert.timestamp);
    }

    @Override
    public int hashCode() {
        return Objects.hash(id, sessionId, severity, detectorId, title,
                safeDescription, explanation, remediation, relatedPacketId, timestamp);
    }

    @Override
    public String toString() {
        // Safe string representation without sensitive payload
        return String.format("[%s] %s - %s (Packet #%d, at %s)",
                severity, title, safeDescription, relatedPacketId, timestamp);
    }
}
