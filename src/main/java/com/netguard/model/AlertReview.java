package com.netguard.model;

import java.time.Instant;

/**
 * Represents the triage review state and analyst notes for a security alert.
 */
public final class AlertReview {

    public enum Status {
        NEW("New"),
        ACKNOWLEDGED("Acknowledged"),
        REVIEWED("Reviewed"),
        FALSE_POSITIVE("False Positive");

        private final String display;
        Status(String display) { this.display = display; }
        public String getDisplay() { return display; }
    }

    private final String alertId;
    private final Status status;
    private final String analystNotes;
    private final Instant updatedAt;

    public AlertReview(String alertId, Status status, String analystNotes, Instant updatedAt) {
        this.alertId = alertId;
        this.status = status != null ? status : Status.NEW;
        this.analystNotes = analystNotes != null ? analystNotes : "";
        this.updatedAt = updatedAt != null ? updatedAt : Instant.now();
    }

    public String getAlertId() { return alertId; }
    public Status getStatus() { return status; }
    public String getAnalystNotes() { return analystNotes; }
    public Instant getUpdatedAt() { return updatedAt; }

    public AlertReview withStatus(Status newStatus) {
        return new AlertReview(alertId, newStatus, analystNotes, Instant.now());
    }

    public AlertReview withNotes(String newNotes) {
        return new AlertReview(alertId, status, newNotes, Instant.now());
    }
}
