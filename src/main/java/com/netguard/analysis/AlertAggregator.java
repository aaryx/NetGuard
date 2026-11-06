package com.netguard.analysis;

import com.netguard.model.Alert;
import com.netguard.model.AlertReview;
import com.netguard.model.Severity;

import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Aggregates related security alerts into incident-style groups based on detector ID,
 * affected endpoint correlation, and temporal sliding windows.
 *
 * <p>Documented Grouping Key:
 * {@code <detectorId>:<primaryEndpoint>}
 * where primaryEndpoint is parsed from the alert's affected IP address/host or falls back
 * to session ID if unassigned.
 *
 * <p>Correlation Time Window:
 * Alerts occurring within {@code correlationWindowMs} (default 60,000 ms = 60s) of the last
 * alert in an existing active group are coalesced into the same incident group.
 */
public final class AlertAggregator {

    private static final Pattern IP_PATTERN = Pattern.compile("\\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\b");

    /**
     * Represents a single chronological event on an incident timeline.
     */
    public static final class TimelineEvent {
        private final Instant timestamp;
        private final long packetId;
        private final Severity severity;
        private final String description;

        public TimelineEvent(Instant timestamp, long packetId, Severity severity, String description) {
            this.timestamp = timestamp != null ? timestamp : Instant.now();
            this.packetId = packetId;
            this.severity = severity != null ? severity : Severity.LOW;
            this.description = description != null ? description : "";
        }

        public Instant getTimestamp() { return timestamp; }
        public long getPacketId() { return packetId; }
        public Severity getSeverity() { return severity; }
        public String getDescription() { return description; }

        @Override
        public String toString() {
            return String.format("[%s] (Pkt #%d) %s: %s", timestamp, packetId, severity, description);
        }
    }

    /**
     * Represents an aggregated group of related alerts forming a distinct security incident.
     */
    public static final class IncidentGroup {
        private final String groupId;
        private final String groupingKey;
        private final String detectorId;
        private final String title;
        private Severity severity;
        private final Instant firstSeen;
        private Instant lastSeen;
        private final Set<String> affectedEndpoints = new LinkedHashSet<>();
        private final List<String> evidenceSummaries = new ArrayList<>();
        private final List<TimelineEvent> timeline = new ArrayList<>();
        private final List<Alert> alerts = new ArrayList<>();
        private AlertReview.Status reviewStatus;
        private String analystNotes;

        public IncidentGroup(String groupId, String groupingKey, Alert initialAlert) {
            this.groupId = groupId;
            this.groupingKey = groupingKey;
            this.detectorId = initialAlert.getDetectorId();
            this.title = initialAlert.getTitle();
            this.severity = initialAlert.getSeverity();
            this.firstSeen = initialAlert.getTimestamp();
            this.lastSeen = initialAlert.getTimestamp();
            this.reviewStatus = initialAlert.getReviewStatus() != null ? initialAlert.getReviewStatus() : AlertReview.Status.NEW;
            this.analystNotes = initialAlert.getAnalystNotes() != null ? initialAlert.getAnalystNotes() : "";
            addAlertInternal(initialAlert);
        }

        public synchronized void addAlert(Alert alert) {
            addAlertInternal(alert);
        }

        private void addAlertInternal(Alert alert) {
            alerts.add(alert);
            this.lastSeen = alert.getTimestamp();
            if (alert.getSeverity().getRank() > this.severity.getRank()) {
                this.severity = alert.getSeverity();
            }

            String ep = extractEndpoint(alert);
            if (ep != null && !ep.isBlank()) {
                affectedEndpoints.add(ep);
            }

            if (!evidenceSummaries.contains(alert.getSafeDescription())) {
                evidenceSummaries.add(alert.getSafeDescription());
            }

            timeline.add(new TimelineEvent(alert.getTimestamp(), alert.getRelatedPacketId(), alert.getSeverity(), alert.getSafeDescription()));

            if (alert.getReviewStatus() != null && alert.getReviewStatus() != AlertReview.Status.NEW) {
                this.reviewStatus = alert.getReviewStatus();
            }
            if (alert.getAnalystNotes() != null && !alert.getAnalystNotes().isBlank()) {
                this.analystNotes = alert.getAnalystNotes();
            }
        }

        public synchronized void updateReview(AlertReview.Status newStatus, String notes) {
            if (newStatus != null) this.reviewStatus = newStatus;
            if (notes != null) this.analystNotes = notes;
            for (int i = 0; i < alerts.size(); i++) {
                alerts.set(i, alerts.get(i).withReview(this.reviewStatus, this.analystNotes));
            }
        }

        public String getGroupId() { return groupId; }
        public String getGroupingKey() { return groupingKey; }
        public String getDetectorId() { return detectorId; }
        public String getTitle() { return title; }
        public synchronized Severity getSeverity() { return severity; }
        public Instant getFirstSeen() { return firstSeen; }
        public synchronized Instant getLastSeen() { return lastSeen; }
        public synchronized List<Alert> getAlerts() { return Collections.unmodifiableList(new ArrayList<>(alerts)); }
        public synchronized int getAlertCount() { return alerts.size(); }
        public synchronized long getDurationSeconds() { return Math.max(0, Duration.between(firstSeen, lastSeen).toSeconds()); }
        public synchronized Set<String> getAffectedEndpoints() { return Collections.unmodifiableSet(new LinkedHashSet<>(affectedEndpoints)); }
        public synchronized String getAffectedEndpointsSummary() {
            return affectedEndpoints.isEmpty() ? "N/A" : String.join(", ", affectedEndpoints);
        }
        public synchronized List<String> getEvidenceSummaries() { return Collections.unmodifiableList(new ArrayList<>(evidenceSummaries)); }
        public synchronized String getEvidenceSummaryText() {
            return String.join("; ", evidenceSummaries);
        }
        public synchronized List<TimelineEvent> getTimeline() { return Collections.unmodifiableList(new ArrayList<>(timeline)); }
        public synchronized AlertReview.Status getReviewStatus() { return reviewStatus; }
        public synchronized String getAnalystNotes() { return analystNotes; }
    }

    public static final long DEFAULT_CORRELATION_WINDOW_MS = 60_000; // 60 seconds
    private long correlationWindowMs = DEFAULT_CORRELATION_WINDOW_MS;
    private final Map<String, IncidentGroup> activeIncidents = new LinkedHashMap<>();
    private final List<IncidentGroup> allIncidents = Collections.synchronizedList(new ArrayList<>());

    public synchronized void setCorrelationWindowMs(long ms) {
        this.correlationWindowMs = Math.max(1_000, ms);
    }

    public synchronized long getCorrelationWindowMs() {
        return correlationWindowMs;
    }

    public synchronized IncidentGroup processAlert(Alert alert) {
        if (alert == null) return null;

        String endpoint = extractEndpoint(alert);
        String groupKey = alert.getDetectorId() + ":" + (endpoint != null && !endpoint.isBlank() ? endpoint : alert.getSessionId());
        IncidentGroup group = activeIncidents.get(groupKey);

        long now = alert.getTimestamp().toEpochMilli();
        if (group != null && (now - group.getLastSeen().toEpochMilli()) <= correlationWindowMs) {
            group.addAlert(alert);
            return group;
        } else {
            String newGroupId = "INC-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase();
            IncidentGroup newGroup = new IncidentGroup(newGroupId, groupKey, alert);
            activeIncidents.put(groupKey, newGroup);
            allIncidents.add(newGroup);
            return newGroup;
        }
    }

    public synchronized List<IncidentGroup> getIncidents() {
        return new ArrayList<>(allIncidents);
    }

    public synchronized IncidentGroup getIncidentById(String groupId) {
        if (groupId == null) return null;
        for (IncidentGroup g : allIncidents) {
            if (g.getGroupId().equalsIgnoreCase(groupId)) {
                return g;
            }
        }
        return null;
    }

    public synchronized void clear() {
        activeIncidents.clear();
        allIncidents.clear();
    }

    public static String extractEndpoint(Alert alert) {
        if (alert == null) return "";
        String desc = alert.getSafeDescription();
        if (desc != null) {
            Matcher m = IP_PATTERN.matcher(desc);
            if (m.find()) {
                return m.group();
            }
        }
        return "";
    }
}
