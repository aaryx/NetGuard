package com.netguard.analysis;

import com.netguard.model.Alert;
import com.netguard.model.Severity;

import java.time.Duration;
import java.time.Instant;
import java.util.*;

/**
 * Aggregates related security alerts into incident-style groups based on detector,
 * endpoint conversation correlation, and temporal proximity.
 */
public final class AlertAggregator {

    public static final class IncidentGroup {
        private final String groupId;
        private final String detectorId;
        private final String title;
        private Severity severity;
        private final Instant firstSeen;
        private Instant lastSeen;
        private final List<Alert> alerts = new ArrayList<>();

        public IncidentGroup(String groupId, Alert initialAlert) {
            this.groupId = groupId;
            this.detectorId = initialAlert.getDetectorId();
            this.title = initialAlert.getTitle();
            this.severity = initialAlert.getSeverity();
            this.firstSeen = initialAlert.getTimestamp();
            this.lastSeen = initialAlert.getTimestamp();
            this.alerts.add(initialAlert);
        }

        public synchronized void addAlert(Alert alert) {
            alerts.add(alert);
            this.lastSeen = alert.getTimestamp();
            if (alert.getSeverity().getRank() > this.severity.getRank()) {
                this.severity = alert.getSeverity();
            }
        }

        public String getGroupId() { return groupId; }
        public String getDetectorId() { return detectorId; }
        public String getTitle() { return title; }
        public synchronized Severity getSeverity() { return severity; }
        public Instant getFirstSeen() { return firstSeen; }
        public synchronized Instant getLastSeen() { return lastSeen; }
        public synchronized List<Alert> getAlerts() { return Collections.unmodifiableList(new ArrayList<>(alerts)); }
        public synchronized int getAlertCount() { return alerts.size(); }
        public synchronized long getDurationSeconds() { return Duration.between(firstSeen, lastSeen).toSeconds(); }
    }

    private static final long CORRELATION_WINDOW_MS = 60_000; // 60 seconds
    private final Map<String, IncidentGroup> incidents = new LinkedHashMap<>();

    public synchronized IncidentGroup processAlert(Alert alert) {
        if (alert == null) return null;

        String groupKey = alert.getDetectorId() + ":" + alert.getSessionId();
        IncidentGroup group = incidents.get(groupKey);

        long now = alert.getTimestamp().toEpochMilli();
        if (group != null && (now - group.getLastSeen().toEpochMilli()) <= CORRELATION_WINDOW_MS) {
            group.addAlert(alert);
            return group;
        } else {
            String newGroupId = UUID.randomUUID().toString().substring(0, 8);
            IncidentGroup newGroup = new IncidentGroup(newGroupId, alert);
            incidents.put(groupKey, newGroup);
            return newGroup;
        }
    }

    public synchronized List<IncidentGroup> getIncidents() {
        return new ArrayList<>(incidents.values());
    }

    public synchronized void clear() {
        incidents.clear();
    }
}
