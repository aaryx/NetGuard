package com.netguard.analysis;

import com.netguard.model.Alert;
import com.netguard.model.AlertReview;
import com.netguard.model.Severity;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

public class AlertGroupingTest {

    private AlertAggregator aggregator;

    @BeforeEach
    void setUp() {
        aggregator = new AlertAggregator();
        aggregator.setCorrelationWindowMs(60_000); // 60 seconds
    }

    @Test
    void testGroupingByDetectorAndPrimaryEndpoint() {
        Instant t0 = Instant.parse("2026-03-31T12:00:00Z");
        Instant t1 = Instant.parse("2026-03-31T12:00:15Z");

        Alert a1 = new Alert("a1", "sess1", Severity.MEDIUM, "DET-PORT-SCAN",
                "Port Scan Detected", "Port scan probe from 192.168.1.100 to port 80",
                "Heuristic explanation", "Block IP", 101L, t0);

        Alert a2 = new Alert("a2", "sess1", Severity.HIGH, "DET-PORT-SCAN",
                "Port Scan Detected", "Port scan probe from 192.168.1.100 to port 443",
                "Heuristic explanation", "Block IP", 105L, t1);

        AlertAggregator.IncidentGroup g1 = aggregator.processAlert(a1);
        AlertAggregator.IncidentGroup g2 = aggregator.processAlert(a2);

        assertSame(g1, g2);
        assertEquals(1, aggregator.getIncidents().size());
        assertEquals("DET-PORT-SCAN:192.168.1.100", g1.getGroupingKey());
        assertEquals(2, g1.getAlertCount());
        assertEquals(Severity.HIGH, g1.getSeverity()); // Escalated to HIGH
        assertEquals(t0, g1.getFirstSeen());
        assertEquals(t1, g1.getLastSeen());
        assertEquals(15L, g1.getDurationSeconds());
        assertTrue(g1.getAffectedEndpoints().contains("192.168.1.100"));
        assertEquals(2, g1.getEvidenceSummaries().size());
        assertEquals(2, g1.getTimeline().size());
    }

    @Test
    void testDifferentEndpointsCreateSeparateGroups() {
        Instant t0 = Instant.parse("2026-03-31T12:00:00Z");

        Alert a1 = new Alert("a1", "sess1", Severity.LOW, "DET-DNS",
                "DNS Anomaly", "DNS anomaly query from 10.0.0.1",
                "Explanation", "Remediation", 1L, t0);

        Alert a2 = new Alert("a2", "sess1", Severity.LOW, "DET-DNS",
                "DNS Anomaly", "DNS anomaly query from 10.0.0.2",
                "Explanation", "Remediation", 2L, t0);

        AlertAggregator.IncidentGroup g1 = aggregator.processAlert(a1);
        AlertAggregator.IncidentGroup g2 = aggregator.processAlert(a2);

        assertNotSame(g1, g2);
        assertEquals(2, aggregator.getIncidents().size());
        assertEquals("DET-DNS:10.0.0.1", g1.getGroupingKey());
        assertEquals("DET-DNS:10.0.0.2", g2.getGroupingKey());
    }

    @Test
    void testTimelineEventsAndPacketLinks() {
        Instant t0 = Instant.parse("2026-03-31T12:00:00Z");
        Instant t1 = Instant.parse("2026-03-31T12:00:20Z");

        Alert a1 = new Alert("a1", "sess1", Severity.LOW, "DET-ARP",
                "ARP Change", "IP 172.16.0.5 changed hardware binding",
                "Expl", "Rem", 50L, t0);

        Alert a2 = new Alert("a2", "sess1", Severity.MEDIUM, "DET-ARP",
                "ARP Change", "IP 172.16.0.5 changed hardware binding again",
                "Expl", "Rem", 55L, t1);

        aggregator.processAlert(a1);
        AlertAggregator.IncidentGroup group = aggregator.processAlert(a2);

        List<AlertAggregator.TimelineEvent> timeline = group.getTimeline();
        assertEquals(2, timeline.size());

        assertEquals(50L, timeline.get(0).getPacketId());
        assertEquals(t0, timeline.get(0).getTimestamp());
        assertEquals("IP 172.16.0.5 changed hardware binding", timeline.get(0).getDescription());

        assertEquals(55L, timeline.get(1).getPacketId());
        assertEquals(t1, timeline.get(1).getTimestamp());
        assertEquals("IP 172.16.0.5 changed hardware binding again", timeline.get(1).getDescription());
    }

    @Test
    void testIncidentReviewUpdatePropagatesToAlerts() {
        Instant t0 = Instant.parse("2026-03-31T12:00:00Z");

        Alert a1 = new Alert("a1", "sess1", Severity.HIGH, "DET-AUTH",
                "Cleartext Auth", "Cleartext password exposed on 192.168.1.50",
                "Expl", "Rem", 200L, t0);

        AlertAggregator.IncidentGroup group = aggregator.processAlert(a1);
        assertEquals(AlertReview.Status.NEW, group.getReviewStatus());
        assertEquals("", group.getAnalystNotes());

        group.updateReview(AlertReview.Status.ACKNOWLEDGED, "Investigating compromised host 192.168.1.50");

        assertEquals(AlertReview.Status.ACKNOWLEDGED, group.getReviewStatus());
        assertEquals("Investigating compromised host 192.168.1.50", group.getAnalystNotes());

        Alert member = group.getAlerts().get(0);
        assertEquals(AlertReview.Status.ACKNOWLEDGED, member.getReviewStatus());
        assertEquals("Investigating compromised host 192.168.1.50", member.getAnalystNotes());
    }

    @Test
    void testTimeWindowExpirationCreatesNewGroup() {
        Instant t0 = Instant.parse("2026-03-31T12:00:00Z");
        // 70 seconds later (> 60s window)
        Instant tLater = Instant.parse("2026-03-31T12:01:10Z");

        Alert a1 = new Alert("a1", "sess1", Severity.MEDIUM, "DET-BURST",
                "DNS Failure Burst", "DNS burst failures for 192.168.1.20",
                "Expl", "Rem", 10L, t0);

        Alert a2 = new Alert("a2", "sess1", Severity.MEDIUM, "DET-BURST",
                "DNS Failure Burst", "DNS burst failures for 192.168.1.20",
                "Expl", "Rem", 90L, tLater);

        AlertAggregator.IncidentGroup g1 = aggregator.processAlert(a1);
        AlertAggregator.IncidentGroup g2 = aggregator.processAlert(a2);

        assertNotSame(g1, g2);
        assertEquals(2, aggregator.getIncidents().size());
        assertNotEquals(g1.getGroupId(), g2.getGroupId());
    }
}
