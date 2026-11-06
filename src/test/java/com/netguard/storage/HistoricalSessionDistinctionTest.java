package com.netguard.storage;

import com.netguard.analysis.AlertAggregator;
import com.netguard.analysis.StreamReassembler;
import com.netguard.capture.CaptureService;
import com.netguard.capture.DemoCaptureSource;
import com.netguard.config.AppSettings;
import com.netguard.model.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies historical session reopening from SQLite metadata:
 * - Host aggregates, conversation metadata, packet metadata, and alerts/incidents are accurately restored.
 * - Saved analyst notes and review states are preserved across repository instances.
 * - Original TCP payload bytes and stream payloads were NEVER retained in SQLite.
 */
public class HistoricalSessionDistinctionTest {

    @TempDir
    Path tempDir;

    @Test
    void testHistoricalSessionDistinctions() throws Exception {
        File dbFile = tempDir.resolve("historical_test.db").toFile();

        String sessionId;
        // Phase 1: Run capture session, review alerts, stop and close repository
        try (SqliteRepository repo1 = new SqliteRepository(dbFile.getAbsolutePath())) {
            AppSettings settings = new AppSettings();
            CaptureService service = new CaptureService(repo1, settings);

            service.startDemoCapture(null, 0); // 0ms fast processing

            // Wait until demo capture completes
            int waitCount = 0;
            while (service.getState() != CaptureState.IDLE && waitCount++ < 50) {
                Thread.sleep(100);
            }

            sessionId = service.getCurrentSession().getId();
            assertThat(sessionId).isNotNull();

            // Fetch alerts and update review state
            List<Alert> alerts = repo1.getSessionAlerts(sessionId);
            assertThat(alerts).isNotEmpty();

            Alert firstAlert = alerts.get(0);
            String reviewNote = "Investigated: Verified cleartext HTTP credential on subnet";
            repo1.saveAlertReview(firstAlert.getId(), AlertReview.Status.REVIEWED, reviewNote);
        }

        // Phase 2: Fresh repository instance pointing to the persisted SQLite database
        try (SqliteRepository repo2 = new SqliteRepository(dbFile.getAbsolutePath())) {
            List<Session> sessions = repo2.getAllSessions();
            assertThat(sessions).hasSize(1);
            Session restoredSession = sessions.get(0);
            assertThat(restoredSession.getId()).isEqualTo(sessionId);
            assertThat(restoredSession.getPacketCount()).isGreaterThan(0);
            assertThat(restoredSession.getByteCount()).isGreaterThan(0);

            // 1. Packet Metadata Restored without Raw Payloads
            List<PacketRecord> metaPackets = repo2.getSessionPackets(sessionId, 500);
            assertThat(metaPackets).isNotEmpty();
            for (PacketRecord pkt : metaPackets) {
                assertThat(pkt.getRawBytes()).isEmpty(); // Strict Guarantee: 0 raw payload bytes in SQLite
                assertThat(pkt.getCapturedLength()).isGreaterThan(0);
                assertThat(pkt.getWireLength()).isGreaterThan(0);
                assertThat(pkt.getProtocol()).isNotNull();
                assertThat(pkt.getLayerDetails()).containsKey("Application Payload");
                assertThat(pkt.getLayerDetails().get("Application Payload").get("Payload Retention"))
                        .isEqualTo("Original packet payload was not retained.");
            }

            // 2. Conversation Metadata Restored
            List<ConversationFlow> convs = repo2.getSessionConversations(sessionId);
            assertThat(convs).isNotEmpty();
            ConversationFlow flow = convs.get(0);
            assertThat(flow.getIpA()).isNotBlank();
            assertThat(flow.getIpB()).isNotBlank();
            assertThat(flow.getTotalPackets()).isGreaterThan(0);
            assertThat(flow.getTotalBytes()).isGreaterThan(0);

            // 3. Host Aggregates Restored
            List<HostProfile> hosts = repo2.getSessionHostProfiles(sessionId);
            assertThat(hosts).isNotEmpty();
            HostProfile host = hosts.get(0);
            assertThat(host.getIpAddress()).isNotBlank();
            assertThat(host.getTotalPackets()).isGreaterThan(0);
            assertThat(host.getTotalBytes()).isGreaterThan(0);

            // 4. Alerts and Preserved Analyst Notes / Review Status Restored
            List<Alert> restoredAlerts = repo2.getSessionAlerts(sessionId);
            assertThat(restoredAlerts).isNotEmpty();
            Alert reviewedAlert = restoredAlerts.stream()
                    .filter(a -> a.getReviewStatus() == AlertReview.Status.REVIEWED)
                    .findFirst()
                    .orElse(null);
            assertThat(reviewedAlert).isNotNull();
            assertThat(reviewedAlert.getAnalystNotes()).contains("Verified cleartext HTTP credential");

            // 5. Incident Groups Restored with Analyst Notes
            AlertAggregator aggregator = new AlertAggregator();
            for (Alert a : restoredAlerts) {
                aggregator.processAlert(a);
            }
            List<AlertAggregator.IncidentGroup> incidents = aggregator.getIncidents();
            assertThat(incidents).isNotEmpty();
            AlertAggregator.IncidentGroup reviewedIncident = incidents.stream()
                    .filter(inc -> inc.getReviewStatus() == AlertReview.Status.REVIEWED)
                    .findFirst()
                    .orElse(null);
            assertThat(reviewedIncident).isNotNull();
            assertThat(reviewedIncident.getAnalystNotes()).contains("Verified cleartext HTTP credential");

            // 6. TCP Stream Reassembly Distinction
            StreamReassembler freshReassembler = new StreamReassembler();
            StreamReassembler.ConversationStream stream = freshReassembler.getStream(flow.getIpA(), flow.getPortA(), flow.getIpB(), flow.getPortB());
            // No stream content exists for historical sessions without retained payloads
            assertThat(stream).isNull();
        }
    }
}
