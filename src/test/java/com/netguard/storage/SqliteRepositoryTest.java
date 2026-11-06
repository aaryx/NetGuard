package com.netguard.storage;

import com.netguard.model.*;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class SqliteRepositoryTest {

    private SqliteRepository repository;

    @BeforeEach
    void setUp(@TempDir Path tempDir) {
        Path dbPath = tempDir.resolve("test_netguard.db");
        repository = new SqliteRepository(dbPath.toString());
    }

    @AfterEach
    void tearDown() {
        if (repository != null) {
            repository.close();
        }
    }

    @Test
    void testSessionLifecycleAndMetadataPersistence() {
        String sessionId = "sess-" + System.currentTimeMillis();
        Session session = new Session(sessionId, "Unit Test Session", Instant.now(), null,
                Session.SourceType.DEMO, "Virtual Adapter", "tcp", 0, 0, 0, 0, "{}");

        repository.saveSession(session);

        List<Session> all = repository.getAllSessions();
        assertThat(all).anyMatch(s -> s.getId().equals(sessionId) && s.getName().equals("Unit Test Session"));

        // Save Packets Batch
        PacketRecord p1 = PacketRecord.builder()
                .id(1)
                .sessionId(sessionId)
                .timestamp(Instant.now())
                .sourceIp("192.168.1.100")
                .destIp("192.168.1.1")
                .sourcePort(45123)
                .destPort(80)
                .protocol(Protocol.HTTP)
                .capturedLength(100)
                .wireLength(100)
                .summary("GET /test")
                .rawBytes(new byte[] { 1, 2, 3, 4 })
                .build();

        repository.savePacketsBatch(List.of(p1));

        List<PacketRecord> retrieved = repository.getSessionPackets(sessionId, 10);
        assertThat(retrieved).hasSize(1);
        assertThat(retrieved.get(0).getSummary()).isEqualTo("GET /test");
        assertThat(retrieved.get(0).getSourceIp()).isEqualTo("192.168.1.100");

        // CRITICAL DATA PRIVACY REQUIREMENT: Database does NOT persist raw payload bytes
        assertThat(retrieved.get(0).getRawBytesLength()).isEqualTo(0);

        // Save Alert
        Alert alert = new Alert("alt-1", sessionId, Severity.HIGH, "DET-TEST", "Test Title",
                "Safe description", "Explanation", "Remediation", 1, Instant.now());
        repository.saveAlerts(List.of(alert));

        List<Alert> alerts = repository.getSessionAlerts(sessionId);
        assertThat(alerts).hasSize(1);
        assertThat(alerts.get(0).getTitle()).isEqualTo("Test Title");
        assertThat(alerts.get(0).getSeverity()).isEqualTo(Severity.HIGH);
    }
}
