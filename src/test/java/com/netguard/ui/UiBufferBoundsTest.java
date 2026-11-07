package com.netguard.ui;

import com.netguard.analysis.StreamReassembler;
import com.netguard.capture.CaptureService;
import com.netguard.config.AppSettings;
import com.netguard.detect.DetectionEngine;
import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.model.Severity;
import com.netguard.storage.SettingsRepository;
import com.netguard.storage.SqliteRepository;
import javafx.application.Platform;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies explicit bounded capacity limits and drop policies for pending UI presentation buffers
 * under simulated UI consumer stall / backpressure.
 */
@Tag("javafx")
class UiBufferBoundsTest {

    @TempDir
    Path tempDir;

    private SqliteRepository sqliteRepository;
    private SettingsRepository settingsRepository;
    private AppSettings settings;
    private CaptureService captureService;
    private MainController mainController;

    @BeforeAll
    static void initJavaFx() {
        try {
            Platform.startup(() -> {});
        } catch (IllegalStateException ignored) {
            // Toolkit already initialized
        }
    }

    @BeforeEach
    void setUp() throws Exception {
        File dbFile = tempDir.resolve("ui_bounds_test.db").toFile();
        sqliteRepository = new SqliteRepository(dbFile.getAbsolutePath());
        settingsRepository = new SettingsRepository(tempDir.resolve("settings.properties"));
        settings = new AppSettings();

        DetectionEngine detectionEngine = new DetectionEngine();
        StreamReassembler streamReassembler = new StreamReassembler();
        captureService = new CaptureService(detectionEngine, streamReassembler, sqliteRepository, settings);

        CountDownLatch initLatch = new CountDownLatch(1);
        Platform.runLater(() -> {
            mainController = new MainController(null, captureService, sqliteRepository, settingsRepository, settings, true);
            initLatch.countDown();
        });
        initLatch.await(5, TimeUnit.SECONDS);
    }

    @AfterEach
    void tearDown() {
        if (sqliteRepository != null) {
            sqliteRepository.close();
        }
    }

    @Test
    void testPendingUiBufferCapacityAndDropTrackingUnderBackpressure() {
        assertThat(mainController).isNotNull();

        // 1. Generate 12,000 synthetic packets exceeding MAX_PENDING_UI_PACKETS (5,000)
        int totalPacketsToSend = 12000;
        List<PacketRecord> batch = new ArrayList<>(totalPacketsToSend);
        for (int i = 1; i <= totalPacketsToSend; i++) {
            batch.add(new PacketRecord.Builder()
                    .id(i)
                    .sessionId("test-session")
                    .timestamp(Instant.now())
                    .sourceIp("10.0.0.1")
                    .destIp("10.0.0.2")
                    .sourcePort(12345)
                    .destPort(80)
                    .protocol(Protocol.HTTP)
                    .capturedLength(100)
                    .wireLength(100)
                    .sourceMac("00:11:22:33:44:55")
                    .destMac("66:77:88:99:aa:bb")
                    .summary("GET / HTTP/1.1")
                    .rawBytes(new byte[0])
                    .payloadOffset(0)
                    .payloadLength(0)
                    .build());
        }

        // 2. Generate 1,500 synthetic alerts exceeding MAX_PENDING_UI_ALERTS (1,000)
        int totalAlertsToSend = 1500;
        List<Alert> alertBatch = new ArrayList<>(totalAlertsToSend);
        for (int i = 1; i <= totalAlertsToSend; i++) {
            alertBatch.add(new Alert(
                    UUID.randomUUID().toString(), "test-session",
                    Severity.LOW, "DET-TEST", "Test Alert #" + i,
                    "Description " + i, "Explanation", "Remediation", i, Instant.now()
            ));
        }

        // 3. Simulate UI thread stall/backpressure by enqueueing a blocking task on JavaFX thread
        CountDownLatch stallStarted = new CountDownLatch(1);
        CountDownLatch stallRelease = new CountDownLatch(1);
        Platform.runLater(() -> {
            stallStarted.countDown();
            try {
                stallRelease.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException ignored) {}
        });

        // Wait until JavaFX thread is actively stalled
        try {
            stallStarted.await(2, TimeUnit.SECONDS);
        } catch (InterruptedException ignored) {}

        try {
            // Enqueue batches directly into the bounded UI buffer while consumer is stalled
            mainController.enqueueBatchForUi(batch, alertBatch, null);

            // 4. Assert bounded capacity and accurate drop counters
            assertThat(mainController.getPendingUiPacketsCount())
                    .as("Pending packets buffer must be strictly bounded at capacity")
                    .isEqualTo(MainController.MAX_PENDING_UI_PACKETS);

            assertThat(mainController.getUiDroppedPackets())
                    .as("UI packet drop counter must accurately track overflows")
                    .isEqualTo(totalPacketsToSend - MainController.MAX_PENDING_UI_PACKETS);

            assertThat(mainController.getPendingUiAlertsCount())
                    .as("Pending alerts buffer must be strictly bounded at capacity")
                    .isEqualTo(MainController.MAX_PENDING_UI_ALERTS);

            assertThat(mainController.getUiDroppedAlerts())
                    .as("UI alert drop counter must accurately track overflows")
                    .isEqualTo(totalAlertsToSend - MainController.MAX_PENDING_UI_ALERTS);
        } finally {
            // Release the UI thread stall
            stallRelease.countDown();
        }

        // 5. Drain the presentation buffer on JavaFX thread
        CountDownLatch drainLatch = new CountDownLatch(1);
        Platform.runLater(() -> {
            mainController.processBufferedUiUpdate();
            drainLatch.countDown();
        });

        try {
            drainLatch.await(5, TimeUnit.SECONDS);
        } catch (InterruptedException ignored) {}

        // Buffer must now be empty and ready for subsequent traffic
        assertThat(mainController.getPendingUiPacketsCount()).isEqualTo(0);
        assertThat(mainController.getPendingUiAlertsCount()).isEqualTo(0);
    }
}
