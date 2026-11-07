package com.netguard.ui;

import com.netguard.analysis.StreamReassembler;
import com.netguard.capture.CaptureService;
import com.netguard.capture.PcapFileService;
import com.netguard.config.AppSettings;
import com.netguard.detect.DetectionEngine;
import com.netguard.model.Alert;
import com.netguard.model.CaptureState;
import com.netguard.model.PacketRecord;
import com.netguard.model.Session;
import com.netguard.privacy.ExportSanitizer;
import com.netguard.report.HtmlReportExporter;
import com.netguard.report.PdfReportExporter;
import com.netguard.storage.SettingsRepository;
import com.netguard.storage.SqliteRepository;
import javafx.application.Platform;
import javafx.stage.Stage;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Automated JavaFX Stage and Controller Smoke Check verifying:
 * 1. Demo packet table population.
 * 2. Alert generation.
 * 3. Packet details and masked hex/ASCII dump.
 * 4. Dashboard updates.
 * 5. Follow Stream conversation reassembly.
 * 6. Stop and replay capture lifecycle.
 * 7. Settings persistence.
 * 8. Report and sanitized PCAP export.
 * 9. Historical session reopening from SQLite.
 */
@Tag("javafx")
class GuiSmokeCheckTest {

    @TempDir
    Path tempDir;

    private SqliteRepository sqliteRepository;
    private SettingsRepository settingsRepository;
    private AppSettings settings;
    private CaptureService captureService;
    private StreamReassembler streamReassembler;
    private MainController mainController;

    @BeforeAll
    static void initJavaFx() {
        try {
            Platform.startup(() -> {});
        } catch (IllegalStateException ignored) {
            // Already started
        }
    }

    @BeforeEach
    void setUp() throws Exception {
        File dbFile = tempDir.resolve("gui_smoke.db").toFile();
        sqliteRepository = new SqliteRepository(dbFile.getAbsolutePath());
        settingsRepository = new SettingsRepository(tempDir.resolve("settings.properties"));
        settings = new AppSettings();

        DetectionEngine detectionEngine = new DetectionEngine();
        streamReassembler = new StreamReassembler();
        captureService = new CaptureService(detectionEngine, streamReassembler, sqliteRepository, settings);

        CountDownLatch latch = new CountDownLatch(1);
        Platform.runLater(() -> {
            mainController = new MainController(new Stage(), captureService, sqliteRepository, settingsRepository, settings, true);
            latch.countDown();
        });
        latch.await(5, TimeUnit.SECONDS);
    }

    @AfterEach
    void tearDown() {
        if (captureService != null) {
            captureService.stopCapture();
        }
        if (sqliteRepository != null) {
            sqliteRepository.close();
        }
    }

    @Test
    void testComprehensiveGuiOperations() throws Exception {
        // --- 1. Demo packet table population ---
        CountDownLatch demoLatch = new CountDownLatch(1);
        captureService.setStateChangeListener(state -> {
            if (state == CaptureState.IDLE && !mainController.getRetainedPackets().isEmpty()) {
                demoLatch.countDown();
            }
        });

        Platform.runLater(() -> mainController.startDemoCapture());

        boolean completed = demoLatch.await(8, TimeUnit.SECONDS);
        assertThat(completed).as("Demo capture must complete").isTrue();

        // Flush JavaFX queue
        runOnFxThread(() -> mainController.processBufferedUiUpdate());

        assertThat(mainController.getRetainedPackets()).isNotEmpty();
        assertThat(mainController.getRetainedPackets().size()).isEqualTo(47);
        assertThat(mainController.getPacketTable().getItems().size()).isEqualTo(47);

        // --- 2. Alert generation ---
        assertThat(mainController.getAlertList()).isNotEmpty();
        assertThat(mainController.getAlertTable().getItems()).isNotEmpty();

        // --- 3. Packet details and masked hex/ASCII ---
        PacketRecord selectedPacket = mainController.getRetainedPackets().get(0);
        runOnFxThread(() -> {
            mainController.getHexDumpView().setBytes(
                    selectedPacket.getRawBytes(),
                    selectedPacket.getPayloadOffset(),
                    true
            );
        });
        String hexText = mainController.getHexDumpView().getText();
        assertThat(hexText).isNotBlank();
        assertThat(hexText).contains("|"); // Monospaced ASCII separator

        // --- 4. Dashboard updates ---
        assertThat(mainController.getPendingUiPacketsCount()).isEqualTo(0);
        assertThat(mainController.getUiDroppedPackets()).isEqualTo(0);

        // --- 5. Follow Stream ---
        // Look for any TCP packet with payload
        PacketRecord tcpPacket = mainController.getRetainedPackets().stream()
                .filter(p -> p.getTcpFlagsSummary() != null && p.getPayloadLength() > 0)
                .findFirst().orElse(null);
        assertThat(tcpPacket).isNotNull();

        StreamReassembler.ConversationStream stream = streamReassembler.getStream(
                tcpPacket.getSourceIp(), tcpPacket.getSourcePort(),
                tcpPacket.getDestIp(), tcpPacket.getDestPort()
        );
        assertThat(stream).isNotNull();
        assertThat(stream.getTotalBytes()).isGreaterThan(0);

        // --- 6. Stop and replay ---
        runOnFxThread(() -> mainController.stopCapture());
        assertThat(captureService.getState()).isEqualTo(CaptureState.IDLE);

        CountDownLatch replayLatch = new CountDownLatch(1);
        captureService.setStateChangeListener(state -> {
            if (state == CaptureState.RUNNING) {
                replayLatch.countDown();
            }
        });
        runOnFxThread(() -> mainController.startDemoCapture());
        assertThat(replayLatch.await(5, TimeUnit.SECONDS)).isTrue();
        runOnFxThread(() -> mainController.stopCapture());

        // --- 7. Settings persistence ---
        settings.setMaskCredentials(false);
        settings.setMaxPacketTableRows(888);
        settingsRepository.save(settings);

        AppSettings reloaded = settingsRepository.load();
        assertThat(reloaded.isMaskCredentials()).isFalse();
        assertThat(reloaded.getMaxPacketTableRows()).isEqualTo(888);

        // --- 8. Report and sanitized PCAP export ---
        File htmlExport = tempDir.resolve("export_test.html").toFile();
        File pdfExport = tempDir.resolve("export_test.pdf").toFile();
        File pcapExport = tempDir.resolve("export_test.pcap").toFile();

        List<Session> historicalSessions = sqliteRepository.getAllSessions();
        assertThat(historicalSessions).isNotEmpty();
        Session capturedSession = historicalSessions.stream()
                .filter(s -> s.getPacketCount() > 0)
                .findFirst()
                .orElse(historicalSessions.get(0));

        List<Alert> alerts = mainController.getAlertList();

        com.netguard.analysis.StatsAggregator stats = new com.netguard.analysis.StatsAggregator(capturedSession.getId());
        for (PacketRecord p : mainController.getRetainedPackets()) {
            stats.recordPacket(p);
        }
        com.netguard.analysis.SessionSnapshot snapshot = stats.snapshot();

        HtmlReportExporter.exportHtml(htmlExport, capturedSession, snapshot, alerts);
        assertThat(htmlExport.exists()).isTrue();
        assertThat(htmlExport.length()).isGreaterThan(0);

        PdfReportExporter.exportPdf(pdfExport, capturedSession, snapshot, alerts);
        assertThat(pdfExport.exists()).isTrue();
        assertThat(pdfExport.length()).isGreaterThan(0);

        List<com.netguard.capture.RawPacket> sanitized = ExportSanitizer.sanitizePackets(mainController.getRetainedPackets());
        PcapFileService.writePcap(pcapExport, sanitized, PcapFileService.DLT_EN10MB);
        assertThat(pcapExport.exists()).isTrue();
        assertThat(pcapExport.length()).isGreaterThan(0);

        // --- 9. Historical session reopening from SQLite ---
        List<PacketRecord> sessionPackets = sqliteRepository.getSessionPackets(capturedSession.getId(), 50);
        assertThat(sessionPackets).isNotEmpty();
        assertThat(sessionPackets.get(0).getSessionId()).isEqualTo(capturedSession.getId());
    }

    private void runOnFxThread(Runnable r) throws Exception {
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<Throwable> err = new AtomicReference<>();
        Platform.runLater(() -> {
            try {
                r.run();
            } catch (Throwable t) {
                err.set(t);
            } finally {
                latch.countDown();
            }
        });
        latch.await(5, TimeUnit.SECONDS);
        if (err.get() != null) {
            throw new RuntimeException(err.get());
        }
    }
}
