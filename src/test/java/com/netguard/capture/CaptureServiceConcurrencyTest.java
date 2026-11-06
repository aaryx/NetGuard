package com.netguard.capture;

import com.netguard.analysis.StreamReassembler;
import com.netguard.config.AppSettings;
import com.netguard.detect.DetectionEngine;
import com.netguard.model.CaptureState;
import com.netguard.storage.SqliteRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

class CaptureServiceConcurrencyTest {

    @TempDir
    Path tempDir;

    private SqliteRepository sqliteRepository;
    private CaptureService captureService;
    private DetectionEngine detectionEngine;
    private StreamReassembler streamReassembler;
    private AppSettings settings;

    @BeforeEach
    void setUp() {
        File dbFile = tempDir.resolve("concurrency_test.db").toFile();
        sqliteRepository = new SqliteRepository(dbFile.getAbsolutePath());
        detectionEngine = new DetectionEngine();
        streamReassembler = new StreamReassembler();
        settings = new AppSettings();
        captureService = new CaptureService(detectionEngine, streamReassembler, sqliteRepository, settings);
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
    void testRapidStartStopCycles() throws Exception {
        for (int i = 0; i < 5; i++) {
            captureService.startDemoCapture(null, 50);
            assertThat(captureService.getState()).isIn(CaptureState.STARTING, CaptureState.RUNNING);
            Thread.sleep(30);
            captureService.stopCapture();
            assertThat(captureService.getState()).isEqualTo(CaptureState.IDLE);
        }
    }

    @Test
    void testRestartAfterError() throws Exception {
        // Attempt to import a non-existent PCAP file to cleanly trigger an error state
        File nonExistent = tempDir.resolve("non_existent_capture.pcap").toFile();
        try {
            captureService.importPcapFile(nonExistent);
        } catch (IOException expected) {
            // Expected failure
        }

        assertThat(captureService.getState()).isEqualTo(CaptureState.ERROR);

        // Crucial requirement: Service MUST recover and restart smoothly after error
        captureService.startDemoCapture(null, 10);
        assertThat(captureService.getState()).isIn(CaptureState.STARTING, CaptureState.RUNNING);

        captureService.stopCapture();
        assertThat(captureService.getState()).isEqualTo(CaptureState.IDLE);
    }

    @Test
    void testStopWhileIngressQueueIsActiveTerminatesCleanly() throws Exception {
        // Start demo with 0 delay (fastest throughput)
        captureService.startDemoCapture(null, 0);

        // Wait briefly for pipeline to be actively processing packets
        Thread.sleep(50);

        // Stop capture while pipeline is active
        long start = System.currentTimeMillis();
        captureService.stopCapture();
        long elapsed = System.currentTimeMillis() - start;

        // Must stop cleanly without deadlock (well under 4 seconds)
        assertThat(elapsed).isLessThan(4000);
        assertThat(captureService.getState()).isEqualTo(CaptureState.IDLE);
    }
}
