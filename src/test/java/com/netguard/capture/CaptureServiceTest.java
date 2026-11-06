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
import java.nio.file.Path;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

class CaptureServiceTest {

    private SqliteRepository repository;
    private CaptureService captureService;

    @BeforeEach
    void setUp(@TempDir Path tempDir) {
        Path dbPath = tempDir.resolve("capture_test.db");
        repository = new SqliteRepository(dbPath.toString());
        DetectionEngine engine = new DetectionEngine();
        StreamReassembler stream = new StreamReassembler();
        AppSettings settings = new AppSettings();

        captureService = new CaptureService(engine, stream, repository, settings);
    }

    @AfterEach
    void tearDown() {
        if (captureService != null) {
            captureService.stopCapture();
        }
        if (repository != null) {
            repository.close();
        }
    }

    @Test
    void testDemoCapturePipelineProcessesPacketsAndFiresBatch() throws Exception {
        File sampleFile = new File("src/test/resources/sample.pcap");
        assertThat(sampleFile).exists();

        CountDownLatch alertLatch = new CountDownLatch(1);
        AtomicInteger totalPacketsReceived = new AtomicInteger(0);
        AtomicBoolean alertsObserved = new AtomicBoolean(false);

        captureService.setBatchListener((newPackets, newAlerts, snapshot) -> {
            totalPacketsReceived.addAndGet(newPackets.size());
            if (!newAlerts.isEmpty()) {
                alertsObserved.set(true);
                alertLatch.countDown();
            }
        });

        // Start Demo mode with 0ms delay for fast test execution
        captureService.startDemoCapture(sampleFile, 0);

        assertThat(captureService.getState()).isIn(CaptureState.STARTING, CaptureState.RUNNING);

        // Wait for alerts to be produced and flushed in batches
        boolean ok = alertLatch.await(5, TimeUnit.SECONDS);
        assertThat(ok).isTrue();

        captureService.stopCapture();
        assertThat(captureService.getState()).isEqualTo(CaptureState.IDLE);

        assertThat(totalPacketsReceived.get()).isGreaterThan(0);
        assertThat(alertsObserved.get()).isTrue();
    }
}
