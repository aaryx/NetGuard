package com.netguard.capture;

import com.netguard.analysis.StreamReassembler;
import com.netguard.config.AppSettings;
import com.netguard.detect.DetectionEngine;
import com.netguard.model.CaptureState;
import com.netguard.model.PacketRecord;
import com.netguard.model.Protocol;
import com.netguard.storage.SqliteRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Deterministic test verifying that NetGuard's Demo Mode and offline PCAP inspection
 * operate completely independently of native packet capture drivers (Npcap/libpcap)
 * and without administrator privileges.
 */
class NativeIndependentDemoTest {

    @TempDir
    Path tempDir;

    private SqliteRepository sqliteRepository;
    private File dbFile;

    @BeforeEach
    void setUp() {
        System.setProperty("netguard.disableNativeCapture", "true");
        dbFile = tempDir.resolve("demo_native_independent.db").toFile();
        sqliteRepository = new SqliteRepository(dbFile.getAbsolutePath());
    }

    @AfterEach
    void tearDown() {
        System.clearProperty("netguard.disableNativeCapture");
        if (sqliteRepository != null) {
            sqliteRepository.close();
        }
    }

    @Test
    void testDemoModeOperatesWithoutNativeCaptureLibraries() throws Exception {
        // 1. Verify native capture is reported as unavailable and disabled
        assertThat(InterfaceProvider.isNativeCaptureDisabled()).isTrue();
        assertThat(InterfaceProvider.isNativeCaptureAvailable()).isFalse();
        assertThat(InterfaceProvider.getAvailableInterfaces()).isEmpty();

        // 2. Verify LiveCaptureSource fails fast without attempting JNA/driver operations
        LiveCaptureSource liveSource = new LiveCaptureSource("eth0", "", false);
        assertThatThrownBy(liveSource::open)
                .isInstanceOf(IOException.class)
                .hasMessageContaining("Native packet capture is disabled");
        assertThat(LiveCaptureSource.validateBpf("tcp port 80", 1))
                .contains("Native packet capture is disabled");

        // 3. Instantiate CaptureService and start Demo Mode
        DetectionEngine detectionEngine = new DetectionEngine();
        StreamReassembler streamReassembler = new StreamReassembler();
        AppSettings settings = new AppSettings();

        CaptureService captureService = new CaptureService(detectionEngine, streamReassembler, sqliteRepository, settings);

        List<PacketRecord> receivedPackets = Collections.synchronizedList(new ArrayList<>());
        CountDownLatch finishedLatch = new CountDownLatch(1);

        captureService.setBatchListener((newPackets, newAlerts, snapshot) -> {
            if (newPackets != null) {
                receivedPackets.addAll(newPackets);
            }
        });

        captureService.setStateChangeListener(state -> {
            if (state == CaptureState.IDLE && !receivedPackets.isEmpty()) {
                finishedLatch.countDown();
            }
        });

        // Start Demo simulation (0 ms delay for fast test execution)
        captureService.startDemoCapture(null, 0);

        boolean completed = finishedLatch.await(5, TimeUnit.SECONDS);
        assertThat(completed).as("Demo capture completed successfully").isTrue();

        // 4. Verify that packets were fully parsed and classified
        assertThat(receivedPackets).isNotEmpty();
        assertThat(receivedPackets.size()).isEqualTo(47);

        boolean hasDns = receivedPackets.stream().anyMatch(p -> p.getProtocol() == Protocol.DNS);
        boolean hasTls = receivedPackets.stream().anyMatch(p -> p.getProtocol() == Protocol.TLS);
        boolean hasHttp = receivedPackets.stream().anyMatch(p -> p.getProtocol() == Protocol.HTTP);
        boolean hasTcp = receivedPackets.stream().anyMatch(p -> p.getProtocol() == Protocol.TCP);

        assertThat(hasDns).isTrue();
        assertThat(hasTls).isTrue();
        assertThat(hasHttp).isTrue();
        assertThat(hasTcp).isTrue();

        // 5. Verify database recorded session metadata
        var recentSessions = sqliteRepository.getAllSessions();
        assertThat(recentSessions).isNotEmpty();
        assertThat(recentSessions.get(0).getPacketCount()).isGreaterThan(0);
    }
}
