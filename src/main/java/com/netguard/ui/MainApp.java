package com.netguard.ui;

import com.netguard.analysis.StreamReassembler;
import com.netguard.capture.CaptureService;
import com.netguard.config.AppSettings;
import com.netguard.config.DataDirectoryConfig;
import com.netguard.detect.DetectionEngine;
import com.netguard.storage.SettingsRepository;
import com.netguard.storage.SqliteRepository;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.scene.Scene;
import javafx.stage.Stage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Arrays;
import java.util.List;

/**
 * NetGuard JavaFX Application Entry Point.
 * Sets up dependency injection, database lifecycle, dark theme stylesheet, and processes CLI flags.
 */
public class MainApp extends Application {
    private static final Logger log = LoggerFactory.getLogger(MainApp.class);

    private SqliteRepository sqliteRepository;
    private SettingsRepository settingsRepository;
    private AppSettings settings;
    private CaptureService captureService;
    private MainController mainController;

    private static String[] launchArgs = new String[0];

    @Override
    public void start(Stage primaryStage) {
        log.info("Launching NetGuard desktop application...");

        // 0. Parse data directory override before initializing storage
        parseDataDirOverride(launchArgs);
        try {
            Parameters params = getParameters();
            if (params != null && params.getRaw() != null) {
                parseDataDirOverride(params.getRaw().toArray(new String[0]));
            }
        } catch (Exception ignored) {}

        // 1. Storage & Settings
        this.settingsRepository = new SettingsRepository();
        this.settings = settingsRepository.load();
        this.sqliteRepository = new SqliteRepository();

        // 2. Detection & Reassembly Engines
        DetectionEngine detectionEngine = new DetectionEngine();
        // Synchronize detector toggles with persisted settings
        for (var entry : settings.getDetectorToggles().entrySet()) {
            detectionEngine.setEnabled(entry.getKey(), entry.getValue());
        }

        StreamReassembler streamReassembler = new StreamReassembler();

        // 3. Capture Service Pipeline
        this.captureService = new CaptureService(detectionEngine, streamReassembler, sqliteRepository, settings);

        // 4. Check Command Line Arguments (e.g. --demo) before UI initialization
        Parameters params = null;
        try { params = getParameters(); } catch (Exception ignored) {}
        List<String> rawArgs = (params != null) ? params.getRaw() : List.of();
        String sysPropArgs = System.getProperty("javafx.args", "");
        log.info("App arguments: rawArgs={}, launchArgs={}, sysPropArgs={}", rawArgs, Arrays.toString(launchArgs), sysPropArgs);
        boolean isDemo = rawArgs.stream().anyMatch(a -> a.contains("--demo"))
                || Arrays.stream(launchArgs).anyMatch(a -> a.contains("--demo"))
                || sysPropArgs.contains("--demo");

        // 5. Main Controller & Stage Setup (bypass native adapter scan when running in Demo Mode)
        this.mainController = new MainController(primaryStage, captureService, sqliteRepository, settingsRepository, settings, isDemo);

        Scene scene = new Scene(mainController.getRoot(), 1200, 780);
        if (getClass().getResource("dark-theme.css") != null) {
            scene.getStylesheets().add(getClass().getResource("dark-theme.css").toExternalForm());
        }

        primaryStage.setTitle("NetGuard 2.0 – Passive Network Investigation & Security Analyzer");
        primaryStage.setScene(scene);
        primaryStage.setOnCloseRequest(e -> shutdown());
        primaryStage.show();

        if (isDemo) {
            log.info("Starting in automatic Demo Mode (--demo flag specified)...");
            Platform.runLater(mainController::startDemoCapture);
        }
    }

    private void shutdown() {
        log.info("Shutting down NetGuard...");
        if (captureService != null) {
            captureService.stopCapture();
        }
        if (sqliteRepository != null) {
            sqliteRepository.close();
        }
    }

    @Override
    public void stop() {
        shutdown();
    }

    private static void parseDataDirOverride(String[] args) {
        if (args == null) return;
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            if (a.startsWith("--data-dir=")) {
                DataDirectoryConfig.setDataDirectory(a.substring("--data-dir=".length()));
            } else if ("--data-dir".equalsIgnoreCase(a) && i + 1 < args.length) {
                DataDirectoryConfig.setDataDirectory(args[++i]);
            }
        }
    }

    public static void main(String[] args) {
        launchArgs = (args != null) ? args : new String[0];
        parseDataDirOverride(launchArgs);
        launch(args);
    }
}
