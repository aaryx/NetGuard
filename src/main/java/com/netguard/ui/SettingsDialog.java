package com.netguard.ui;

import com.netguard.config.AppSettings;
import com.netguard.storage.SettingsRepository;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.stage.Modality;
import javafx.stage.Stage;

import java.util.Map;

/**
 * Settings configuration dialog.
 * Validates user-controlled thresholds and persists configuration.
 */
public final class SettingsDialog {

    private SettingsDialog() {}

    public static void show(Stage owner, AppSettings settings, SettingsRepository repository) {
        Stage stage = new Stage();
        stage.initOwner(owner);
        stage.initModality(Modality.WINDOW_MODAL);
        stage.setTitle("NetGuard – Configuration Settings");

        VBox root = new VBox(14);
        root.setPadding(new Insets(18));
        root.setStyle("-fx-background-color: #0f172a;");

        Label header = new Label("Application & Detector Configuration");
        header.setStyle("-fx-font-weight: bold; -fx-font-size: 15px; -fx-text-fill: #38bdf8;");

        Label note = new Label("Note: Stateful detector changes take effect on the next capture session.");
        note.setStyle("-fx-text-fill: #94a3b8; -fx-font-size: 11px;");

        TabPane tabPane = new TabPane();
        tabPane.setTabClosingPolicy(TabPane.TabClosingPolicy.UNAVAILABLE);
        VBox.setVgrow(tabPane, Priority.ALWAYS);

        // --- Tab 1: General & Privacy ---
        VBox generalBox = new VBox(12);
        generalBox.setPadding(new Insets(14));

        CheckBox maskCredsCheck = new CheckBox("Mask Credentials in UI, Dumps & Reports (Recommended)");
        maskCredsCheck.setSelected(settings.isMaskCredentials());
        maskCredsCheck.setStyle("-fx-text-fill: #f8fafc; -fx-font-weight: bold;");

        Label maskWarning = new Label("Unchecking masking temporarily reveals raw credentials in memory. Data is still never saved to disk.");
        maskWarning.setStyle("-fx-text-fill: #f59e0b; -fx-font-size: 11px;");

        GridPane genGrid = new GridPane();
        genGrid.setHgap(10);
        genGrid.setVgap(10);

        Label maxRowsLbl = new Label("Max Packet Table Rows:");
        maxRowsLbl.setStyle("-fx-text-fill: #cbd5e1;");
        TextField maxRowsField = new TextField(String.valueOf(settings.getMaxPacketTableRows()));
        genGrid.add(maxRowsLbl, 0, 0);
        genGrid.add(maxRowsField, 1, 0);

        Label maxStreamLbl = new Label("Max Stream Retention (Bytes):");
        maxStreamLbl.setStyle("-fx-text-fill: #cbd5e1;");
        TextField maxStreamField = new TextField(String.valueOf(settings.getMaxStreamRetentionBytes()));
        genGrid.add(maxStreamLbl, 0, 1);
        genGrid.add(maxStreamField, 1, 1);

        generalBox.getChildren().addAll(maskCredsCheck, maskWarning, new Separator(), genGrid);
        Tab tabGeneral = new Tab("General & Privacy", generalBox);

        // --- Tab 2: Detector Enable / Disable ---
        VBox detectTogglesBox = new VBox(10);
        detectTogglesBox.setPadding(new Insets(14));

        Map<String, String> names = Map.of(
                "DET-CLEARTEXT-CRED", "Cleartext Credential Exposure Detector",
                "DET-INSECURE-PROTO", "Insecure Legacy Protocol Detector",
                "DET-WEAK-TLS", "Weak TLS/SSL Version Detector",
                "DET-PORT-SCAN", "Port Scan Reconnaissance Detector",
                "DET-ARP-SPOOF", "ARP Cache Poisoning Detector",
                "DET-SYN-FLOOD", "TCP SYN Flood DoS Detector",
                "DET-DNS-ANOMALY", "DNS Tunneling & Anomaly Detector"
        );

        Map<String, CheckBox> toggleMap = new java.util.HashMap<>();
        for (var entry : names.entrySet()) {
            CheckBox cb = new CheckBox(entry.getValue());
            cb.setSelected(settings.isDetectorEnabled(entry.getKey()));
            cb.setStyle("-fx-text-fill: #f8fafc;");
            toggleMap.put(entry.getKey(), cb);
            detectTogglesBox.getChildren().add(cb);
        }
        Tab tabToggles = new Tab("Enabled Detectors", detectTogglesBox);

        // --- Tab 3: Thresholds & Sensitivity ---
        GridPane threshGrid = new GridPane();
        threshGrid.setHgap(12);
        threshGrid.setVgap(10);
        threshGrid.setPadding(new Insets(14));

        TextField portThreshField = new TextField(String.valueOf(settings.getPortScanThreshold()));
        TextField portWindowField = new TextField(String.valueOf(settings.getPortScanWindowSeconds()));
        TextField synThreshField = new TextField(String.valueOf(settings.getSynFloodThreshold()));
        TextField synWindowField = new TextField(String.valueOf(settings.getSynFloodWindowSeconds()));
        TextField dnsLabelField = new TextField(String.valueOf(settings.getDnsLabelLengthThreshold()));
        TextField dnsEntropyField = new TextField(String.valueOf(settings.getDnsEntropyThreshold()));
        TextField dnsTxtField = new TextField(String.valueOf(settings.getDnsTxtQueryThreshold()));

        int row = 0;
        threshGrid.add(makeLabel("Port Scan Threshold (Ports):"), 0, row); threshGrid.add(portThreshField, 1, row++);
        threshGrid.add(makeLabel("Port Scan Window (Seconds):"), 0, row); threshGrid.add(portWindowField, 1, row++);
        threshGrid.add(makeLabel("SYN Flood Threshold (Attempts):"), 0, row); threshGrid.add(synThreshField, 1, row++);
        threshGrid.add(makeLabel("SYN Flood Window (Seconds):"), 0, row); threshGrid.add(synWindowField, 1, row++);
        threshGrid.add(makeLabel("DNS Max Label Length:"), 0, row); threshGrid.add(dnsLabelField, 1, row++);
        threshGrid.add(makeLabel("DNS Shannon Entropy (bits/char):"), 0, row); threshGrid.add(dnsEntropyField, 1, row++);
        threshGrid.add(makeLabel("DNS Max TXT Queries / 10s:"), 0, row); threshGrid.add(dnsTxtField, 1, row++);

        Tab tabThresh = new Tab("Detection Thresholds", threshGrid);

        tabPane.getTabs().addAll(tabGeneral, tabToggles, tabThresh);

        // Buttons
        HBox footer = new HBox(12);
        footer.setAlignment(Pos.CENTER_RIGHT);

        Button saveBtn = new Button("Save Settings");
        saveBtn.getStyleClass().add("button-primary");
        saveBtn.setOnAction(e -> {
            try {
                settings.setMaskCredentials(maskCredsCheck.isSelected());
                settings.setMaxPacketTableRows(Integer.parseInt(maxRowsField.getText().trim()));
                settings.setMaxStreamRetentionBytes(Integer.parseInt(maxStreamField.getText().trim()));

                settings.setPortScanThreshold(Integer.parseInt(portThreshField.getText().trim()));
                settings.setPortScanWindowSeconds(Integer.parseInt(portWindowField.getText().trim()));
                settings.setSynFloodThreshold(Integer.parseInt(synThreshField.getText().trim()));
                settings.setSynFloodWindowSeconds(Integer.parseInt(synWindowField.getText().trim()));
                settings.setDnsLabelLengthThreshold(Integer.parseInt(dnsLabelField.getText().trim()));
                settings.setDnsEntropyThreshold(Double.parseDouble(dnsEntropyField.getText().trim()));
                settings.setDnsTxtQueryThreshold(Integer.parseInt(dnsTxtField.getText().trim()));

                for (var entry : toggleMap.entrySet()) {
                    settings.setDetectorEnabled(entry.getKey(), entry.getValue().isSelected());
                }

                repository.save(settings);
                stage.close();
            } catch (Exception ex) {
                Alert err = new Alert(Alert.AlertType.ERROR, "Invalid setting value: " + ex.getMessage(), ButtonType.OK);
                err.showAndWait();
            }
        });

        Button cancelBtn = new Button("Cancel");
        cancelBtn.setOnAction(e -> stage.close());

        footer.getChildren().addAll(saveBtn, cancelBtn);

        root.getChildren().addAll(header, note, tabPane, footer);

        Scene scene = new Scene(root, 580, 460);
        if (SettingsDialog.class.getResource("dark-theme.css") != null) {
            scene.getStylesheets().add(SettingsDialog.class.getResource("dark-theme.css").toExternalForm());
        }
        stage.setScene(scene);
        stage.showAndWait();
    }

    private static Label makeLabel(String text) {
        Label l = new Label(text);
        l.setStyle("-fx-text-fill: #cbd5e1;");
        return l;
    }
}
