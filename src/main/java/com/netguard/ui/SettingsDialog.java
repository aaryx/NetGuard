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

import java.util.LinkedHashMap;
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

        Map<String, String> names = new LinkedHashMap<>();
        names.put("DET-CLEARTEXT-CRED", "Cleartext Credential Exposure Detector");
        names.put("DET-INSECURE-PROTO", "Insecure Legacy Protocol Detector");
        names.put("DET-WEAK-TLS", "Weak TLS/SSL Version Detector");
        names.put("DET-PORT-SCAN", "Port Scan Reconnaissance Detector");
        names.put("DET-ARP-SPOOF", "ARP Cache Poisoning Detector");
        names.put("DET-SYN-FLOOD", "TCP SYN Flood DoS Detector");
        names.put("DET-DNS-ANOMALY", "DNS Tunneling & Anomaly Detector");
        names.put("dns-failure-burst", "DNS NXDOMAIN / Failure Burst Detector");
        names.put("tcp-retransmission-spike", "TCP Retransmission Spike Detector");
        names.put("excessive-fan-out", "Excessive Endpoint Fan-Out Detector");
        names.put("traffic-volume-spike", "Traffic Volume Spike Detector");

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
        TextField dnsFailureBurstField = new TextField(String.valueOf(settings.getDnsFailureBurstThreshold()));
        TextField tcpRetransField = new TextField(String.valueOf(settings.getTcpRetransmissionThreshold()));
        TextField fanOutField = new TextField(String.valueOf(settings.getExcessiveFanOutThreshold()));
        TextField volumeSpikeField = new TextField(String.valueOf(settings.getVolumeSpikeMultiplier()));

        int row = 0;
        threshGrid.add(makeLabel("Port Scan Threshold (3–1000):"), 0, row); threshGrid.add(portThreshField, 1, row++);
        threshGrid.add(makeLabel("Port Scan Window (1–300s):"), 0, row); threshGrid.add(portWindowField, 1, row++);
        threshGrid.add(makeLabel("SYN Flood Threshold (5–10,000):"), 0, row); threshGrid.add(synThreshField, 1, row++);
        threshGrid.add(makeLabel("SYN Flood Window (1–120s):"), 0, row); threshGrid.add(synWindowField, 1, row++);
        threshGrid.add(makeLabel("DNS Max Label Length (10–63):"), 0, row); threshGrid.add(dnsLabelField, 1, row++);
        threshGrid.add(makeLabel("DNS Shannon Entropy (1.0–8.0):"), 0, row); threshGrid.add(dnsEntropyField, 1, row++);
        threshGrid.add(makeLabel("DNS Max TXT Queries (3–500):"), 0, row); threshGrid.add(dnsTxtField, 1, row++);
        threshGrid.add(makeLabel("DNS Failure Burst Count (2–100):"), 0, row); threshGrid.add(dnsFailureBurstField, 1, row++);
        threshGrid.add(makeLabel("TCP Retransmissions (3–500):"), 0, row); threshGrid.add(tcpRetransField, 1, row++);
        threshGrid.add(makeLabel("Excessive Fan-Out Peers (5–1000):"), 0, row); threshGrid.add(fanOutField, 1, row++);
        threshGrid.add(makeLabel("Traffic Spike Multiplier (1.5–50x):"), 0, row); threshGrid.add(volumeSpikeField, 1, row++);

        ScrollPane threshScroll = new ScrollPane(threshGrid);
        threshScroll.setFitToWidth(true);
        threshScroll.setStyle("-fx-background: transparent; -fx-background-color: transparent;");
        Tab tabThresh = new Tab("Detection Thresholds", threshScroll);

        tabPane.getTabs().addAll(tabGeneral, tabToggles, tabThresh);

        // Buttons
        HBox footer = new HBox(12);
        footer.setAlignment(Pos.CENTER_RIGHT);

        Button saveBtn = new Button("Save Settings");
        saveBtn.getStyleClass().add("button-primary");
        saveBtn.setOnAction(e -> {
            try {
                int maxRows = Integer.parseInt(maxRowsField.getText().trim());
                if (maxRows < 500 || maxRows > 100_000) throw new IllegalArgumentException("Max rows must be between 500 and 100,000");

                int maxStream = Integer.parseInt(maxStreamField.getText().trim());
                if (maxStream < 16384 || maxStream > 5_242_880) throw new IllegalArgumentException("Stream retention must be between 16 KB and 5 MB");

                int portThresh = Integer.parseInt(portThreshField.getText().trim());
                if (portThresh < 3 || portThresh > 1000) throw new IllegalArgumentException("Port scan threshold must be between 3 and 1000");

                int portWin = Integer.parseInt(portWindowField.getText().trim());
                if (portWin < 1 || portWin > 300) throw new IllegalArgumentException("Port scan window must be between 1 and 300s");

                int synThresh = Integer.parseInt(synThreshField.getText().trim());
                if (synThresh < 5 || synThresh > 10_000) throw new IllegalArgumentException("SYN flood threshold must be between 5 and 10,000");

                int synWin = Integer.parseInt(synWindowField.getText().trim());
                if (synWin < 1 || synWin > 120) throw new IllegalArgumentException("SYN flood window must be between 1 and 120s");

                int dnsLabel = Integer.parseInt(dnsLabelField.getText().trim());
                if (dnsLabel < 10 || dnsLabel > 63) throw new IllegalArgumentException("DNS label length must be between 10 and 63");

                double dnsEntropy = Double.parseDouble(dnsEntropyField.getText().trim());
                if (dnsEntropy < 1.0 || dnsEntropy > 8.0) throw new IllegalArgumentException("DNS entropy must be between 1.0 and 8.0");

                int dnsTxt = Integer.parseInt(dnsTxtField.getText().trim());
                if (dnsTxt < 3 || dnsTxt > 500) throw new IllegalArgumentException("DNS TXT query count must be between 3 and 500");

                int dnsFail = Integer.parseInt(dnsFailureBurstField.getText().trim());
                if (dnsFail < 2 || dnsFail > 100) throw new IllegalArgumentException("DNS failure burst threshold must be between 2 and 100");

                int tcpRetrans = Integer.parseInt(tcpRetransField.getText().trim());
                if (tcpRetrans < 3 || tcpRetrans > 500) throw new IllegalArgumentException("TCP retransmission threshold must be between 3 and 500");

                int fanOut = Integer.parseInt(fanOutField.getText().trim());
                if (fanOut < 5 || fanOut > 1000) throw new IllegalArgumentException("Fan-out threshold must be between 5 and 1000");

                double volSpike = Double.parseDouble(volumeSpikeField.getText().trim());
                if (volSpike < 1.5 || volSpike > 50.0) throw new IllegalArgumentException("Volume spike multiplier must be between 1.5 and 50.0");

                settings.setMaskCredentials(maskCredsCheck.isSelected());
                settings.setMaxPacketTableRows(maxRows);
                settings.setMaxStreamRetentionBytes(maxStream);
                settings.setPortScanThreshold(portThresh);
                settings.setPortScanWindowSeconds(portWin);
                settings.setSynFloodThreshold(synThresh);
                settings.setSynFloodWindowSeconds(synWin);
                settings.setDnsLabelLengthThreshold(dnsLabel);
                settings.setDnsEntropyThreshold(dnsEntropy);
                settings.setDnsTxtQueryThreshold(dnsTxt);
                settings.setDnsFailureBurstThreshold(dnsFail);
                settings.setTcpRetransmissionThreshold(tcpRetrans);
                settings.setExcessiveFanOutThreshold(fanOut);
                settings.setVolumeSpikeMultiplier(volSpike);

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
