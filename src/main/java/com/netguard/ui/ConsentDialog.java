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

/**
 * Mandatory operator authorization and consent dialog.
 * Requires confirmation before live network adapter monitoring is permitted.
 */
public final class ConsentDialog {

    private ConsentDialog() {}

    /**
     * Shows the operator consent dialog. Returns true if accepted, false otherwise.
     */
    public static boolean checkConsent(Stage owner, AppSettings settings, SettingsRepository repo) {
        if (settings.isConsentAccepted()) {
            return true;
        }

        Stage stage = new Stage();
        stage.initOwner(owner);
        stage.initModality(Modality.APPLICATION_MODAL);
        stage.setTitle("NetGuard – Authorization & Monitoring Policy");

        VBox root = new VBox(14);
        root.setPadding(new Insets(20));
        root.setStyle("-fx-background-color: #0f172a;");

        Label title = new Label("Network Authorization Notice");
        title.setStyle("-fx-font-weight: bold; -fx-font-size: 16px; -fx-text-fill: #ef4444;");

        TextArea text = new TextArea("""
NetGuard is a defensive and educational network traffic analyzer designed exclusively for passively monitoring network adapters and traffic flows that the operator owns or has explicit authorization to inspect.

IMPORTANT COMPLIANCE REQUIREMENTS:
1. Use only on networks you own or are authorized to monitor.
2. Capturing traffic on unauthorized networks may violate computer crime and privacy laws.
3. Live captures can reveal confidential passwords and session tokens in cleartext.
4. NetGuard masks observed secrets by default and performs all detection entirely locally.
5. Passive monitoring on switched networks does not intercept third-party unicast traffic without a dedicated mirror/SPAN port.

By proceeding with Live Capture, you confirm that you have obtained all necessary authorization to monitor the selected network interface.
""");
        text.setEditable(false);
        text.setWrapText(true);
        text.setStyle("-fx-control-inner-background: #1e293b; -fx-text-fill: #f8fafc; -fx-font-size: 12px;");
        VBox.setVgrow(text, Priority.ALWAYS);

        CheckBox acceptCheck = new CheckBox("I am authorized to monitor this network and agree to the policy");
        acceptCheck.setStyle("-fx-text-fill: #f8fafc; -fx-font-weight: bold;");

        HBox footer = new HBox(12);
        footer.setAlignment(Pos.CENTER_RIGHT);

        Button acceptBtn = new Button("Accept & Enable Live Capture");
        acceptBtn.getStyleClass().add("button-primary");
        acceptBtn.setDisable(true);

        acceptCheck.selectedProperty().addListener((obs, oldV, newV) -> acceptBtn.setDisable(!newV));

        Button cancelBtn = new Button("Decline (Demo Mode Only)");
        cancelBtn.setOnAction(e -> stage.close());

        final boolean[] accepted = {false};

        acceptBtn.setOnAction(e -> {
            accepted[0] = true;
            settings.setConsentAccepted(true);
            repo.save(settings);
            stage.close();
        });

        footer.getChildren().addAll(cancelBtn, acceptBtn);
        root.getChildren().addAll(title, text, acceptCheck, footer);

        Scene scene = new Scene(root, 620, 420);
        if (ConsentDialog.class.getResource("dark-theme.css") != null) {
            scene.getStylesheets().add(ConsentDialog.class.getResource("dark-theme.css").toExternalForm());
        }
        stage.setScene(scene);
        stage.showAndWait();

        return accepted[0];
    }
}
