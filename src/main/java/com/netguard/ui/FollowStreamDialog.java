package com.netguard.ui;

import com.netguard.analysis.StreamReassembler;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.*;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.layout.*;
import javafx.scene.text.Text;
import javafx.scene.text.TextFlow;
import javafx.stage.Modality;
import javafx.stage.Stage;

import java.util.List;

/**
 * Dialog displaying reconstructed bidirectional TCP conversation streams.
 */
public final class FollowStreamDialog {

    private FollowStreamDialog() {}

    public static void show(Stage owner, StreamReassembler.ConversationStream stream) {
        Stage stage = new Stage();
        stage.initOwner(owner);
        stage.initModality(Modality.WINDOW_MODAL);
        stage.setTitle("NetGuard – Follow TCP Stream [" + (stream != null ? stream.getConversationId() : "N/A") + "]");

        VBox root = new VBox(10);
        root.setPadding(new Insets(16));
        root.setStyle("-fx-background-color: #0f172a;");

        // Header
        Label title = new Label(stream != null
                ? "TCP Conversation: " + stream.getClientEndpoint() + " <--> " + stream.getServerEndpoint()
                : "No TCP Stream Data Available");
        title.setStyle("-fx-font-weight: bold; -fx-font-size: 14px; -fx-text-fill: #38bdf8;");

        Label subtitle = new Label("Client -> Server (Blue) | Server -> Client (Amber). Credentials masked by default.");
        subtitle.setStyle("-fx-text-fill: #94a3b8; -fx-font-size: 11px;");

        // TextFlow inside ScrollPane for colored multi-turn stream display
        TextFlow textFlow = new TextFlow();
        textFlow.setStyle("-fx-background-color: #090d16; -fx-padding: 12px;");

        StringBuilder fullTextToCopy = new StringBuilder();

        if (stream != null && !stream.getChunks().isEmpty() && stream.getTotalBytes() > 0) {
            List<StreamReassembler.StreamChunk> chunks = stream.getChunks();
            for (StreamReassembler.StreamChunk c : chunks) {
                Text t = new Text(c.getText());
                t.setStyle("-fx-font-family: 'Consolas', monospace; -fx-font-size: 12px;");
                if (c.isGapMarker()) {
                    t.setStyle(t.getStyle() + "; -fx-fill: #ef4444; -fx-font-weight: bold;");
                } else if (c.isClientToServer()) {
                    t.setStyle(t.getStyle() + "; -fx-fill: #38bdf8;"); // Blue/Cyan for Client
                } else {
                    t.setStyle(t.getStyle() + "; -fx-fill: #fbbf24;"); // Amber for Server
                }
                textFlow.getChildren().add(t);
                fullTextToCopy.append(c.getText());
            }

            if (stream.isTruncated()) {
                Text trunc = new Text("\n[... Stream retention limit reached (256 KB) ...]\n");
                trunc.setStyle("-fx-font-family: 'Consolas', monospace; -fx-font-size: 12px; -fx-fill: #f59e0b; -fx-font-weight: bold;");
                textFlow.getChildren().add(trunc);
            }
        } else {
            Text empty = new Text("Original packet payload was not retained.");
            empty.setStyle("-fx-font-family: 'Consolas', monospace; -fx-font-size: 13px; -fx-fill: #94a3b8; -fx-font-style: italic;");
            textFlow.getChildren().add(empty);
        }

        ScrollPane scroll = new ScrollPane(textFlow);
        scroll.setFitToWidth(true);
        VBox.setVgrow(scroll, Priority.ALWAYS);
        scroll.setStyle("-fx-background: #090d16; -fx-border-color: #334155;");

        // Bottom Controls
        HBox footer = new HBox(12);
        footer.setAlignment(Pos.CENTER_RIGHT);

        Label byteInfo = new Label(stream != null ? "Total Reassembled Bytes: " + stream.getTotalBytes() : "");
        byteInfo.setStyle("-fx-text-fill: #94a3b8; -fx-font-size: 11px;");

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        Button copyBtn = new Button("Copy Stream");
        copyBtn.setOnAction(e -> {
            Clipboard clipboard = Clipboard.getSystemClipboard();
            ClipboardContent content = new ClipboardContent();
            content.putString(fullTextToCopy.toString());
            clipboard.setContent(content);
            copyBtn.setText("Copied!");
        });

        Button closeBtn = new Button("Close");
        closeBtn.setOnAction(e -> stage.close());

        footer.getChildren().addAll(byteInfo, spacer, copyBtn, closeBtn);

        root.getChildren().addAll(title, subtitle, scroll, footer);

        Scene scene = new Scene(root, 750, 520);
        if (FollowStreamDialog.class.getResource("dark-theme.css") != null) {
            scene.getStylesheets().add(FollowStreamDialog.class.getResource("dark-theme.css").toExternalForm());
        }
        stage.setScene(scene);
        stage.showAndWait();
    }
}
