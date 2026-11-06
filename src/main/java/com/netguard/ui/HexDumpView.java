package com.netguard.ui;

import com.netguard.privacy.CredentialRedactor;
import javafx.scene.control.TextArea;
import javafx.scene.text.Font;

import java.nio.charset.StandardCharsets;

/**
 * High-performance, monospaced Hex and ASCII dump component.
 * Supports masked redaction for sensitive payloads.
 */
public final class HexDumpView extends TextArea {

    public HexDumpView() {
        setEditable(false);
        setWrapText(false);
        setStyle("-fx-font-family: 'Consolas', 'Courier New', monospace; -fx-font-size: 12px; -fx-control-inner-background: #090d16; -fx-text-fill: #e2e8f0;");
    }

    /**
     * Renders a byte array in canonical hexdump format:
     * Offset (8 hex digits)  16 hex bytes with 8-byte spacer  |16 ASCII characters|
     */
    public void setBytes(byte[] bytes, int payloadOffset, boolean maskCredentials) {
        if (bytes == null || bytes.length == 0) {
            setText("Original packet payload was not retained.");
            return;
        }

        byte[] displayBytes = bytes;
        if (maskCredentials && payloadOffset >= 0 && payloadOffset < bytes.length) {
            byte[] payload = new byte[bytes.length - payloadOffset];
            System.arraycopy(bytes, payloadOffset, payload, 0, payload.length);
            byte[] sanitized = CredentialRedactor.sanitizePayload(payload);
            displayBytes = new byte[payloadOffset + sanitized.length];
            System.arraycopy(bytes, 0, displayBytes, 0, payloadOffset);
            System.arraycopy(sanitized, 0, displayBytes, payloadOffset, sanitized.length);
        }

        StringBuilder sb = new StringBuilder();
        int len = displayBytes.length;

        for (int i = 0; i < len; i += 16) {
            // Offset
            sb.append(String.format("%08x  ", i));

            // Hex values
            for (int j = 0; j < 16; j++) {
                if (j == 8) sb.append(' ');
                if (i + j < len) {
                    sb.append(String.format("%02x ", displayBytes[i + j]));
                } else {
                    sb.append("   ");
                }
            }

            sb.append(" |");

            // ASCII representation
            for (int j = 0; j < 16 && (i + j) < len; j++) {
                byte b = displayBytes[i + j];
                if (b >= 32 && b <= 126) {
                    sb.append((char) b);
                } else {
                    sb.append('.');
                }
            }
            sb.append("|\n");
        }

        setText(sb.toString());
        setScrollTop(0);
    }
}
