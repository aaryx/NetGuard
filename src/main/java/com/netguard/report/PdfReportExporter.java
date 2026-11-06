package com.netguard.report;

import com.netguard.analysis.SessionSnapshot;
import com.netguard.model.Alert;
import com.netguard.model.Protocol;
import com.netguard.model.Session;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;

import java.io.File;
import java.io.IOException;
import java.util.List;
import java.util.Map;

/**
 * Exports comprehensive, paginated defensive security summary reports in PDF format.
 * Adheres to bounds: avoids text overflow, handles multi-page layout, escapes control characters,
 * and contains NO sensitive cleartext credentials or raw payloads.
 */
public final class PdfReportExporter {

    private PdfReportExporter() {}

    public static void exportPdf(File outputFile, Session session, SessionSnapshot snapshot, List<Alert> alerts) throws IOException {
        try (PDDocument document = new PDDocument()) {
            PDType1Font fontBold = new PDType1Font(Standard14Fonts.FontName.HELVETICA_BOLD);
            PDType1Font fontRegular = new PDType1Font(Standard14Fonts.FontName.HELVETICA);

            PDPage page = new PDPage(PDRectangle.LETTER);
            document.addPage(page);

            PDPageContentStream cs = new PDPageContentStream(document, page);
            float y = 740;
            float margin = 50;

            // Header Title
            cs.beginText();
            cs.setFont(fontBold, 18);
            cs.newLineAtOffset(margin, y);
            cs.showText("NetGuard - Network Security Analysis Report");
            cs.endText();
            y -= 25;

            // Session Metadata
            cs.beginText();
            cs.setFont(fontRegular, 10);
            cs.newLineAtOffset(margin, y);
            cs.showText("Session Name: " + cleanText(session.getName()));
            cs.newLineAtOffset(0, -15);
            cs.showText("Source: " + cleanText(session.getSourceType().getDisplay()) + " (" + cleanText(session.getInterfaceDescription()) + ")");
            cs.newLineAtOffset(0, -15);
            cs.showText("Capture Period: " + session.getStartTime() + " to " + (session.getEndTime() != null ? session.getEndTime() : "Active"));
            cs.newLineAtOffset(0, -15);
            cs.showText("BPF Filter: " + (session.getBpfFilter().isEmpty() ? "None (All Traffic)" : cleanText(session.getBpfFilter())));
            cs.endText();
            y -= 75;

            // Metrics Summary Section
            cs.beginText();
            cs.setFont(fontBold, 12);
            cs.newLineAtOffset(margin, y);
            cs.showText("Capture Metrics Summary");
            cs.endText();
            y -= 18;

            cs.beginText();
            cs.setFont(fontRegular, 10);
            cs.newLineAtOffset(margin, y);
            cs.showText(String.format("Total Packets: %d   |   Total Volume: %s   |   Total Alerts: %d   |   Dropped: %d",
                    snapshot.getTotalPackets(), formatBytes(snapshot.getTotalBytes()),
                    snapshot.getTotalAlerts(), snapshot.getNativeDrops() + snapshot.getAppDrops()));
            cs.newLineAtOffset(0, -14);
            cs.showText(String.format("Traffic Direction: Incoming: %s   |   Outgoing: %s   |   Local-to-Local: %s   |   Transit: %s",
                    formatBytes(snapshot.getIncomingBytes()), formatBytes(snapshot.getOutgoingBytes()),
                    formatBytes(snapshot.getLocalToLocalBytes()), formatBytes(snapshot.getTransitBytes())));
            cs.endText();
            y -= 36;

            // Protocol Distribution
            cs.beginText();
            cs.setFont(fontBold, 12);
            cs.newLineAtOffset(margin, y);
            cs.showText("Protocol Breakdown");
            cs.endText();
            y -= 18;

            for (Map.Entry<Protocol, Long> e : snapshot.getProtocolCounts().entrySet()) {
                if (e.getValue() > 0) {
                    double pct = (e.getValue() * 100.0) / Math.max(1, snapshot.getTotalPackets());
                    cs.beginText();
                    cs.setFont(fontRegular, 9);
                    cs.newLineAtOffset(margin + 10, y);
                    cs.showText(String.format("%-12s: %d packets (%.1f%%)", e.getKey().getDisplayName(), e.getValue(), pct));
                    cs.endText();
                    y -= 14;
                }
            }
            y -= 15;

            // Security Findings
            cs.beginText();
            cs.setFont(fontBold, 12);
            cs.newLineAtOffset(margin, y);
            cs.showText("Security Findings & Alerts (" + alerts.size() + ")");
            cs.endText();
            y -= 20;

            if (alerts.isEmpty()) {
                cs.beginText();
                cs.setFont(fontRegular, 10);
                cs.newLineAtOffset(margin + 10, y);
                cs.showText("No security alerts or unencrypted credential exposures detected.");
                cs.endText();
                y -= 20;
            } else {
                for (Alert a : alerts) {
                    if (y < 100) {
                        cs.close();
                        page = new PDPage(PDRectangle.LETTER);
                        document.addPage(page);
                        cs = new PDPageContentStream(document, page);
                        y = 740;
                    }

                    cs.beginText();
                    cs.setFont(fontBold, 10);
                    cs.newLineAtOffset(margin + 10, y);
                    cs.showText(String.format("[%s] %s (Packet #%d)", a.getSeverity(), cleanText(a.getTitle()), a.getRelatedPacketId()));
                    cs.endText();
                    y -= 14;

                    cs.beginText();
                    cs.setFont(fontRegular, 9);
                    cs.newLineAtOffset(margin + 20, y);
                    cs.showText("Desc: " + cleanText(truncate(a.getSafeDescription(), 85)));
                    cs.newLineAtOffset(0, -12);
                    cs.showText("Fix: " + cleanText(truncate(a.getRemediation(), 85)));
                    cs.endText();
                    y -= 28;
                }
            }

            // Legal and Scope Disclaimer
            if (y < 120) {
                cs.close();
                page = new PDPage(PDRectangle.LETTER);
                document.addPage(page);
                cs = new PDPageContentStream(document, page);
                y = 740;
            }

            cs.beginText();
            cs.setFont(fontBold, 10);
            cs.newLineAtOffset(margin, y);
            cs.showText("Defensive Scope & Disclaimer");
            cs.endText();
            y -= 14;

            cs.beginText();
            cs.setFont(fontRegular, 8);
            cs.newLineAtOffset(margin, y);
            cs.showText("NetGuard provides passive traffic analysis for authorized networks. Promiscuous mode alone does not capture third-party");
            cs.newLineAtOffset(0, -10);
            cs.showText("switched traffic without a SPAN/mirror port. Alerts represent heuristic indicators, not definitive proof of compromise.");
            cs.endText();

            cs.close();
            document.save(outputFile);
        }
    }

    private static String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1048576) return String.format("%.1f KB", bytes / 1024.0);
        return String.format("%.2f MB", bytes / 1048576.0);
    }

    private static String cleanText(String s) {
        if (s == null) return "";
        return s.replaceAll("[\\r\\n\\t]", " ").replaceAll("[^\\x20-\\x7E]", "?");
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() > max ? s.substring(0, max - 3) + "..." : s;
    }
}
