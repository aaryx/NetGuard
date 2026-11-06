package com.netguard.report;

import com.netguard.analysis.SessionSnapshot;
import com.netguard.model.Alert;
import com.netguard.model.Protocol;
import com.netguard.model.Session;
import com.netguard.model.Severity;

import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Generates self-contained, offline HTML summary security reports.
 *
 * Strict Privacy & Security:
 * 1. Escapes all HTML entities to prevent XSS.
 * 2. Never includes unredacted credentials or raw payload dumps.
 * 3. Highlights defensive detection limitations and passive monitoring scope.
 */
public final class HtmlReportExporter {

    private HtmlReportExporter() {}

    public static void exportHtml(File outputFile, Session session, SessionSnapshot snapshot, List<Alert> alerts) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
        sb.append("<meta charset=\"UTF-8\">\n<title>NetGuard Security Report - ").append(escape(session.getName())).append("</title>\n");
        sb.append("<style>\n");
        sb.append("body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 24px; line-height: 1.5; }\n");
        sb.append(".container { max-width: 1000px; margin: 0 auto; background: #1e293b; border-radius: 8px; border: 1px solid #334155; padding: 32px; box-shadow: 0 4px 6px -1px rgba(0,0,0,0.5); }\n");
        sb.append("h1 { color: #38bdf8; margin-top: 0; border-bottom: 2px solid #334155; padding-bottom: 12px; font-size: 26px; }\n");
        sb.append("h2 { color: #94a3b8; font-size: 18px; margin-top: 28px; border-bottom: 1px solid #334155; padding-bottom: 8px; }\n");
        sb.append(".grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin: 20px 0; }\n");
        sb.append(".card { background: #0f172a; padding: 16px; border-radius: 6px; border: 1px solid #334155; }\n");
        sb.append(".card-title { font-size: 12px; text-transform: uppercase; color: #94a3b8; letter-spacing: 0.05em; }\n");
        sb.append(".card-value { font-size: 24px; font-weight: bold; color: #f8fafc; margin-top: 6px; }\n");
        sb.append("table { width: 100%; border-collapse: collapse; margin-top: 12px; }\n");
        sb.append("th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #334155; font-size: 14px; }\n");
        sb.append("th { background: #0f172a; color: #94a3b8; }\n");
        sb.append(".badge-high { background: #ef4444; color: white; padding: 3px 8px; border-radius: 4px; font-weight: bold; font-size: 12px; }\n");
        sb.append(".badge-med { background: #f59e0b; color: white; padding: 3px 8px; border-radius: 4px; font-weight: bold; font-size: 12px; }\n");
        sb.append(".badge-low { background: #3b82f6; color: white; padding: 3px 8px; border-radius: 4px; font-weight: bold; font-size: 12px; }\n");
        sb.append(".alert-box { background: #0f172a; border-left: 4px solid #ef4444; padding: 14px; margin-bottom: 14px; border-radius: 0 4px 4px 0; }\n");
        sb.append(".alert-box.med { border-left-color: #f59e0b; }\n");
        sb.append(".alert-box.low { border-left-color: #3b82f6; }\n");
        sb.append(".disclaimer { background: #0f172a; border: 1px solid #475569; padding: 16px; border-radius: 6px; font-size: 13px; color: #94a3b8; margin-top: 32px; }\n");
        sb.append("</style>\n</head>\n<body>\n");

        sb.append("<div class=\"container\">\n");
        sb.append("<h1>NetGuard – Defensive Network Security Report</h1>\n");
        sb.append("<p><strong>Session:</strong> ").append(escape(session.getName())).append("<br>\n");
        sb.append("<strong>Source:</strong> ").append(escape(session.getSourceType().getDisplay())).append(" (").append(escape(session.getInterfaceDescription())).append(")<br>\n");
        sb.append("<strong>BPF Capture Filter:</strong> ").append(session.getBpfFilter().isEmpty() ? "None (All Traffic)" : escape(session.getBpfFilter())).append("<br>\n");

        Instant end = session.getEndTime() != null ? session.getEndTime() : Instant.now();
        Duration dur = Duration.between(session.getStartTime(), end);
        sb.append("<strong>Capture Duration:</strong> ").append(dur.toSeconds()).append(" seconds (")
                .append(session.getStartTime()).append(" to ").append(end).append(")</p>\n");

        // Key Metrics
        sb.append("<div class=\"grid\">\n");
        sb.append("<div class=\"card\"><div class=\"card-title\">Total Packets</div><div class=\"card-value\">")
                .append(snapshot.getTotalPackets()).append("</div></div>\n");
        sb.append("<div class=\"card\"><div class=\"card-title\">Total Volume</div><div class=\"card-value\">")
                .append(formatBytes(snapshot.getTotalBytes())).append("</div></div>\n");
        sb.append("<div class=\"card\"><div class=\"card-title\">Total Alerts</div><div class=\"card-value\">")
                .append(snapshot.getTotalAlerts()).append("</div></div>\n");
        sb.append("<div class=\"card\"><div class=\"card-title\">Dropped Packets</div><div class=\"card-value\">")
                .append(snapshot.getNativeDrops() + snapshot.getAppDrops()).append("</div></div>\n");
        sb.append("</div>\n");

        // Traffic Direction Breakdown
        sb.append("<h2>Traffic Direction Summary</h2>\n<table>\n<tr><th>Direction</th><th>Bytes</th><th>Packets</th><th>Byte %</th></tr>\n");
        long totalBytes = Math.max(1, snapshot.getTotalBytes());
        long inBytes = snapshot.getIncomingBytes();
        long outBytes = snapshot.getOutgoingBytes();
        long localBytes = snapshot.getLocalToLocalBytes();
        long transitBytes = snapshot.getTransitBytes();

        sb.append(String.format("<tr><td><strong>Incoming</strong></td><td>%s</td><td>%d</td><td>%.1f%%</td></tr>\n",
                formatBytes(inBytes), snapshot.getIncomingPackets(), (inBytes * 100.0) / totalBytes));
        sb.append(String.format("<tr><td><strong>Outgoing</strong></td><td>%s</td><td>%d</td><td>%.1f%%</td></tr>\n",
                formatBytes(outBytes), snapshot.getOutgoingPackets(), (outBytes * 100.0) / totalBytes));
        sb.append(String.format("<tr><td><strong>Local-to-Local</strong></td><td>%s</td><td>%d</td><td>%.1f%%</td></tr>\n",
                formatBytes(localBytes), snapshot.getLocalToLocalPackets(), (localBytes * 100.0) / totalBytes));
        sb.append(String.format("<tr><td><strong>Transit / Other</strong></td><td>%s</td><td>%d</td><td>%.1f%%</td></tr>\n",
                formatBytes(transitBytes), snapshot.getTransitPackets(), (transitBytes * 100.0) / totalBytes));
        sb.append("</table>\n");

        // Protocol Distribution
        sb.append("<h2>Protocol Distribution</h2>\n<table>\n<tr><th>Protocol</th><th>Packet Count</th><th>Percentage</th></tr>\n");
        long totalPkt = Math.max(1, snapshot.getTotalPackets());
        for (Map.Entry<Protocol, Long> e : snapshot.getProtocolCounts().entrySet()) {
            if (e.getValue() > 0) {
                double pct = (e.getValue() * 100.0) / totalPkt;
                sb.append("<tr><td><strong>").append(escape(e.getKey().getDisplayName())).append("</strong></td><td>")
                        .append(e.getValue()).append("</td><td>").append(String.format("%.1f%%", pct)).append("</td></tr>\n");
            }
        }
        sb.append("</table>\n");

        // Top Talkers
        sb.append("<h2>Top Talkers</h2>\n<table>\n<tr><th>Host / MAC</th><th>Volume Transmitted</th></tr>\n");
        for (Map.Entry<String, Long> e : snapshot.getTopTalkersBytes().entrySet()) {
            sb.append("<tr><td>").append(escape(e.getKey())).append("</td><td>").append(formatBytes(e.getValue())).append("</td></tr>\n");
        }
        sb.append("</table>\n");

        // Security Alerts
        sb.append("<h2>Security Findings & Alerts (").append(alerts.size()).append(")</h2>\n");
        if (alerts.isEmpty()) {
            sb.append("<p style=\"color: #10b981;\">✓ No suspicious traffic patterns or unencrypted credential exposures detected in this capture.</p>\n");
        } else {
            for (Alert a : alerts) {
                String badgeClass = a.getSeverity() == Severity.HIGH ? "badge-high" : (a.getSeverity() == Severity.MEDIUM ? "badge-med" : "badge-low");
                String boxClass = a.getSeverity() == Severity.HIGH ? "alert-box" : (a.getSeverity() == Severity.MEDIUM ? "alert-box med" : "alert-box low");
                sb.append("<div class=\"").append(boxClass).append("\">\n");
                sb.append("<div><span class=\"").append(badgeClass).append("\">").append(a.getSeverity()).append("</span> ");
                sb.append("<strong>").append(escape(a.getTitle())).append("</strong> &bull; Packet #").append(a.getRelatedPacketId())
                        .append(" at ").append(a.getTimestamp()).append("</div>\n");
                sb.append("<p style=\"margin: 6px 0;\"><strong>Description:</strong> ").append(escape(a.getSafeDescription())).append("</p>\n");
                sb.append("<p style=\"margin: 6px 0; color: #cbd5e1;\"><strong>Explanation:</strong> ").append(escape(a.getExplanation())).append("</p>\n");
                sb.append("<p style=\"margin: 6px 0; color: #38bdf8;\"><strong>Remediation:</strong> ").append(escape(a.getRemediation())).append("</p>\n");
                sb.append("</div>\n");
            }
        }

        // Scope and Limitations Disclaimer
        sb.append("<div class=\"disclaimer\">\n");
        sb.append("<strong>Defensive Monitoring Scope & Known Limitations:</strong><br>\n");
        sb.append("1. On switched networks, normal capture sees only the host's own traffic and broadcast/multicast frames. Promiscuous mode alone does not reveal traffic between third-party network devices without a configured mirror port (SPAN).<br>\n");
        sb.append("2. Modern TLS/HTTPS traffic is fully encrypted; NetGuard inspects only cleartext metadata (e.g. SNI, handshake versions) and does not intercept or decrypt TLS payloads.<br>\n");
        sb.append("3. Findings are based on passive heuristics and statistical thresholds; legitimate administrative activity (e.g. vulnerability scans, SPF lookups, VRRP failover) can produce benign alerts.<br>\n");
        sb.append("4. All credentials in reports and summaries are strictly redacted to protect operator confidentiality.\n");
        sb.append("</div>\n");

        sb.append("</div>\n</body>\n</html>");

        try (FileWriter fw = new FileWriter(outputFile, StandardCharsets.UTF_8)) {
            fw.write(sb.toString());
        }
    }

    private static String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1048576) return String.format("%.1f KB", bytes / 1024.0);
        return String.format("%.2f MB", bytes / 1048576.0);
    }

    private static String escape(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }
}
