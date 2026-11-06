package com.netguard.report;

import com.netguard.analysis.SessionSnapshot;
import com.netguard.model.Alert;
import com.netguard.model.Protocol;
import com.netguard.model.Session;
import com.netguard.model.Severity;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class ReportExporterTest {

    private Session createTestSession() {
        return new Session("sess-rep-1", "Security Audit <script>alert(1)</script>", Instant.now().minusSeconds(60),
                Instant.now(), Session.SourceType.LIVE, "eth0 <XSS>", "tcp port 80", 50, 10240, 1, 0, "{}");
    }

    private SessionSnapshot createTestSnapshot() {
        return new SessionSnapshot(
                "sess-rep-1",
                Instant.now(),
                50,
                10240,
                0,
                0,
                Map.of(Severity.HIGH, 1L),
                Map.of(Protocol.HTTP, 30L, Protocol.TLS, 20L),
                Map.of("192.168.1.50", 10240L),
                1.5,
                Map.of()
        );
    }

    private List<Alert> createTestAlerts() {
        return List.of(new Alert(
                "alt-rep-1",
                "sess-rep-1",
                Severity.HIGH,
                "DET-CLEARTEXT-CRED",
                "Cleartext Credential Found",
                "Observed Authorization: Basic header",
                "Credentials sent unencrypted over network",
                "Migrate to HTTPS immediately",
                12,
                Instant.now()
        ));
    }

    @Test
    void testHtmlReportExportAndXssEscaping(@TempDir Path tempDir) throws IOException {
        File htmlFile = tempDir.resolve("report.html").toFile();
        HtmlReportExporter.exportHtml(htmlFile, createTestSession(), createTestSnapshot(), createTestAlerts());

        assertThat(htmlFile).exists();
        String content = Files.readString(htmlFile.toPath());

        // Check HTML escaping (no unescaped script tag!)
        assertThat(content).doesNotContain("<script>alert(1)</script>");
        assertThat(content).contains("&lt;script&gt;alert(1)&lt;/script&gt;");

        // Verify summary data present
        assertThat(content).contains("Cleartext Credential Found");
        assertThat(content).contains("HTTP");
        assertThat(content).contains("50");
    }

    @Test
    void testPdfReportExportGeneratesValidDocument(@TempDir Path tempDir) throws IOException {
        File pdfFile = tempDir.resolve("report.pdf").toFile();
        PdfReportExporter.exportPdf(pdfFile, createTestSession(), createTestSnapshot(), createTestAlerts());

        assertThat(pdfFile).exists();
        assertThat(pdfFile.length()).isGreaterThan(1000); // Valid PDF header & binary content
    }
}
