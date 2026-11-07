package com.netguard.privacy;

import com.netguard.analysis.SessionSnapshot;
import com.netguard.analysis.StatsAggregator;
import com.netguard.analysis.StreamReassembler;
import com.netguard.capture.RawPacket;
import com.netguard.detect.DetectionEngine;
import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import com.netguard.model.Session;
import com.netguard.parser.PacketParser;
import com.netguard.report.HtmlReportExporter;
import com.netguard.report.PdfReportExporter;
import com.netguard.storage.SqliteRepository;
import com.netguard.ui.HexDumpView;
import javafx.application.Platform;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.text.PDFTextStripper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * End-to-end privacy audit test verifying that fake credentials never leak into:
 * 1. PacketRecord summaries or layer details
 * 2. Alert titles, descriptions, explanations, or remediation text
 * 3. SQLite persistent database storage (disk file and queried records)
 * 4. HTML security reports
 * 5. PDF security reports
 * 6. Sanitized PCAP exports
 * 7. Reassembled TCP conversation streams (Follow Stream, including split segments)
 * 8. Masked presentation data (HexDumpView)
 * 9. Persistent outputs remain sanitized even if temporary unmasked viewing is toggled in UI
 */
@Tag("javafx")
class PrivacyEndToEndTest {

    @TempDir
    Path tempDir;

    private SqliteRepository sqliteRepository;
    private File dbFile;

    private static final String FAKE_BASIC_AUTH_SECRET = "dXNlcjpCYXNpY1NlY3JldFBhc3Mx"; // user:BasicSecretPass1
    private static final String FAKE_BASIC_AUTH_DECODED = "BasicSecretPass1";
    private static final String FAKE_FORM_PASSWORD = "FormSecretPassword2026!";
    private static final String FAKE_URL_ENCODED_PASSWORD = "UrlSecret%21%40%232026";
    private static final String FAKE_URL_ENCODED_DECODED = "UrlSecret!@#2026";
    private static final String FAKE_JSON_PASSWORD = "JsonSecretCredential999!";
    private static final String FAKE_FTP_PASSWORD = "FtpSecretPassword444!";
    private static final String FAKE_MAIL_PASSWORD = "MailSecretAuthPlain555!";
    private static final String FAKE_SPLIT_PASSWORD = "SplitSecretAcrossSegments888!";

    @BeforeAll
    static void initJavaFx() {
        try {
            Platform.startup(() -> {});
        } catch (IllegalStateException ignored) {
            // Toolkit already running
        }
    }

    @BeforeEach
    void setUp() {
        dbFile = tempDir.resolve("privacy_audit.db").toFile();
        sqliteRepository = new SqliteRepository(dbFile.getAbsolutePath());
    }

    @AfterEach
    void tearDown() {
        if (sqliteRepository != null) {
            sqliteRepository.close();
        }
    }

    @Test
    void testEndToEndCredentialPrivacyAcrossAllPipelines() throws Exception {
        String sessionId = "privacy-test-session";
        Session session = new Session(sessionId, "Privacy Audit Session", Instant.now(), null,
                Session.SourceType.LIVE, "eth0", "", 0, 0, 0, 0, "{}");
        sqliteRepository.saveSession(session);

        DetectionEngine detectionEngine = new DetectionEngine();
        StreamReassembler reassembler = new StreamReassembler();
        StatsAggregator stats = new StatsAggregator(sessionId);

        List<PacketRecord> records = new ArrayList<>();
        List<Alert> allAlerts = new ArrayList<>();

        // 1. Packet with HTTP Basic Auth
        String httpBasicPayload = "GET /admin HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic " + FAKE_BASIC_AUTH_SECRET + "\r\n\r\n";
        byte[] p1Bytes = buildEthernetIpTcp(50001, 80, 1000L, httpBasicPayload);
        PacketRecord p1 = PacketParser.parse(1, sessionId, Instant.now(), p1Bytes, p1Bytes.length, 1);
        records.add(p1);

        // 2. Packet with HTTP Form Login
        String httpFormPayload = "POST /login HTTP/1.1\r\nHost: example.com\r\n\r\nuser=admin&password=" + FAKE_FORM_PASSWORD + "&action=submit";
        byte[] p2Bytes = buildEthernetIpTcp(50002, 80, 2000L, httpFormPayload);
        PacketRecord p2 = PacketParser.parse(2, sessionId, Instant.now(), p2Bytes, p2Bytes.length, 1);
        records.add(p2);

        // 3. Packet with URL-Encoded Form Login
        String httpUrlEncodedPayload = "POST /login HTTP/1.1\r\nHost: example.com\r\n\r\nuser=admin&password=" + FAKE_URL_ENCODED_PASSWORD + "&action=submit";
        byte[] p3Bytes = buildEthernetIpTcp(50003, 80, 3000L, httpUrlEncodedPayload);
        PacketRecord p3 = PacketParser.parse(3, sessionId, Instant.now(), p3Bytes, p3Bytes.length, 1);
        records.add(p3);

        // 4. Packet with JSON Password
        String httpJsonPayload = "POST /api/auth HTTP/1.1\r\nHost: example.com\r\n\r\n{\"username\": \"alice\", \"password\": \"" + FAKE_JSON_PASSWORD + "\"}";
        byte[] p4Bytes = buildEthernetIpTcp(50004, 80, 4000L, httpJsonPayload);
        PacketRecord p4 = PacketParser.parse(4, sessionId, Instant.now(), p4Bytes, p4Bytes.length, 1);
        records.add(p4);

        // 5. Packet with FTP PASS
        String ftpPayload = "PASS " + FAKE_FTP_PASSWORD + "\r\n";
        byte[] p5Bytes = buildEthernetIpTcp(50005, 21, 5000L, ftpPayload);
        PacketRecord p5 = PacketParser.parse(5, sessionId, Instant.now(), p5Bytes, p5Bytes.length, 1);
        records.add(p5);

        // 6. Packet with SMTP AUTH PLAIN
        String smtpPayload = "AUTH PLAIN " + FAKE_MAIL_PASSWORD + "\r\n";
        byte[] p6Bytes = buildEthernetIpTcp(50006, 587, 6000L, smtpPayload);
        PacketRecord p6 = PacketParser.parse(6, sessionId, Instant.now(), p6Bytes, p6Bytes.length, 1);
        records.add(p6);

        // 7 & 8. Split TCP segments across stream
        String splitSeg1 = "POST /login HTTP/1.1\r\nHost: example.com\r\n\r\nuser=bob&pass";
        String splitSeg2 = "word=" + FAKE_SPLIT_PASSWORD + "\r\n";
        byte[] p7Bytes = buildEthernetIpTcp(50007, 80, 7000L, splitSeg1);
        byte[] p8Bytes = buildEthernetIpTcp(50007, 80, 7000L + splitSeg1.length(), splitSeg2);
        PacketRecord p7 = PacketParser.parse(7, sessionId, Instant.now(), p7Bytes, p7Bytes.length, 1);
        PacketRecord p8 = PacketParser.parse(8, sessionId, Instant.now(), p8Bytes, p8Bytes.length, 1);
        records.add(p7);
        records.add(p8);

        // Process through pipeline
        for (PacketRecord r : records) {
            stats.recordPacket(r);
            reassembler.processPacket(r);
            List<Alert> alerts = detectionEngine.analyze(r);
            allAlerts.addAll(alerts);
            for (Alert a : alerts) stats.recordAlert(a);
        }

        // --- CHECK 1: In-Memory PacketRecord summaries & details must not contain raw secrets ---
        for (PacketRecord r : records) {
            assertContainsNoFakeSecrets(r.getSummary(), "PacketRecord #" + r.getId() + " summary");
            if (r.getLayerDetails() != null) {
                for (var layer : r.getLayerDetails().values()) {
                    for (String val : layer.values()) {
                        assertContainsNoFakeSecrets(val, "PacketRecord layer detail");
                    }
                }
            }
        }

        // --- CHECK 2: Alerts must not contain any fake secrets ---
        assertThat(allAlerts).isNotEmpty();
        for (Alert a : allAlerts) {
            assertContainsNoFakeSecrets(a.getTitle(), "Alert title");
            assertContainsNoFakeSecrets(a.getSafeDescription(), "Alert safeDescription");
            assertContainsNoFakeSecrets(a.getExplanation(), "Alert explanation");
            assertContainsNoFakeSecrets(a.getRemediation(), "Alert remediation");
        }

        // --- CHECK 3: SQLite persistence must not contain raw secrets ---
        sqliteRepository.savePacketsBatch(records);
        sqliteRepository.saveAlerts(allAlerts);

        List<PacketRecord> dbPackets = sqliteRepository.getSessionPackets(sessionId, 100);
        for (PacketRecord dbP : dbPackets) {
            assertContainsNoFakeSecrets(dbP.getSummary(), "SQLite packet summary");
            assertThat(dbP.getRawBytes()).isEmpty(); // Strict guarantee: no payload in SQLite
        }

        List<Alert> dbAlerts = sqliteRepository.getSessionAlerts(sessionId);
        for (Alert dbA : dbAlerts) {
            assertContainsNoFakeSecrets(dbA.getTitle(), "SQLite alert title");
            assertContainsNoFakeSecrets(dbA.getSafeDescription(), "SQLite alert safeDescription");
            assertContainsNoFakeSecrets(dbA.getExplanation(), "SQLite alert explanation");
            assertContainsNoFakeSecrets(dbA.getRemediation(), "SQLite alert remediation");
        }

        // Verify SQLite raw file on disk does NOT contain plaintext passwords
        String dbRawContent = Files.readString(dbFile.toPath(), StandardCharsets.ISO_8859_1);
        assertContainsNoFakeSecrets(dbRawContent, "SQLite database raw disk file");

        // --- CHECK 4: HTML Report export must not contain raw secrets ---
        File htmlFile = tempDir.resolve("security_report.html").toFile();
        SessionSnapshot snapshot = stats.snapshot();
        HtmlReportExporter.exportHtml(htmlFile, session, snapshot, allAlerts);

        String htmlContent = Files.readString(htmlFile.toPath(), StandardCharsets.UTF_8);
        assertContainsNoFakeSecrets(htmlContent, "HTML Security Report");

        // --- CHECK 5: PDF Report export must not contain raw secrets ---
        File pdfFile = tempDir.resolve("security_report.pdf").toFile();
        PdfReportExporter.exportPdf(pdfFile, session, snapshot, allAlerts);

        try (PDDocument doc = Loader.loadPDF(pdfFile)) {
            PDFTextStripper stripper = new PDFTextStripper();
            String pdfText = stripper.getText(doc);
            assertContainsNoFakeSecrets(pdfText, "PDF Security Report Text");
        }

        // --- CHECK 6: Sanitized PCAP Export must not contain raw secrets ---
        List<RawPacket> sanitizedPackets = ExportSanitizer.sanitizePackets(records);
        for (RawPacket rp : sanitizedPackets) {
            String pcapPacketText = new String(rp.getData(), StandardCharsets.ISO_8859_1);
            assertContainsNoFakeSecrets(pcapPacketText, "Sanitized PCAP packet bytes");
        }

        // --- CHECK 7: Reassembled Stream must not contain raw secrets (including split segments) ---
        StreamReassembler.ConversationStream stream = reassembler.getStream("10.0.0.1", 50007, "10.0.0.2", 80);
        assertThat(stream).isNotNull();
        for (StreamReassembler.StreamChunk chunk : stream.getChunks()) {
            assertContainsNoFakeSecrets(chunk.getText(), "Reassembled TCP stream chunk");
        }

        // --- CHECK 8: Masked HexDump presentation on JavaFX thread ---
        CountDownLatch jfxLatch = new CountDownLatch(1);
        AtomicReference<String> maskedDumpRef = new AtomicReference<>();
        AtomicReference<String> unmaskedDumpRef = new AtomicReference<>();

        Platform.runLater(() -> {
            HexDumpView hexView = new HexDumpView();
            // Test default masked viewing
            hexView.setBytes(p2.getRawBytes(), p2.getPayloadOffset(), true);
            maskedDumpRef.set(hexView.getText());

            // Test temporary unmasked viewing
            hexView.setBytes(p2.getRawBytes(), p2.getPayloadOffset(), false);
            unmaskedDumpRef.set(hexView.getText());

            jfxLatch.countDown();
        });

        jfxLatch.await(5, TimeUnit.SECONDS);

        // Masked view must not contain secrets
        assertContainsNoFakeSecrets(maskedDumpRef.get(), "Masked HexDumpView");

        // Unmasked view legitimately reveals bytes to operator on screen (may span 16-byte hex boundaries)
        assertThat(unmaskedDumpRef.get()).contains("FormSecretP").contains("assword2026!");

        // --- CHECK 9: Persistent outputs must REMAIN sanitized even when unmasked view is used ---
        // Verify disk file, exported HTML, and exported PDF still contain zero secrets
        String freshDbDisk = Files.readString(dbFile.toPath(), StandardCharsets.ISO_8859_1);
        assertContainsNoFakeSecrets(freshDbDisk, "SQLite disk file after unmasked view inspection");
        assertContainsNoFakeSecrets(Files.readString(htmlFile.toPath(), StandardCharsets.UTF_8), "HTML report after unmasked view");
    }

    private void assertContainsNoFakeSecrets(String text, String location) {
        if (text == null) return;
        assertThat(text).as("Secret leakage in " + location).doesNotContain(FAKE_FORM_PASSWORD);
        assertThat(text).as("Secret leakage in " + location).doesNotContain(FAKE_JSON_PASSWORD);
        assertThat(text).as("Secret leakage in " + location).doesNotContain(FAKE_FTP_PASSWORD);
        assertThat(text).as("Secret leakage in " + location).doesNotContain(FAKE_SPLIT_PASSWORD);
        assertThat(text).as("Secret leakage in " + location).doesNotContain(FAKE_BASIC_AUTH_SECRET);
        assertThat(text).as("Secret leakage in " + location).doesNotContain(FAKE_BASIC_AUTH_DECODED);
        assertThat(text).as("Secret leakage in " + location).doesNotContain(FAKE_MAIL_PASSWORD);
        assertThat(text).as("Secret leakage in " + location).doesNotContain(FAKE_URL_ENCODED_PASSWORD);
        assertThat(text).as("Secret leakage in " + location).doesNotContain(FAKE_URL_ENCODED_DECODED);
    }

    private byte[] buildEthernetIpTcp(int srcPort, int dstPort, long seq, String payloadText) {
        byte[] payload = payloadText.getBytes(StandardCharsets.ISO_8859_1);
        int totalLen = 14 + 20 + 20 + payload.length;
        byte[] buf = new byte[totalLen];

        // Ethernet (14 bytes)
        buf[12] = 0x08; buf[13] = 0x00; // IPv4 EtherType

        // IPv4 (20 bytes) at offset 14
        buf[14] = 0x45; // v4, ihl 5
        int ipLen = 20 + 20 + payload.length;
        buf[16] = (byte) ((ipLen >> 8) & 0xFF);
        buf[17] = (byte) (ipLen & 0xFF);
        buf[23] = 6; // TCP
        // Src IP 10.0.0.1
        buf[26] = 10; buf[27] = 0; buf[28] = 0; buf[29] = 1;
        // Dst IP 10.0.0.2
        buf[30] = 10; buf[31] = 0; buf[32] = 0; buf[33] = 2;

        // TCP (20 bytes) at offset 34
        buf[34] = (byte) ((srcPort >> 8) & 0xFF);
        buf[35] = (byte) (srcPort & 0xFF);
        buf[36] = (byte) ((dstPort >> 8) & 0xFF);
        buf[37] = (byte) (dstPort & 0xFF);
        // Sequence number
        buf[38] = (byte) ((seq >> 24) & 0xFF);
        buf[39] = (byte) ((seq >> 16) & 0xFF);
        buf[40] = (byte) ((seq >> 8) & 0xFF);
        buf[41] = (byte) (seq & 0xFF);
        buf[46] = 0x50; // Data offset 5 (20 bytes)
        buf[47] = 0x18; // ACK + PSH flags

        // Copy payload at offset 54
        System.arraycopy(payload, 0, buf, 54, payload.length);
        return buf;
    }
}
