package com.netguard;

import com.netguard.analysis.*;
import com.netguard.filter.FilterParser;
import com.netguard.model.*;
import com.netguard.privacy.ExportManifest;
import com.netguard.privacy.ExportSanitizer;
import com.netguard.storage.SqliteRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.*;

public class NetGuard2EndToEndTest {

    @TempDir
    Path tempDir;

    private SqliteRepository sqlite;
    private File dbFile;

    @BeforeEach
    void setUp() {
        dbFile = tempDir.resolve("netguard2_e2e.db").toFile();
        sqlite = new SqliteRepository(dbFile.getAbsolutePath());
    }

    @AfterEach
    void tearDown() {
        if (sqlite != null) {
            sqlite.close();
        }
    }

    @Test
    void testStructuredFilterEvaluation() {
        PacketRecord tcpPkt = new PacketRecord.Builder()
                .id(1L)
                .sessionId("sess-1")
                .timestamp(Instant.now())
                .sourceIp("192.168.1.50")
                .destIp("10.0.0.1")
                .sourcePort(54321)
                .destPort(443)
                .protocol(Protocol.TLS)
                .summary("TLS ClientHello")
                .wireLength(512)
                .syn(true)
                .ack(false)
                .build();

        PacketRecord dnsPkt = new PacketRecord.Builder()
                .id(2L)
                .sessionId("sess-1")
                .timestamp(Instant.now())
                .sourceIp("192.168.1.50")
                .destIp("8.8.8.8")
                .sourcePort(53535)
                .destPort(53)
                .protocol(Protocol.DNS)
                .summary("Standard query 0x1234 A login.example.com")
                .wireLength(78)
                .build();

        Predicate<PacketRecord> filter1 = FilterParser.parse("ip.src == 192.168.1.50 and tcp.port == 443");
        assertTrue(filter1.test(tcpPkt));
        assertFalse(filter1.test(dnsPkt));

        Predicate<PacketRecord> filter2 = FilterParser.parse("protocol == DNS or tcp.flags.syn == 1");
        assertTrue(filter2.test(tcpPkt));
        assertTrue(filter2.test(dnsPkt));

        Predicate<PacketRecord> filter3 = FilterParser.parse("dns.query contains \"example.com\"");
        assertFalse(filter3.test(tcpPkt));
        assertTrue(filter3.test(dnsPkt));
    }

    @Test
    void testBookmarkPersistenceInSqlite() {
        String sessionId = UUID.randomUUID().toString();
        sqlite.saveSession(new Session(
                sessionId, "E2E Session", Instant.now(), Instant.now(),
                Session.SourceType.DEMO, "Demo", "None", 10, 1024, 1, 0, "{}"
        ));

        // Save bookmark
        sqlite.saveBookmark(sessionId, 42L, "Suspicious TCP connection probe");

        Map<Long, String> bookmarks = sqlite.getBookmarksForSession(sessionId);
        assertEquals(1, bookmarks.size());
        assertEquals("Suspicious TCP connection probe", bookmarks.get(42L));

        // Update bookmark note
        sqlite.saveBookmark(sessionId, 42L, "Confirmed malicious beacon");
        bookmarks = sqlite.getBookmarksForSession(sessionId);
        assertEquals("Confirmed malicious beacon", bookmarks.get(42L));

        // Delete bookmark
        sqlite.deleteBookmark(sessionId, 42L);
        bookmarks = sqlite.getBookmarksForSession(sessionId);
        assertTrue(bookmarks.isEmpty());
    }

    @Test
    void testAlertTriageAndReviewPersistence() {
        String sessionId = UUID.randomUUID().toString();
        sqlite.saveSession(new Session(
                sessionId, "Alert Session", Instant.now(), Instant.now(),
                Session.SourceType.LIVE, "eth0", "None", 5, 500, 1, 0, "{}"
        ));

        String alertId = UUID.randomUUID().toString();
        Alert alert = new Alert(
                alertId, sessionId, Severity.HIGH, "PLAINTEXT_CREDENTIAL",
                "Exposed Password", "HTTP plaintext auth", "Unencrypted password transmission",
                "Switch to HTTPS", 100L, Instant.now()
        );
        sqlite.saveAlerts(List.of(alert));

        // Verify initial state
        List<Alert> loaded = sqlite.getSessionAlerts(sessionId);
        assertEquals(1, loaded.size());
        assertEquals(AlertReview.Status.NEW, loaded.get(0).getReviewStatus());
        assertEquals("", loaded.get(0).getAnalystNotes());

        // Update review status to ACKNOWLEDGED
        sqlite.saveAlertReview(alertId, AlertReview.Status.ACKNOWLEDGED, "Investigating origin host");
        loaded = sqlite.getSessionAlerts(sessionId);
        assertEquals(AlertReview.Status.ACKNOWLEDGED, loaded.get(0).getReviewStatus());
        assertEquals("Investigating origin host", loaded.get(0).getAnalystNotes());

        // Update to FALSE_POSITIVE
        sqlite.saveAlertReview(new AlertReview(alertId, AlertReview.Status.FALSE_POSITIVE, "Sanctioned internal test harness", Instant.now()));
        loaded = sqlite.getSessionAlerts(sessionId);
        assertEquals(AlertReview.Status.FALSE_POSITIVE, loaded.get(0).getReviewStatus());
        assertEquals("Sanctioned internal test harness", loaded.get(0).getAnalystNotes());
    }

    @Test
    void testConversationTrackingAndHostProfiling() {
        ConversationTracker convTracker = new ConversationTracker();
        HostProfileTracker hostTracker = new HostProfileTracker();

        PacketRecord pkt1 = new PacketRecord.Builder()
                .id(1L)
                .sessionId("test")
                .timestamp(Instant.now())
                .sourceIp("192.168.1.100")
                .destIp("93.184.216.34")
                .sourcePort(49152)
                .destPort(80)
                .protocol(Protocol.HTTP)
                .summary("GET / HTTP/1.1")
                .wireLength(300)
                .syn(true)
                .build();

        convTracker.processPacket(pkt1);
        hostTracker.processPacket(pkt1);

        assertEquals(1, convTracker.size());
        ConversationFlow flow = convTracker.getConversations().get(0);
        assertEquals(1, flow.getTotalPackets());
        assertEquals(300, flow.getTotalBytes());

        assertEquals(2, hostTracker.size());
        HostProfile localHost = hostTracker.getHost("192.168.1.100");
        assertNotNull(localHost);
        assertTrue(localHost.isLocal());
        assertEquals(300, localHost.getSentBytes());

        HostProfile remoteHost = hostTracker.getHost("93.184.216.34");
        assertNotNull(remoteHost);
        assertFalse(remoteHost.isLocal());
        assertEquals(300, remoteHost.getRecvBytes());

        assertEquals(300, hostTracker.getLocalBytes());
        assertEquals(0, hostTracker.getRemoteBytes());
    }

    @Test
    void testExportProfilesAndManifestGeneration() throws Exception {
        byte[] raw = new byte[70];
        // IPv4 TCP packet mock with offset at 54
        raw[12] = 0x08; raw[13] = 0x00; // EtherType IPv4
        raw[14] = 0x45; // IPv4 IHL=5
        raw[23] = 6;    // TCP
        raw[14 + 12] = 10; raw[14 + 13] = 0; raw[14 + 14] = 0; raw[14 + 15] = 1;
        raw[14 + 16] = 10; raw[14 + 17] = 0; raw[14 + 18] = 0; raw[14 + 19] = 2;
        raw[34 + 12] = 0x50; // Data offset 5 (20 bytes TCP)

        PacketRecord rec = new PacketRecord.Builder()
                .id(1L)
                .sessionId("sess-exp")
                .timestamp(Instant.now())
                .sourceIp("10.0.0.1")
                .destIp("10.0.0.2")
                .sourcePort(1234)
                .destPort(80)
                .protocol(Protocol.HTTP)
                .summary("HTTP GET")
                .rawBytes(raw)
                .payloadOffset(54)
                .payloadLength(16)
                .wireLength(70)
                .build();

        // 1. Headers-only export
        var headersOnly = ExportSanitizer.sanitizePackets(List.of(rec), ExportSanitizer.ExportProfile.HEADERS_ONLY);
        assertEquals(1, headersOnly.size());
        assertEquals(54, headersOnly.get(0).getData().length);

        // 2. Anonymized headers-only export
        var anon = ExportSanitizer.sanitizePackets(List.of(rec), ExportSanitizer.ExportProfile.ANONYMIZED_HEADERS_ONLY);
        assertEquals(1, anon.size());
        assertEquals(54, anon.get(0).getData().length);

        // 3. Manifest test
        File outFile = tempDir.resolve("export.pcap").toFile();
        Files.write(outFile.toPath(), headersOnly.get(0).getData());

        String sha = ExportManifest.computeFileSha256(outFile);
        assertNotNull(sha);
        assertEquals(64, sha.length());

        ExportManifest manifest = new ExportManifest(
                "exp-1", "sess-exp", "Headers-Only",
                Instant.now(), 1, 1, 70, 54, sha,
                List.of("Truncated payloads to 0 bytes", "Recalculated TCP checksum")
        );

        File manifestFile = tempDir.resolve("export.pcap.manifest.json").toFile();
        manifest.writeToFile(manifestFile);
        assertTrue(manifestFile.exists());

        String json = Files.readString(manifestFile.toPath());
        assertTrue(json.contains("\"profile\": \"Headers-Only\""));
        assertTrue(json.contains(sha));
    }
}
