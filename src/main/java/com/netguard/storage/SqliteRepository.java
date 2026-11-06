package com.netguard.storage;

import com.netguard.model.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.Closeable;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.*;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * SQLite metadata repository for NetGuard capture sessions, packet records, and security alerts.
 *
 * Strict Privacy & Architectural Guarantees:
 * 1. NEVER persists raw packet payloads, application data payloads, or recovered credentials.
 * 2. Employs prepared statements, transactional batch inserts, and indexing.
 * 3. Enforces foreign key integrity and manages versioned schema initialization.
 * 4. Serializes all database writes to prevent concurrency locks.
 */
public final class SqliteRepository implements Closeable {
    private static final Logger log = LoggerFactory.getLogger(SqliteRepository.class);
    private static final int CURRENT_SCHEMA_VERSION = 2;

    private final String jdbcUrl;
    private Connection connection;

    public SqliteRepository() {
        this(getDefaultDatabasePath());
    }

    public SqliteRepository(String dbPath) {
        this.jdbcUrl = "jdbc:sqlite:" + dbPath;
        initDatabase();
    }

    public static String getDefaultDatabasePath() {
        Path dir = Paths.get(System.getProperty("user.home"), ".netguard");
        try {
            Files.createDirectories(dir);
        } catch (Exception ignored) {}
        return dir.resolve("netguard.db").toString();
    }

    private synchronized void initDatabase() {
        try {
            connection = DriverManager.getConnection(jdbcUrl);
            try (Statement st = connection.createStatement()) {
                st.execute("PRAGMA foreign_keys = ON;");
                st.execute("PRAGMA journal_mode = WAL;");

                // Schema version table
                st.execute("""
                    CREATE TABLE IF NOT EXISTS schema_version (
                        version INTEGER PRIMARY KEY,
                        applied_at TEXT NOT NULL
                    );
                """);

                // Sessions table
                st.execute("""
                    CREATE TABLE IF NOT EXISTS sessions (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        start_time TEXT NOT NULL,
                        end_time TEXT,
                        source_type TEXT NOT NULL,
                        interface_desc TEXT,
                        bpf_filter TEXT,
                        packet_count INTEGER DEFAULT 0,
                        byte_count INTEGER DEFAULT 0,
                        alert_count INTEGER DEFAULT 0,
                        drop_count INTEGER DEFAULT 0,
                        config_snapshot TEXT
                    );
                """);

                // Packet metadata table (Strictly NO raw payload bytes stored)
                st.execute("""
                    CREATE TABLE IF NOT EXISTS packet_metadata (
                        session_id TEXT NOT NULL,
                        packet_id INTEGER NOT NULL,
                        timestamp TEXT NOT NULL,
                        source_mac TEXT,
                        dest_mac TEXT,
                        source_ip TEXT,
                        dest_ip TEXT,
                        source_port INTEGER,
                        dest_port INTEGER,
                        protocol TEXT NOT NULL,
                        captured_len INTEGER NOT NULL,
                        wire_len INTEGER NOT NULL,
                        summary TEXT NOT NULL,
                        tcp_flags TEXT,
                        PRIMARY KEY (session_id, packet_id),
                        FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
                    );
                """);

                // Alerts table
                st.execute("""
                    CREATE TABLE IF NOT EXISTS alerts (
                        id TEXT PRIMARY KEY,
                        session_id TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        detector_id TEXT NOT NULL,
                        title TEXT NOT NULL,
                        safe_description TEXT NOT NULL,
                        explanation TEXT NOT NULL,
                        remediation TEXT NOT NULL,
                        related_packet_id INTEGER NOT NULL,
                        timestamp TEXT NOT NULL,
                        FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
                    );
                """);

                // Indexes
                st.execute("CREATE INDEX IF NOT EXISTS idx_packets_session ON packet_metadata(session_id);");
                st.execute("CREATE INDEX IF NOT EXISTS idx_alerts_session ON alerts(session_id);");

                // Check and apply migrations
                int currentVersion = 0;
                try (ResultSet rs = st.executeQuery("SELECT MAX(version) FROM schema_version;")) {
                    if (rs.next()) {
                        currentVersion = rs.getInt(1);
                    }
                }

                if (currentVersion < 1) {
                    st.execute("INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (1, datetime('now'));");
                }

                if (currentVersion < 2) {
                    log.info("Migrating SQLite schema from version {} to 2...", currentVersion);

                    // 1. Packet Bookmarks Table
                    st.execute("""
                        CREATE TABLE IF NOT EXISTS packet_bookmarks (
                            session_id TEXT NOT NULL,
                            packet_id INTEGER NOT NULL,
                            note TEXT,
                            created_at TEXT NOT NULL,
                            PRIMARY KEY (session_id, packet_id),
                            FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
                        );
                    """);
                    st.execute("CREATE INDEX IF NOT EXISTS idx_bookmarks_session ON packet_bookmarks(session_id);");

                    // 2. Alert Reviews Table
                    st.execute("""
                        CREATE TABLE IF NOT EXISTS alert_reviews (
                            alert_id TEXT PRIMARY KEY,
                            status TEXT NOT NULL,
                            analyst_notes TEXT,
                            updated_at TEXT NOT NULL,
                            FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE
                        );
                    """);

                    // 3. Conversations Table
                    st.execute("""
                        CREATE TABLE IF NOT EXISTS conversations (
                            session_id TEXT NOT NULL,
                            conversation_id TEXT NOT NULL,
                            src_ip TEXT NOT NULL,
                            dst_ip TEXT NOT NULL,
                            src_port INTEGER,
                            dst_port INTEGER,
                            protocol TEXT NOT NULL,
                            start_time TEXT NOT NULL,
                            end_time TEXT,
                            packets_a_to_b INTEGER DEFAULT 0,
                            packets_b_to_a INTEGER DEFAULT 0,
                            bytes_a_to_b INTEGER DEFAULT 0,
                            bytes_b_to_a INTEGER DEFAULT 0,
                            state TEXT,
                            PRIMARY KEY (session_id, conversation_id),
                            FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
                        );
                    """);
                    st.execute("CREATE INDEX IF NOT EXISTS idx_conv_session ON conversations(session_id);");

                    // 4. Host Profiles Table
                    st.execute("""
                        CREATE TABLE IF NOT EXISTS host_profiles (
                            session_id TEXT NOT NULL,
                            ip_address TEXT NOT NULL,
                            mac_address TEXT,
                            first_seen TEXT NOT NULL,
                            last_seen TEXT NOT NULL,
                            sent_bytes INTEGER DEFAULT 0,
                            recv_bytes INTEGER DEFAULT 0,
                            sent_packets INTEGER DEFAULT 0,
                            recv_packets INTEGER DEFAULT 0,
                            PRIMARY KEY (session_id, ip_address),
                            FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
                        );
                    """);
                    st.execute("CREATE INDEX IF NOT EXISTS idx_hosts_session ON host_profiles(session_id);");

                    st.execute("INSERT OR REPLACE INTO schema_version (version, applied_at) VALUES (2, datetime('now'));");
                    log.info("Schema migrated to version 2 successfully.");
                }
            }
            log.info("SQLite database initialized successfully at {}", jdbcUrl);
        } catch (SQLException e) {
            log.error("Failed to initialize SQLite database: {}", e.getMessage(), e);
            throw new RuntimeException("SQLite initialization error: " + e.getMessage(), e);
        }
    }

    public synchronized void saveSession(Session session) {
        String sql = """
            INSERT INTO sessions (id, name, start_time, end_time, source_type, interface_desc,
                                  bpf_filter, packet_count, byte_count, alert_count, drop_count, config_snapshot)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                end_time = excluded.end_time,
                packet_count = excluded.packet_count,
                byte_count = excluded.byte_count,
                alert_count = excluded.alert_count,
                drop_count = excluded.drop_count;
        """;
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setString(1, session.getId());
            ps.setString(2, session.getName());
            ps.setString(3, session.getStartTime().toString());
            ps.setString(4, session.getEndTime() != null ? session.getEndTime().toString() : null);
            ps.setString(5, session.getSourceType().name());
            ps.setString(6, session.getInterfaceDescription());
            ps.setString(7, session.getBpfFilter());
            ps.setLong(8, session.getPacketCount());
            ps.setLong(9, session.getByteCount());
            ps.setLong(10, session.getAlertCount());
            ps.setLong(11, session.getDropCount());
            ps.setString(12, session.getConfigSnapshot());
            ps.executeUpdate();
        } catch (SQLException e) {
            log.error("Failed to save session {}: {}", session.getId(), e.getMessage());
        }
    }

    public synchronized void savePacketsBatch(List<PacketRecord> records) {
        if (records == null || records.isEmpty()) return;
        String sql = """
            INSERT OR IGNORE INTO packet_metadata
            (session_id, packet_id, timestamp, source_mac, dest_mac, source_ip, dest_ip,
             source_port, dest_port, protocol, captured_len, wire_len, summary, tcp_flags)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """;
        try {
            boolean autoCommit = connection.getAutoCommit();
            connection.setAutoCommit(false);
            try (PreparedStatement ps = connection.prepareStatement(sql)) {
                for (PacketRecord r : records) {
                    ps.setString(1, r.getSessionId());
                    ps.setLong(2, r.getId());
                    ps.setString(3, r.getTimestamp().toString());
                    ps.setString(4, r.getSourceMac());
                    ps.setString(5, r.getDestMac());
                    ps.setString(6, r.getSourceIp());
                    ps.setString(7, r.getDestIp());
                    if (r.getSourcePort() != null) ps.setInt(8, r.getSourcePort()); else ps.setNull(8, Types.INTEGER);
                    if (r.getDestPort() != null) ps.setInt(9, r.getDestPort()); else ps.setNull(9, Types.INTEGER);
                    ps.setString(10, r.getProtocol().name());
                    ps.setInt(11, r.getCapturedLength());
                    ps.setInt(12, r.getWireLength());
                    ps.setString(13, r.getSummary());
                    ps.setString(14, r.getTcpFlagsSummary());
                    ps.addBatch();
                }
                ps.executeBatch();
                connection.commit();
            } finally {
                connection.setAutoCommit(autoCommit);
            }
        } catch (SQLException e) {
            log.error("Failed to batch save packets: {}", e.getMessage());
        }
    }

    public synchronized void saveAlerts(List<Alert> alerts) {
        if (alerts == null || alerts.isEmpty()) return;
        String sql = """
            INSERT OR IGNORE INTO alerts
            (id, session_id, severity, detector_id, title, safe_description, explanation, remediation, related_packet_id, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """;
        try {
            boolean autoCommit = connection.getAutoCommit();
            connection.setAutoCommit(false);
            try (PreparedStatement ps = connection.prepareStatement(sql)) {
                for (Alert a : alerts) {
                    ps.setString(1, a.getId());
                    ps.setString(2, a.getSessionId());
                    ps.setString(3, a.getSeverity().name());
                    ps.setString(4, a.getDetectorId());
                    ps.setString(5, a.getTitle());
                    ps.setString(6, a.getSafeDescription());
                    ps.setString(7, a.getExplanation());
                    ps.setString(8, a.getRemediation());
                    ps.setLong(9, a.getRelatedPacketId());
                    ps.setString(10, a.getTimestamp().toString());
                    ps.addBatch();
                }
                ps.executeBatch();
                connection.commit();
            } finally {
                connection.setAutoCommit(autoCommit);
            }
        } catch (SQLException e) {
            log.error("Failed to batch save alerts: {}", e.getMessage());
        }
    }

    public synchronized List<Session> getAllSessions() {
        List<Session> list = new ArrayList<>();
        String sql = "SELECT * FROM sessions ORDER BY start_time DESC;";
        try (Statement st = connection.createStatement();
             ResultSet rs = st.executeQuery(sql)) {
            while (rs.next()) {
                Instant start = Instant.parse(rs.getString("start_time"));
                String endStr = rs.getString("end_time");
                Instant end = endStr != null ? Instant.parse(endStr) : null;
                Session.SourceType stype = Session.SourceType.valueOf(rs.getString("source_type"));

                list.add(new Session(
                        rs.getString("id"),
                        rs.getString("name"),
                        start,
                        end,
                        stype,
                        rs.getString("interface_desc"),
                        rs.getString("bpf_filter"),
                        rs.getLong("packet_count"),
                        rs.getLong("byte_count"),
                        rs.getLong("alert_count"),
                        rs.getLong("drop_count"),
                        rs.getString("config_snapshot")
                ));
            }
        } catch (SQLException e) {
            log.error("Failed to list sessions: {}", e.getMessage());
        }
        return list;
    }

    public synchronized List<PacketRecord> getSessionPackets(String sessionId, int limit) {
        List<PacketRecord> list = new ArrayList<>();
        String sql = """
            SELECT p.*, b.note AS bookmark_note
            FROM packet_metadata p
            LEFT JOIN packet_bookmarks b ON p.session_id = b.session_id AND p.packet_id = b.packet_id
            WHERE p.session_id = ?
            ORDER BY p.packet_id ASC
            LIMIT ?;
        """;
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setString(1, sessionId);
            ps.setInt(2, limit > 0 ? limit : 10000);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    long pid = rs.getLong("packet_id");
                    Instant ts = Instant.parse(rs.getString("timestamp"));
                    String srcMac = rs.getString("source_mac");
                    String dstMac = rs.getString("dest_mac");
                    String srcIp = rs.getString("source_ip");
                    String dstIp = rs.getString("dest_ip");
                    int srcPort = rs.getInt("source_port");
                    Integer sPort = rs.wasNull() ? null : srcPort;
                    int dstPort = rs.getInt("dest_port");
                    Integer dPort = rs.wasNull() ? null : dstPort;
                    Protocol proto = Protocol.valueOf(rs.getString("protocol"));
                    int capLen = rs.getInt("captured_len");
                    int wireLen = rs.getInt("wire_len");
                    String summary = rs.getString("summary");
                    String flags = rs.getString("tcp_flags");
                    String bkNote = rs.getString("bookmark_note");

                    Map<String, Map<String, String>> layerDetails = new java.util.LinkedHashMap<>();
                    Map<String, String> frameMap = new java.util.LinkedHashMap<>();
                    frameMap.put("Frame Number", String.valueOf(pid));
                    frameMap.put("Timestamp", ts.toString());
                    frameMap.put("Captured Length", capLen + " bytes");
                    frameMap.put("Wire Length", wireLen + " bytes");
                    frameMap.put("Protocol", proto.name());
                    frameMap.put("Summary", summary);
                    layerDetails.put("Frame / Physical Layer", frameMap);

                    if (srcMac != null || dstMac != null) {
                        Map<String, String> ethMap = new java.util.LinkedHashMap<>();
                        if (srcMac != null) ethMap.put("Source MAC", srcMac);
                        if (dstMac != null) ethMap.put("Destination MAC", dstMac);
                        layerDetails.put("Ethernet II", ethMap);
                    }

                    if (srcIp != null || dstIp != null) {
                        Map<String, String> ipMap = new java.util.LinkedHashMap<>();
                        if (srcIp != null) ipMap.put("Source IP", srcIp);
                        if (dstIp != null) ipMap.put("Destination IP", dstIp);
                        ipMap.put("Protocol", proto.name());
                        layerDetails.put("Internet Protocol", ipMap);
                    }

                    if (sPort != null || dPort != null || flags != null) {
                        Map<String, String> transMap = new java.util.LinkedHashMap<>();
                        if (sPort != null) transMap.put("Source Port", String.valueOf(sPort));
                        if (dPort != null) transMap.put("Destination Port", String.valueOf(dPort));
                        if (flags != null) transMap.put("TCP Flags", flags);
                        layerDetails.put("Transport Layer (" + proto.name() + ")", transMap);
                    }

                    Map<String, String> payloadMap = new java.util.LinkedHashMap<>();
                    payloadMap.put("Payload Retention", "Original packet payload was not retained.");
                    layerDetails.put("Application Payload", payloadMap);

                    PacketRecord rec = PacketRecord.builder()
                            .id(pid)
                            .sessionId(sessionId)
                            .timestamp(ts)
                            .sourceMac(srcMac)
                            .destMac(dstMac)
                            .sourceIp(srcIp)
                            .destIp(dstIp)
                            .sourcePort(sPort)
                            .destPort(dPort)
                            .protocol(proto)
                            .capturedLength(capLen)
                            .wireLength(wireLen)
                            .summary(summary)
                            .tcpFlagsSummary(flags)
                            .bookmarked(bkNote != null)
                            .bookmarkNote(bkNote)
                            .layerDetails(layerDetails)
                            .rawBytes(new byte[0]) // Payloads are never stored in SQLite
                            .build();
                    list.add(rec);
                }
            }
        } catch (SQLException e) {
            log.error("Failed to query packets for session {}: {}", sessionId, e.getMessage());
        }
        return list;
    }

    public synchronized List<Alert> getSessionAlerts(String sessionId) {
        List<Alert> list = new ArrayList<>();
        String sql = """
            SELECT a.*, r.status AS review_status, r.analyst_notes
            FROM alerts a
            LEFT JOIN alert_reviews r ON a.id = r.alert_id
            WHERE a.session_id = ?
            ORDER BY a.timestamp ASC;
        """;
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setString(1, sessionId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    String reviewStatusStr = rs.getString("review_status");
                    AlertReview.Status status = AlertReview.Status.NEW;
                    if (reviewStatusStr != null) {
                        try {
                            status = AlertReview.Status.valueOf(reviewStatusStr);
                        } catch (Exception ignored) {}
                    }
                    String analystNotes = rs.getString("analyst_notes");

                    list.add(new Alert(
                            rs.getString("id"),
                            rs.getString("session_id"),
                            Severity.valueOf(rs.getString("severity")),
                            rs.getString("detector_id"),
                            rs.getString("title"),
                            rs.getString("safe_description"),
                            rs.getString("explanation"),
                            rs.getString("remediation"),
                            rs.getLong("related_packet_id"),
                            Instant.parse(rs.getString("timestamp")),
                            status,
                            analystNotes != null ? analystNotes : ""
                    ));
                }
            }
        } catch (SQLException e) {
            log.error("Failed to query alerts for session {}: {}", sessionId, e.getMessage());
        }
        return list;
    }

    public synchronized void saveBookmark(String sessionId, long packetId, String note) {
        String sql = """
            INSERT INTO packet_bookmarks (session_id, packet_id, note, created_at)
            VALUES (?, ?, ?, datetime('now'))
            ON CONFLICT(session_id, packet_id) DO UPDATE SET note = excluded.note;
        """;
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setString(1, sessionId);
            ps.setLong(2, packetId);
            ps.setString(3, note != null ? note : "");
            ps.executeUpdate();
        } catch (SQLException e) {
            log.error("Failed to save bookmark for session {} packet {}: {}", sessionId, packetId, e.getMessage());
        }
    }

    public synchronized void deleteBookmark(String sessionId, long packetId) {
        String sql = "DELETE FROM packet_bookmarks WHERE session_id = ? AND packet_id = ?;";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setString(1, sessionId);
            ps.setLong(2, packetId);
            ps.executeUpdate();
        } catch (SQLException e) {
            log.error("Failed to delete bookmark for session {} packet {}: {}", sessionId, packetId, e.getMessage());
        }
    }

    public synchronized Map<Long, String> getBookmarksForSession(String sessionId) {
        Map<Long, String> map = new HashMap<>();
        String sql = "SELECT packet_id, note FROM packet_bookmarks WHERE session_id = ?;";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setString(1, sessionId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    map.put(rs.getLong("packet_id"), rs.getString("note"));
                }
            }
        } catch (SQLException e) {
            log.error("Failed to get bookmarks for session {}: {}", sessionId, e.getMessage());
        }
        return map;
    }

    public synchronized void saveAlertReview(AlertReview review) {
        if (review != null) {
            saveAlertReview(review.getAlertId(), review.getStatus(), review.getAnalystNotes());
        }
    }

    public synchronized void saveAlertReview(String alertId, AlertReview.Status status, String analystNotes) {
        String sql = """
            INSERT INTO alert_reviews (alert_id, status, analyst_notes, updated_at)
            VALUES (?, ?, ?, datetime('now'))
            ON CONFLICT(alert_id) DO UPDATE SET
                status = excluded.status,
                analyst_notes = excluded.analyst_notes,
                updated_at = excluded.updated_at;
        """;
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setString(1, alertId);
            ps.setString(2, status.name());
            ps.setString(3, analystNotes != null ? analystNotes : "");
            ps.executeUpdate();
        } catch (SQLException e) {
            log.error("Failed to save alert review for alert {}: {}", alertId, e.getMessage());
        }
    }

    public synchronized Map<String, AlertReview> getAlertReviewsForSession(String sessionId) {
        Map<String, AlertReview> map = new HashMap<>();
        String sql = """
            SELECT r.alert_id, r.status, r.analyst_notes, r.updated_at
            FROM alert_reviews r
            JOIN alerts a ON r.alert_id = a.id
            WHERE a.session_id = ?;
        """;
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setString(1, sessionId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    String aid = rs.getString("alert_id");
                    AlertReview.Status status = AlertReview.Status.NEW;
                    try {
                        status = AlertReview.Status.valueOf(rs.getString("status"));
                    } catch (Exception ignored) {}
                    String notes = rs.getString("analyst_notes");
                    Instant updated = Instant.now();
                    try {
                        updated = Instant.parse(rs.getString("updated_at"));
                    } catch (Exception ignored) {}
                    map.put(aid, new AlertReview(aid, status, notes, updated));
                }
            }
        } catch (SQLException e) {
            log.error("Failed to get alert reviews for session {}: {}", sessionId, e.getMessage());
        }
        return map;
    }

    public synchronized void saveConversations(String sessionId, List<ConversationFlow> conversations) {
        if (conversations == null || conversations.isEmpty()) return;
        String sql = """
            INSERT INTO conversations
            (session_id, conversation_id, src_ip, dst_ip, src_port, dst_port, protocol, start_time, end_time,
             packets_a_to_b, packets_b_to_a, bytes_a_to_b, bytes_b_to_a, state)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(session_id, conversation_id) DO UPDATE SET
                end_time = excluded.end_time,
                packets_a_to_b = excluded.packets_a_to_b,
                packets_b_to_a = excluded.packets_b_to_a,
                bytes_a_to_b = excluded.bytes_a_to_b,
                bytes_b_to_a = excluded.bytes_b_to_a,
                state = excluded.state;
        """;
        try {
            boolean autoCommit = connection.getAutoCommit();
            connection.setAutoCommit(false);
            try (PreparedStatement ps = connection.prepareStatement(sql)) {
                for (ConversationFlow c : conversations) {
                    ps.setString(1, sessionId);
                    ps.setString(2, c.getConversationId());
                    ps.setString(3, c.getIpA());
                    ps.setString(4, c.getIpB());
                    ps.setInt(5, c.getPortA());
                    ps.setInt(6, c.getPortB());
                    ps.setString(7, c.getProtocol().name());
                    ps.setString(8, c.getStartTime().toString());
                    ps.setString(9, c.getLastSeenTime() != null ? c.getLastSeenTime().toString() : c.getStartTime().toString());
                    ps.setLong(10, c.getPacketsAtoB());
                    ps.setLong(11, c.getPacketsBtoA());
                    ps.setLong(12, c.getBytesAtoB());
                    ps.setLong(13, c.getBytesBtoA());
                    ps.setString(14, c.getState());
                    ps.addBatch();
                }
                ps.executeBatch();
                connection.commit();
            } finally {
                connection.setAutoCommit(autoCommit);
            }
        } catch (SQLException e) {
            log.error("Failed to batch save conversations for session {}: {}", sessionId, e.getMessage());
        }
    }

    public synchronized List<ConversationFlow> getSessionConversations(String sessionId) {
        List<ConversationFlow> list = new ArrayList<>();
        String sql = "SELECT * FROM conversations WHERE session_id = ? ORDER BY start_time ASC;";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setString(1, sessionId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    String cid = rs.getString("conversation_id");
                    String ipA = rs.getString("src_ip");
                    String ipB = rs.getString("dst_ip");
                    int portA = rs.getInt("src_port");
                    int portB = rs.getInt("dst_port");
                    Protocol proto = Protocol.valueOf(rs.getString("protocol"));
                    Instant start = Instant.parse(rs.getString("start_time"));
                    String endStr = rs.getString("end_time");
                    Instant lastSeen = endStr != null ? Instant.parse(endStr) : start;
                    long pktsAtoB = rs.getLong("packets_a_to_b");
                    long pktsBtoA = rs.getLong("packets_b_to_a");
                    long bytesAtoB = rs.getLong("bytes_a_to_b");
                    long bytesBtoA = rs.getLong("bytes_b_to_a");
                    String state = rs.getString("state");

                    list.add(new ConversationFlow(cid, ipA, portA, ipB, portB, proto, proto,
                            start, lastSeen, pktsAtoB, pktsBtoA, bytesAtoB, bytesBtoA, state, 0));
                }
            }
        } catch (SQLException e) {
            log.error("Failed to query conversations for session {}: {}", sessionId, e.getMessage());
        }
        return list;
    }

    public synchronized void saveHostProfiles(String sessionId, List<HostProfile> profiles) {
        if (profiles == null || profiles.isEmpty()) return;
        String sql = """
            INSERT INTO host_profiles
            (session_id, ip_address, mac_address, first_seen, last_seen, sent_bytes, recv_bytes, sent_packets, recv_packets)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(session_id, ip_address) DO UPDATE SET
                mac_address = COALESCE(excluded.mac_address, host_profiles.mac_address),
                last_seen = excluded.last_seen,
                sent_bytes = excluded.sent_bytes,
                recv_bytes = excluded.recv_bytes,
                sent_packets = excluded.sent_packets,
                recv_packets = excluded.recv_packets;
        """;
        try {
            boolean autoCommit = connection.getAutoCommit();
            connection.setAutoCommit(false);
            try (PreparedStatement ps = connection.prepareStatement(sql)) {
                for (HostProfile h : profiles) {
                    ps.setString(1, sessionId);
                    ps.setString(2, h.getIpAddress());
                    String mac = h.getMacAddresses().isEmpty() ? null : h.getMacAddresses().iterator().next();
                    ps.setString(3, mac);
                    ps.setString(4, h.getFirstSeen().toString());
                    ps.setString(5, h.getLastSeen().toString());
                    ps.setLong(6, h.getSentBytes());
                    ps.setLong(7, h.getRecvBytes());
                    ps.setLong(8, h.getSentPackets());
                    ps.setLong(9, h.getRecvPackets());
                    ps.addBatch();
                }
                ps.executeBatch();
                connection.commit();
            } finally {
                connection.setAutoCommit(autoCommit);
            }
        } catch (SQLException e) {
            log.error("Failed to batch save host profiles for session {}: {}", sessionId, e.getMessage());
        }
    }

    public synchronized List<HostProfile> getSessionHostProfiles(String sessionId) {
        List<HostProfile> list = new ArrayList<>();
        String sql = "SELECT * FROM host_profiles WHERE session_id = ? ORDER BY first_seen ASC;";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setString(1, sessionId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    String ip = rs.getString("ip_address");
                    String mac = rs.getString("mac_address");
                    Instant firstSeen = Instant.parse(rs.getString("first_seen"));
                    Instant lastSeen = Instant.parse(rs.getString("last_seen"));
                    long sentBytes = rs.getLong("sent_bytes");
                    long recvBytes = rs.getLong("recv_bytes");
                    long sentPackets = rs.getLong("sent_packets");
                    long recvPackets = rs.getLong("recv_packets");

                    list.add(new HostProfile(ip, mac, firstSeen, lastSeen,
                            sentBytes, recvBytes, sentPackets, recvPackets,
                            AddressScope.classify(ip), false));
                }
            }
        } catch (SQLException e) {
            log.error("Failed to query host profiles for session {}: {}", sessionId, e.getMessage());
        }
        return list;
    }

    @Override
    public synchronized void close() {
        if (connection != null) {
            try {
                connection.close();
                log.info("SQLite connection closed.");
            } catch (SQLException e) {
                log.warn("Error closing SQLite connection: {}", e.getMessage());
            }
        }
    }
}
