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
