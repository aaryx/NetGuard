package com.netguard.ui;

import com.netguard.analysis.AlertAggregator;
import com.netguard.analysis.ConversationTracker;
import com.netguard.analysis.HostProfileTracker;
import com.netguard.analysis.PacketFilter;
import com.netguard.analysis.SessionSnapshot;
import com.netguard.analysis.StreamReassembler;
import com.netguard.capture.CaptureService;
import com.netguard.capture.InterfaceProvider;
import com.netguard.capture.LiveCaptureSource;
import com.netguard.capture.PcapFileService;
import com.netguard.capture.RawPacket;
import com.netguard.config.AppSettings;
import com.netguard.filter.FilterParseException;
import com.netguard.model.*;
import com.netguard.model.Alert;
import com.netguard.privacy.ExportManifest;
import com.netguard.privacy.ExportSanitizer;
import com.netguard.report.HtmlReportExporter;
import com.netguard.report.PdfReportExporter;
import com.netguard.storage.SettingsRepository;
import com.netguard.storage.SqliteRepository;
import javafx.application.Platform;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.scene.chart.*;
import javafx.scene.control.*;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.input.KeyCode;
import javafx.scene.layout.*;
import javafx.scene.paint.Color;
import javafx.stage.FileChooser;
import javafx.stage.Stage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Main Controller for the NetGuard JavaFX Desktop Application.
 *
 * Implements:
 * 1. Complete capture controls (Live, Demo, Import, Export, Settings, Clear).
 * 2. Virtualized TableView with bounded row retention and protocol row styling.
 * 3. Structured Layer Details Tree and Aligned Hex/ASCII dump with credential masking.
 * 4. Reactive Dashboard (Pie, Line, and Bar charts) updated in bounded batches (~200ms).
 * 5. Defensive Alerts tab with severity filtering and packet cross-referencing.
 * 6. Historical session inspection via SQLite repository.
 */
public final class MainController {
    private static final Logger log = LoggerFactory.getLogger(MainController.class);
    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss.SSS").withZone(ZoneId.systemDefault());

    private final Stage stage;
    private final CaptureService captureService;
    private final SqliteRepository sqliteRepository;
    private final SettingsRepository settingsRepository;
    private final AppSettings settings;

    // Root layout
    private BorderPane root;

    // Toolbar Controls
    private ComboBox<NetworkInterfaceInfo> interfaceCombo;
    private Button refreshInterfacesBtn;
    private TextField bpfField;
    private Button validateBpfBtn;
    private Button startBtn;
    private Button stopBtn;
    private Button clearBtn;
    private Button demoBtn;
    private Button importBtn;
    private Button exportPcapBtn;
    private Button exportReportBtn;
    private Button settingsBtn;

    // Status Bar Controls
    private Label stateLabel;
    private Label packetCountLabel;
    private Label byteCountLabel;
    private Label alertCountLabel;
    private Label dropCountLabel;
    private Label ppsLabel;

    // Packet Table & Filters
    private final ObservableList<PacketRecord> retainedPackets = FXCollections.observableArrayList();
    private FilteredList<PacketRecord> filteredPackets;
    private TableView<PacketRecord> packetTable;
    private CheckBox autoScrollCheck;

    // NetGuard 2.0 Filter & Investigation Controls
    private TextField structuredFilterField;
    private ComboBox<String> filterPresetsCombo;
    private Button clearFilterBtn;
    private ToggleButton presentationPauseBtn;
    private Label pauseBadgeLabel;
    private Button prevBookmarkBtn;
    private Button nextBookmarkBtn;
    private final Deque<PacketRecord> pausedPresentationBuffer = new ArrayDeque<>(10_000);
    private final AtomicBoolean presentationPaused = new AtomicBoolean(false);
    private final AtomicLong presentationDroppedCount = new AtomicLong(0);

    // Connections Tab
    private final ObservableList<ConversationFlow> connectionList = FXCollections.observableArrayList();
    private FilteredList<ConversationFlow> filteredConnections;
    private TableView<ConversationFlow> connectionTable;
    private TextField connSearchField;

    // Hosts Tab
    private final ObservableList<HostProfile> hostList = FXCollections.observableArrayList();
    private FilteredList<HostProfile> filteredHosts;
    private TableView<HostProfile> hostTable;
    private TextField hostSearchField;

    // DNS Tab
    private final ObservableList<DnsTransaction> dnsList = FXCollections.observableArrayList();
    private FilteredList<DnsTransaction> filteredDns;
    private TableView<DnsTransaction> dnsTable;
    private TextField dnsSearchField;

    // Details & Hex
    private TreeView<String> layerTreeView;
    private HexDumpView hexDumpView;

    // Alerts Tab
    private final ObservableList<Alert> alertList = FXCollections.observableArrayList();
    private FilteredList<Alert> filteredAlerts;
    private TableView<Alert> alertsTable;
    private final ObservableList<AlertAggregator.IncidentGroup> incidentList = FXCollections.observableArrayList();
    private FilteredList<AlertAggregator.IncidentGroup> filteredIncidents;
    private TableView<AlertAggregator.IncidentGroup> incidentTable;
    private final ObservableList<AlertAggregator.TimelineEvent> timelineList = FXCollections.observableArrayList();
    private TableView<AlertAggregator.TimelineEvent> timelineTable;
    private ComboBox<String> alertSeverityCombo;
    private ComboBox<String> alertViewModeCombo;

    // Dashboard Charts
    private PieChart protoPieChart;
    private LineChart<Number, Number> ppsLineChart;
    private BarChart<String, Number> talkersBarChart;
    private XYChart.Series<Number, Number> ppsSeries;
    private Label dashTotalPackets, dashTotalBytes, dashTotalAlerts, dashDrops;
    private Label dashLocalVolume, dashRemoteVolume, dashDnsFailures;

    // Sessions Tab
    private final ObservableList<Session> sessionList = FXCollections.observableArrayList();
    private TableView<Session> sessionTable;

    // UI update throttle and bounded batch buffers (bounded to prevent unbounded heap growth under UI backpressure)
    public static final int MAX_PENDING_UI_PACKETS = 5000;
    public static final int MAX_PENDING_UI_ALERTS = 1000;
    private final Deque<PacketRecord> incomingPacketsBuffer = new ArrayDeque<>(MAX_PENDING_UI_PACKETS);
    private final Deque<Alert> incomingAlertsBuffer = new ArrayDeque<>(MAX_PENDING_UI_ALERTS);
    private final AtomicLong uiDroppedPackets = new AtomicLong(0);
    private final AtomicLong uiDroppedAlerts = new AtomicLong(0);
    private final AtomicReference<SessionSnapshot> latestSnapshot = new AtomicReference<>();
    private final AtomicBoolean uiUpdatePending = new AtomicBoolean(false);

    public MainController(Stage stage, CaptureService captureService, SqliteRepository sqliteRepository,
                          SettingsRepository settingsRepository, AppSettings settings) {
        this(stage, captureService, sqliteRepository, settingsRepository, settings, false);
    }

    public MainController(Stage stage, CaptureService captureService, SqliteRepository sqliteRepository,
                          SettingsRepository settingsRepository, AppSettings settings, boolean isDemo) {
        this.stage = stage;
        this.captureService = captureService;
        this.sqliteRepository = sqliteRepository;
        this.settingsRepository = settingsRepository;
        this.settings = settings;

        initUi();
        wireEvents();
        if (isDemo) {
            interfaceCombo.setPromptText("Demo Simulation (Virtual Adapter)");
            startBtn.setDisable(true);
        } else {
            refreshInterfaces();
        }
        loadSessions();
    }

    public BorderPane getRoot() {
        return root;
    }

    private void initUi() {
        root = new BorderPane();
        root.setStyle("-fx-background-color: #0f172a;");

        // 1. Top Toolbar (wrapped in ScrollPane for full reachability at small window sizes)
        ToolBar toolBar = createToolbar();
        ScrollPane toolbarScroll = new ScrollPane(toolBar);
        toolbarScroll.setFitToHeight(true);
        toolbarScroll.setVbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        toolbarScroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.AS_NEEDED);
        toolbarScroll.setStyle("-fx-background: transparent; -fx-background-color: transparent; -fx-padding: 0;");
        root.setTop(toolbarScroll);

        // 2. Main Tabs
        TabPane tabPane = new TabPane();
        tabPane.setTabClosingPolicy(TabPane.TabClosingPolicy.UNAVAILABLE);

        Tab packetsTab = new Tab("Packets", createPacketsTab());
        Tab connectionsTab = new Tab("Connections", createConnectionsTab());
        Tab hostsTab = new Tab("Hosts", createHostsTab());
        Tab dnsTab = new Tab("DNS Activity", createDnsTab());
        Tab dashboardTab = new Tab("Dashboard", createDashboardTab());
        Tab alertsTab = new Tab("Alerts", createAlertsTab());
        Tab historyTab = new Tab("Session History", createHistoryTab());

        tabPane.getTabs().addAll(packetsTab, connectionsTab, hostsTab, dnsTab, dashboardTab, alertsTab, historyTab);
        root.setCenter(tabPane);

        // 3. Bottom Status Bar
        HBox statusBar = createStatusBar();
        root.setBottom(statusBar);
    }

    private ToolBar createToolbar() {
        interfaceCombo = new ComboBox<>();
        interfaceCombo.setPrefWidth(220);
        interfaceCombo.setPromptText("Select Network Interface");

        refreshInterfacesBtn = new Button("↻");
        refreshInterfacesBtn.setTooltip(new Tooltip("Refresh available network adapters"));

        bpfField = new TextField();
        bpfField.setPromptText("BPF Filter (e.g. tcp port 80 or udp)");
        bpfField.setPrefWidth(200);

        validateBpfBtn = new Button("Validate BPF");
        validateBpfBtn.setTooltip(new Tooltip("Validate BPF filter syntax using native libpcap"));

        startBtn = new Button("Start Capture");
        startBtn.getStyleClass().add("button-success");

        stopBtn = new Button("Stop");
        stopBtn.getStyleClass().add("button-danger");
        stopBtn.setDisable(true);

        clearBtn = new Button("Clear");
        demoBtn = new Button("Demo Mode");
        demoBtn.getStyleClass().add("button-primary");

        importBtn = new Button("Import PCAP");
        exportPcapBtn = new Button("Export PCAP");
        exportReportBtn = new Button("Export Report");
        settingsBtn = new Button("Settings");

        return new ToolBar(
                new Label("Adapter:"), interfaceCombo, refreshInterfacesBtn,
                new Separator(),
                new Label("BPF:"), bpfField, validateBpfBtn,
                new Separator(),
                startBtn, stopBtn, clearBtn,
                new Separator(),
                demoBtn, importBtn, exportPcapBtn, exportReportBtn,
                new Separator(),
                settingsBtn
        );
    }

    private VBox createPacketsTab() {
        VBox box = new VBox(8);
        box.setPadding(new Insets(8));

        // Display Filter Toolbar
        HBox filterBar = new HBox(8);
        filterBar.setAlignment(Pos.CENTER_LEFT);
        filterBar.setPadding(new Insets(4, 8, 4, 8));
        filterBar.setStyle("-fx-background-color: #1e293b; -fx-background-radius: 4px;");

        structuredFilterField = new TextField();
        structuredFilterField.setPromptText("Display filter (e.g. ip.src == 10.0.0.1 and tcp.port == 443, or text search)...");
        HBox.setHgrow(structuredFilterField, Priority.ALWAYS);

        clearFilterBtn = new Button("✕");
        clearFilterBtn.setTooltip(new Tooltip("Clear display filter"));

        filterPresetsCombo = new ComboBox<>();
        filterPresetsCombo.getItems().addAll(
                "Filter Presets & Suggestions...",
                "Insecure Protocols (FTP, Telnet, HTTP)",
                "High / Critical Alerts",
                "TCP SYN Handshakes",
                "TCP RST Resets",
                "DNS Queries & Responses",
                "TLS Handshakes",
                "Local Outgoing Traffic",
                "Incoming Traffic to Local Host",
                "Bookmarked Packets"
        );
        filterPresetsCombo.setValue("Filter Presets & Suggestions...");
        filterPresetsCombo.setOnAction(e -> {
            String sel = filterPresetsCombo.getValue();
            if (sel == null || sel.startsWith("Filter Presets")) return;
            switch (sel) {
                case "Insecure Protocols (FTP, Telnet, HTTP)" -> structuredFilterField.setText("proto in [\"FTP\", \"TELNET\", \"HTTP\"]");
                case "High / Critical Alerts" -> structuredFilterField.setText("alert.severity == \"HIGH\"");
                case "TCP SYN Handshakes" -> structuredFilterField.setText("tcp.flags.syn == 1 and tcp.flags.ack == 0");
                case "TCP RST Resets" -> structuredFilterField.setText("tcp.flags.rst == 1");
                case "DNS Queries & Responses" -> structuredFilterField.setText("proto == \"DNS\"");
                case "TLS Handshakes" -> structuredFilterField.setText("proto == \"TLS\"");
                case "Local Outgoing Traffic" -> structuredFilterField.setText("direction == \"OUTGOING\"");
                case "Incoming Traffic to Local Host" -> structuredFilterField.setText("direction == \"INCOMING\"");
                case "Bookmarked Packets" -> structuredFilterField.setText("bookmarked == true");
            }
            applyStructuredFilter();
        });

        // Context menu filter suggestions on structuredFilterField
        ContextMenu filterSuggestions = new ContextMenu();
        MenuItem sugIp = new MenuItem("Suggest: ip.addr == <IP>");
        sugIp.setOnAction(e -> { structuredFilterField.setText("ip.addr == 192.168.1.1"); applyStructuredFilter(); });
        MenuItem sugPort = new MenuItem("Suggest: port == <PORT>");
        sugPort.setOnAction(e -> { structuredFilterField.setText("port == 443"); applyStructuredFilter(); });
        MenuItem sugProto = new MenuItem("Suggest: proto == \"<PROTO>\"");
        sugProto.setOnAction(e -> { structuredFilterField.setText("proto == \"TLS\""); applyStructuredFilter(); });
        MenuItem sugDir = new MenuItem("Suggest: direction == \"OUTGOING\"");
        sugDir.setOnAction(e -> { structuredFilterField.setText("direction == \"OUTGOING\""); applyStructuredFilter(); });
        MenuItem sugText = new MenuItem("Suggest: contains \"<TEXT>\"");
        sugText.setOnAction(e -> { structuredFilterField.setText("contains \"admin\""); applyStructuredFilter(); });
        filterSuggestions.getItems().addAll(sugIp, sugPort, sugProto, sugDir, sugText);
        structuredFilterField.setContextMenu(filterSuggestions);

        presentationPauseBtn = new ToggleButton("⏸ Pause");
        presentationPauseBtn.setTooltip(new Tooltip("Pause presentation table updates while capture continues (Ctrl+P)"));

        pauseBadgeLabel = new Label("PAUSED");
        pauseBadgeLabel.setStyle("-fx-background-color: #d97706; -fx-text-fill: white; -fx-padding: 2 6; -fx-font-weight: bold; -fx-background-radius: 3px; -fx-font-size: 11px;");
        pauseBadgeLabel.setVisible(false);

        prevBookmarkBtn = new Button("◀");
        prevBookmarkBtn.setTooltip(new Tooltip("Jump to previous bookmarked packet"));

        nextBookmarkBtn = new Button("▶");
        nextBookmarkBtn.setTooltip(new Tooltip("Jump to next bookmarked packet"));

        autoScrollCheck = new CheckBox("Auto-scroll");
        autoScrollCheck.setSelected(true);
        autoScrollCheck.setStyle("-fx-text-fill: #94a3b8;");

        filterBar.getChildren().addAll(
                new Label("Filter:"), structuredFilterField, clearFilterBtn, filterPresetsCombo,
                new Separator(javafx.geometry.Orientation.VERTICAL),
                presentationPauseBtn, pauseBadgeLabel,
                new Separator(javafx.geometry.Orientation.VERTICAL),
                new Label("Bookmarks:"), prevBookmarkBtn, nextBookmarkBtn,
                new Separator(javafx.geometry.Orientation.VERTICAL),
                autoScrollCheck
        );

        // Packet Table
        filteredPackets = new FilteredList<>(retainedPackets, p -> true);
        packetTable = new TableView<>(filteredPackets);
        packetTable.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);

        TableColumn<PacketRecord, String> colBk = new TableColumn<>("★");
        colBk.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().isBookmarked() ? "★" : ""));
        colBk.setPrefWidth(30);
        colBk.setStyle("-fx-alignment: CENTER; -fx-text-fill: #f59e0b; -fx-font-weight: bold;");

        TableColumn<PacketRecord, String> colNo = new TableColumn<>("#");
        colNo.setCellValueFactory(d -> new SimpleStringProperty(String.valueOf(d.getValue().getId())));
        colNo.setPrefWidth(60);

        TableColumn<PacketRecord, String> colTime = new TableColumn<>("Time");
        colTime.setCellValueFactory(d -> new SimpleStringProperty(TIME_FMT.format(d.getValue().getTimestamp())));
        colTime.setPrefWidth(100);

        TableColumn<PacketRecord, String> colSrc = new TableColumn<>("Source");
        colSrc.setCellValueFactory(d -> new SimpleStringProperty(
                d.getValue().getSourceIp() != null ? d.getValue().getSourceIp() + (d.getValue().getSourcePort() != null ? ":" + d.getValue().getSourcePort() : "")
                        : (d.getValue().getSourceMac() != null ? d.getValue().getSourceMac() : "N/A")));
        colSrc.setPrefWidth(170);

        TableColumn<PacketRecord, String> colDst = new TableColumn<>("Destination");
        colDst.setCellValueFactory(d -> new SimpleStringProperty(
                d.getValue().getDestIp() != null ? d.getValue().getDestIp() + (d.getValue().getDestPort() != null ? ":" + d.getValue().getDestPort() : "")
                        : (d.getValue().getDestMac() != null ? d.getValue().getDestMac() : "N/A")));
        colDst.setPrefWidth(170);

        TableColumn<PacketRecord, String> colProto = new TableColumn<>("Protocol");
        colProto.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getProtocol().getDisplayName()));
        colProto.setPrefWidth(90);

        TableColumn<PacketRecord, String> colLen = new TableColumn<>("Length");
        colLen.setCellValueFactory(d -> new SimpleStringProperty(String.valueOf(d.getValue().getWireLength())));
        colLen.setPrefWidth(70);

        TableColumn<PacketRecord, String> colInfo = new TableColumn<>("Info");
        colInfo.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getSummary()));
        colInfo.setPrefWidth(350);

        packetTable.getColumns().addAll(colBk, colNo, colTime, colSrc, colDst, colProto, colLen, colInfo);

        // Protocol row coloring
        packetTable.setRowFactory(tv -> new TableRow<>() {
            @Override
            protected void updateItem(PacketRecord item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setStyle("");
                } else {
                    String baseColor = switch (item.getProtocol()) {
                        case HTTP -> "#064e3b";  // Deep Emerald
                        case TLS -> "#1e1b4b";   // Deep Indigo
                        case DNS -> "#431407";   // Deep Brown/Amber
                        case ARP -> "#3b0764";   // Deep Purple
                        case ICMP -> "#451a03";  // Deep Amber
                        case FTP, TELNET -> "#7f1d1d"; // Deep Red
                        default -> "";
                    };
                    if (!baseColor.isEmpty()) {
                        setStyle("-fx-background-color: " + baseColor + ";");
                    } else {
                        setStyle("");
                    }
                }
            }
        });

        // Context Menu on Packet Table
        ContextMenu ctx = new ContextMenu();
        MenuItem followStreamItem = new MenuItem("Follow TCP Stream");
        followStreamItem.setOnAction(e -> {
            PacketRecord sel = packetTable.getSelectionModel().getSelectedItem();
            if (sel != null && sel.getSourceIp() != null && sel.getDestIp() != null &&
                sel.getSourcePort() != null && sel.getDestPort() != null) {
                StreamReassembler.ConversationStream stream = captureService.getStreamReassembler()
                        .getStream(sel.getSourceIp(), sel.getSourcePort(), sel.getDestIp(), sel.getDestPort());
                FollowStreamDialog.show(stage, stream);
            }
        });

        MenuItem followConvItem = new MenuItem("Follow Conversation");
        followConvItem.setOnAction(e -> {
            PacketRecord sel = packetTable.getSelectionModel().getSelectedItem();
            if (sel != null && sel.getSourceIp() != null && sel.getDestIp() != null) {
                String expr;
                if (sel.getSourcePort() != null && sel.getDestPort() != null) {
                    expr = String.format("(ip.addr == %s and ip.addr == %s) and (port == %d and port == %d)",
                            sel.getSourceIp(), sel.getDestIp(), sel.getSourcePort(), sel.getDestPort());
                } else {
                    expr = String.format("ip.addr == %s and ip.addr == %s", sel.getSourceIp(), sel.getDestIp());
                }
                structuredFilterField.setText(expr);
                applyStructuredFilter();
            }
        });

        MenuItem filterSrcItem = new MenuItem("Filter by Source IP");
        filterSrcItem.setOnAction(e -> {
            PacketRecord sel = packetTable.getSelectionModel().getSelectedItem();
            if (sel != null && sel.getSourceIp() != null) {
                structuredFilterField.setText("ip.src == " + sel.getSourceIp());
                applyStructuredFilter();
            }
        });

        MenuItem filterDstItem = new MenuItem("Filter by Destination IP");
        filterDstItem.setOnAction(e -> {
            PacketRecord sel = packetTable.getSelectionModel().getSelectedItem();
            if (sel != null && sel.getDestIp() != null) {
                structuredFilterField.setText("ip.dst == " + sel.getDestIp());
                applyStructuredFilter();
            }
        });

        MenuItem filterProtoItem = new MenuItem("Filter by Protocol");
        filterProtoItem.setOnAction(e -> {
            PacketRecord sel = packetTable.getSelectionModel().getSelectedItem();
            if (sel != null) {
                structuredFilterField.setText("protocol == " + sel.getProtocol().name());
                applyStructuredFilter();
            }
        });

        MenuItem toggleBookmarkItem = new MenuItem("Toggle Bookmark (Ctrl+B)");
        toggleBookmarkItem.setOnAction(e -> toggleSelectedPacketBookmark());

        MenuItem editNoteItem = new MenuItem("Add / Edit Analyst Note...");
        editNoteItem.setOnAction(e -> editSelectedBookmarkNote());

        MenuItem copySafeItem = new MenuItem("Copy Safe Summary");
        copySafeItem.setOnAction(e -> copySelectedSafeSummary());

        ctx.getItems().addAll(
                followStreamItem, followConvItem,
                new SeparatorMenuItem(),
                filterSrcItem, filterDstItem, filterProtoItem,
                new SeparatorMenuItem(),
                toggleBookmarkItem, editNoteItem,
                new SeparatorMenuItem(),
                copySafeItem
        );
        ctx.setOnShowing(e -> {
            PacketRecord sel = packetTable.getSelectionModel().getSelectedItem();
            boolean hasPayload = sel != null && sel.getRawBytes() != null && sel.getRawBytes().length > 0;
            followStreamItem.setDisable(!hasPayload || (sel != null && sel.getProtocol() != Protocol.TCP));
        });
        packetTable.setContextMenu(ctx);

        // Details SplitPane (Tree on Left, Hex on Right)
        layerTreeView = new TreeView<>();
        layerTreeView.setShowRoot(false);
        layerTreeView.setPrefWidth(340);

        hexDumpView = new HexDumpView();

        SplitPane detailsSplit = new SplitPane(layerTreeView, hexDumpView);
        detailsSplit.setDividerPositions(0.4);

        SplitPane mainSplit = new SplitPane(packetTable, detailsSplit);
        mainSplit.setOrientation(javafx.geometry.Orientation.VERTICAL);
        mainSplit.setDividerPositions(0.65);
        VBox.setVgrow(mainSplit, Priority.ALWAYS);

        box.getChildren().addAll(filterBar, mainSplit);
        return box;
    }

    private VBox createConnectionsTab() {
        VBox box = new VBox(8);
        box.setPadding(new Insets(8));

        HBox filterBar = new HBox(8);
        filterBar.setAlignment(Pos.CENTER_LEFT);
        filterBar.setPadding(new Insets(4, 8, 4, 8));
        filterBar.setStyle("-fx-background-color: #1e293b; -fx-background-radius: 4px;");

        connSearchField = new TextField();
        connSearchField.setPromptText("Search IP, port, or protocol in connections...");
        HBox.setHgrow(connSearchField, Priority.ALWAYS);

        Button clearConnSearch = new Button("✕");
        clearConnSearch.setOnAction(e -> connSearchField.clear());

        Label hint = new Label("Double-click a connection to filter packets | Right-click to Follow Stream");
        hint.setStyle("-fx-text-fill: #94a3b8; -fx-font-size: 11px;");

        filterBar.getChildren().addAll(new Label("Filter:"), connSearchField, clearConnSearch, hint);

        filteredConnections = new FilteredList<>(connectionList, c -> true);
        connectionTable = new TableView<>(filteredConnections);
        connectionTable.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);

        TableColumn<ConversationFlow, String> colProto = new TableColumn<>("Protocol");
        colProto.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getApplicationProtocol().getDisplayName()));
        colProto.setPrefWidth(80);

        TableColumn<ConversationFlow, String> colEpA = new TableColumn<>("Endpoint A");
        colEpA.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getEndpointA()));
        colEpA.setPrefWidth(160);

        TableColumn<ConversationFlow, String> colEpB = new TableColumn<>("Endpoint B");
        colEpB.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getEndpointB()));
        colEpB.setPrefWidth(160);

        TableColumn<ConversationFlow, String> colPkts = new TableColumn<>("Packets (A→B / B→A)");
        colPkts.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getPacketsAtoB() + " / " + d.getValue().getPacketsBtoA()));
        colPkts.setPrefWidth(140);

        TableColumn<ConversationFlow, String> colBytes = new TableColumn<>("Bytes (A→B / B→A)");
        colBytes.setCellValueFactory(d -> new SimpleStringProperty(formatBytes(d.getValue().getBytesAtoB()) + " / " + formatBytes(d.getValue().getBytesBtoA())));
        colBytes.setPrefWidth(150);

        TableColumn<ConversationFlow, String> colState = new TableColumn<>("State");
        colState.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getState()));
        colState.setPrefWidth(90);

        TableColumn<ConversationFlow, String> colDuration = new TableColumn<>("Duration");
        colDuration.setCellValueFactory(d -> new SimpleStringProperty(String.format("%.2f s", d.getValue().getDurationMillis() / 1000.0)));
        colDuration.setPrefWidth(80);

        TableColumn<ConversationFlow, String> colAlerts = new TableColumn<>("Alerts");
        colAlerts.setCellValueFactory(d -> new SimpleStringProperty(String.valueOf(d.getValue().getAlertCount())));
        colAlerts.setPrefWidth(60);

        connectionTable.getColumns().addAll(colProto, colEpA, colEpB, colPkts, colBytes, colState, colDuration, colAlerts);
        VBox.setVgrow(connectionTable, Priority.ALWAYS);

        // Double-click row: filter conversation in packet table
        connectionTable.setRowFactory(tv -> {
            TableRow<ConversationFlow> row = new TableRow<>();
            row.setOnMouseClicked(event -> {
                if (event.getClickCount() == 2 && !row.isEmpty()) {
                    filterConversationInPacketTable(row.getItem());
                }
            });
            return row;
        });

        // Context Menu
        ContextMenu ctx = new ContextMenu();
        MenuItem followStream = new MenuItem("Follow TCP Stream");
        followStream.setOnAction(e -> {
            ConversationFlow sel = connectionTable.getSelectionModel().getSelectedItem();
            if (sel != null && captureService.getStreamReassembler() != null) {
                StreamReassembler.ConversationStream stream = captureService.getStreamReassembler()
                        .getStream(sel.getIpA(), sel.getPortA(), sel.getIpB(), sel.getPortB());
                FollowStreamDialog.show(stage, stream);
            }
        });
        MenuItem filterFlow = new MenuItem("Filter Packets for Conversation");
        filterFlow.setOnAction(e -> {
            ConversationFlow sel = connectionTable.getSelectionModel().getSelectedItem();
            if (sel != null) {
                filterConversationInPacketTable(sel);
            }
        });
        ctx.getItems().addAll(followStream, filterFlow);
        ctx.setOnShowing(e -> {
            ConversationFlow sel = connectionTable.getSelectionModel().getSelectedItem();
            boolean hasReassembler = captureService != null && captureService.getStreamReassembler() != null;
            StreamReassembler.ConversationStream stream = (hasReassembler && sel != null)
                    ? captureService.getStreamReassembler().getStream(sel.getIpA(), sel.getPortA(), sel.getIpB(), sel.getPortB())
                    : null;
            boolean hasStreamContent = stream != null && stream.getTotalBytes() > 0;
            followStream.setDisable(!hasStreamContent);
        });
        connectionTable.setContextMenu(ctx);

        connSearchField.textProperty().addListener((obs, oldVal, newVal) -> {
            if (newVal == null || newVal.isBlank()) {
                filteredConnections.setPredicate(c -> true);
            } else {
                String lower = newVal.trim().toLowerCase();
                filteredConnections.setPredicate(c ->
                        c.getEndpointA().toLowerCase().contains(lower) ||
                        c.getEndpointB().toLowerCase().contains(lower) ||
                        c.getApplicationProtocol().getDisplayName().toLowerCase().contains(lower) ||
                        c.getState().toLowerCase().contains(lower));
            }
        });

        box.getChildren().addAll(filterBar, connectionTable);
        return box;
    }

    private VBox createHostsTab() {
        VBox box = new VBox(8);
        box.setPadding(new Insets(8));

        HBox filterBar = new HBox(8);
        filterBar.setAlignment(Pos.CENTER_LEFT);
        filterBar.setPadding(new Insets(4, 8, 4, 8));
        filterBar.setStyle("-fx-background-color: #1e293b; -fx-background-radius: 4px;");

        hostSearchField = new TextField();
        hostSearchField.setPromptText("Search IP, MAC, DNS name, or port...");
        HBox.setHgrow(hostSearchField, Priority.ALWAYS);

        Button clearHostSearch = new Button("✕");
        clearHostSearch.setOnAction(e -> hostSearchField.clear());

        Label hint = new Label("Double-click a host to filter packets | Scope: Local vs Remote");
        hint.setStyle("-fx-text-fill: #94a3b8; -fx-font-size: 11px;");

        filterBar.getChildren().addAll(new Label("Filter:"), hostSearchField, clearHostSearch, hint);

        filteredHosts = new FilteredList<>(hostList, h -> true);
        hostTable = new TableView<>(filteredHosts);
        hostTable.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);

        TableColumn<HostProfile, String> colIp = new TableColumn<>("IP Address");
        colIp.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getIpAddress()));
        colIp.setPrefWidth(130);

        TableColumn<HostProfile, String> colScope = new TableColumn<>("Scope");
        colScope.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().isLocal() ? "Local" : "Remote"));
        colScope.setPrefWidth(70);
        colScope.setCellFactory(col -> new TableCell<HostProfile, String>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setGraphic(null);
                } else {
                    Label l = new Label(item);
                    l.setStyle("-fx-font-weight: bold; -fx-padding: 2 6; -fx-background-radius: 3; -fx-text-fill: white; " +
                            (item.equalsIgnoreCase("Local") ? "-fx-background-color: #059669;" : "-fx-background-color: #2563eb;"));
                    setGraphic(l);
                    setText(null);
                }
            }
        });

        TableColumn<HostProfile, String> colDns = new TableColumn<>("Observed DNS Names");
        colDns.setCellValueFactory(d -> new SimpleStringProperty(String.join(", ", d.getValue().getDnsNames())));
        colDns.setPrefWidth(170);

        TableColumn<HostProfile, String> colMac = new TableColumn<>("Observed MACs");
        colMac.setCellValueFactory(d -> new SimpleStringProperty(String.join(", ", d.getValue().getMacAddresses())));
        colMac.setPrefWidth(140);

        TableColumn<HostProfile, String> colPorts = new TableColumn<>("Contacted Ports");
        colPorts.setCellValueFactory(d -> new SimpleStringProperty(
                d.getValue().getContactedPorts().size() <= 8
                        ? d.getValue().getContactedPorts().toString()
                        : d.getValue().getContactedPorts().size() + " ports"));
        colPorts.setPrefWidth(130);

        TableColumn<HostProfile, String> colSent = new TableColumn<>("Sent Bytes");
        colSent.setCellValueFactory(d -> new SimpleStringProperty(formatBytes(d.getValue().getSentBytes())));
        colSent.setPrefWidth(90);

        TableColumn<HostProfile, String> colRecv = new TableColumn<>("Recv Bytes");
        colRecv.setCellValueFactory(d -> new SimpleStringProperty(formatBytes(d.getValue().getRecvBytes())));
        colRecv.setPrefWidth(90);

        TableColumn<HostProfile, String> colPeers = new TableColumn<>("Distinct Peers");
        colPeers.setCellValueFactory(d -> new SimpleStringProperty(String.valueOf(d.getValue().getPeerIps().size())));
        colPeers.setPrefWidth(90);

        hostTable.getColumns().addAll(colIp, colScope, colDns, colMac, colPorts, colSent, colRecv, colPeers);
        VBox.setVgrow(hostTable, Priority.ALWAYS);

        // Double click: filter packet table by host IP
        hostTable.setRowFactory(tv -> {
            TableRow<HostProfile> row = new TableRow<>();
            row.setOnMouseClicked(event -> {
                if (event.getClickCount() == 2 && !row.isEmpty()) {
                    HostProfile hp = row.getItem();
                    structuredFilterField.setText("ip.addr == " + hp.getIpAddress());
                    applyStructuredFilter();
                    if (root.getCenter() instanceof TabPane tp) {
                        tp.getSelectionModel().select(0);
                    }
                }
            });
            return row;
        });

        hostSearchField.textProperty().addListener((obs, oldVal, newVal) -> {
            if (newVal == null || newVal.isBlank()) {
                filteredHosts.setPredicate(h -> true);
            } else {
                String lower = newVal.trim().toLowerCase();
                filteredHosts.setPredicate(h ->
                        h.getIpAddress().toLowerCase().contains(lower) ||
                        h.getDnsNames().stream().anyMatch(n -> n.toLowerCase().contains(lower)) ||
                        h.getMacAddresses().stream().anyMatch(m -> m.toLowerCase().contains(lower)));
            }
        });

        box.getChildren().addAll(filterBar, hostTable);
        return box;
    }

    private VBox createDnsTab() {
        VBox box = new VBox(8);
        box.setPadding(new Insets(8));

        HBox filterBar = new HBox(8);
        filterBar.setAlignment(Pos.CENTER_LEFT);
        filterBar.setPadding(new Insets(4, 8, 4, 8));
        filterBar.setStyle("-fx-background-color: #1e293b; -fx-background-radius: 4px;");

        dnsSearchField = new TextField();
        dnsSearchField.setPromptText("Search query name, client IP, RCODE, or answer IP...");
        HBox.setHgrow(dnsSearchField, Priority.ALWAYS);

        Button clearDnsSearch = new Button("✕");
        clearDnsSearch.setOnAction(e -> dnsSearchField.clear());

        Label hint = new Label("Double-click a transaction to filter domain in packets");
        hint.setStyle("-fx-text-fill: #94a3b8; -fx-font-size: 11px;");

        filterBar.getChildren().addAll(new Label("Filter:"), dnsSearchField, clearDnsSearch, hint);

        filteredDns = new FilteredList<>(dnsList, d -> true);
        dnsTable = new TableView<>(filteredDns);
        dnsTable.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);

        TableColumn<DnsTransaction, String> colId = new TableColumn<>("Tx ID");
        colId.setCellValueFactory(d -> new SimpleStringProperty(String.format("0x%04X", d.getValue().getTransactionId())));
        colId.setPrefWidth(70);

        TableColumn<DnsTransaction, String> colQuery = new TableColumn<>("Query Name");
        colQuery.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getQueryName()));
        colQuery.setPrefWidth(220);

        TableColumn<DnsTransaction, String> colType = new TableColumn<>("Type");
        colType.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getQueryType()));
        colType.setPrefWidth(60);

        TableColumn<DnsTransaction, String> colRcode = new TableColumn<>("RCODE");
        colRcode.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getRcode()));
        colRcode.setPrefWidth(90);
        colRcode.setCellFactory(col -> new TableCell<DnsTransaction, String>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setGraphic(null);
                } else {
                    Label l = new Label(item);
                    boolean isError = "NXDOMAIN".equalsIgnoreCase(item) || "SERVFAIL".equalsIgnoreCase(item);
                    boolean isOk = "NOERROR".equalsIgnoreCase(item);
                    boolean isUnanswered = "UNANSWERED".equalsIgnoreCase(item);
                    String bg = isError ? "-fx-background-color: #dc2626;" :
                            (isOk ? "-fx-background-color: #059669;" :
                            (isUnanswered ? "-fx-background-color: #d97706;" : "-fx-background-color: #64748b;"));
                    l.setStyle("-fx-font-weight: bold; -fx-padding: 2 6; -fx-background-radius: 3; -fx-text-fill: white; " + bg);
                    setGraphic(l);
                    setText(null);
                }
            }
        });

        TableColumn<DnsTransaction, String> colClient = new TableColumn<>("Client (Src)");
        colClient.setCellValueFactory(d -> new SimpleStringProperty(
                d.getValue().getClientPort() > 0 ?
                        d.getValue().getClientIp() + ":" + d.getValue().getClientPort() :
                        d.getValue().getClientIp()));
        colClient.setPrefWidth(140);

        TableColumn<DnsTransaction, String> colServer = new TableColumn<>("Server (Dst)");
        colServer.setCellValueFactory(d -> new SimpleStringProperty(
                d.getValue().getServerPort() > 0 ?
                        d.getValue().getServerIp() + ":" + d.getValue().getServerPort() :
                        d.getValue().getServerIp()));
        colServer.setPrefWidth(140);

        TableColumn<DnsTransaction, String> colLatency = new TableColumn<>("Latency");
        colLatency.setCellValueFactory(d -> new SimpleStringProperty(
                d.getValue().getLatencyMs() != null ? d.getValue().getLatencyMs() + " ms" :
                        (d.getValue().isUnanswered() ? "Timeout" : "Pending")));
        colLatency.setPrefWidth(80);

        TableColumn<DnsTransaction, String> colAnswers = new TableColumn<>("Resolved Answers");
        colAnswers.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getAnswersSummary()));
        colAnswers.setPrefWidth(220);

        dnsTable.getColumns().addAll(colId, colQuery, colType, colRcode, colClient, colServer, colLatency, colAnswers);
        VBox.setVgrow(dnsTable, Priority.ALWAYS);

        // Double-click row: filter query in packet table
        dnsTable.setRowFactory(tv -> {
            TableRow<DnsTransaction> row = new TableRow<>();
            row.setOnMouseClicked(event -> {
                if (event.getClickCount() == 2 && !row.isEmpty()) {
                    DnsTransaction tx = row.getItem();
                    structuredFilterField.setText("dns.query contains \"" + tx.getQueryName() + "\"");
                    applyStructuredFilter();
                    if (root.getCenter() instanceof TabPane tp) {
                        tp.getSelectionModel().select(0);
                    }
                }
            });
            return row;
        });

        dnsSearchField.textProperty().addListener((obs, oldVal, newVal) -> {
            if (newVal == null || newVal.isBlank()) {
                filteredDns.setPredicate(d -> true);
            } else {
                String lower = newVal.trim().toLowerCase();
                filteredDns.setPredicate(d ->
                        d.getQueryName().toLowerCase().contains(lower) ||
                        d.getClientIp().toLowerCase().contains(lower) ||
                        d.getRcode().toLowerCase().contains(lower) ||
                        d.getAnswers().stream().anyMatch(a -> a.toLowerCase().contains(lower)));
            }
        });

        box.getChildren().addAll(filterBar, dnsTable);
        return box;
    }

    private ScrollPane createDashboardTab() {
        VBox box = new VBox(16);
        box.setPadding(new Insets(16));
        box.setStyle("-fx-background-color: #0f172a;");

        // Key Summary Metric Cards
        HBox cards = new HBox(12);
        cards.setAlignment(Pos.CENTER);

        dashTotalPackets = createCard("TOTAL PACKETS", "0", cards);
        dashTotalBytes = createCard("TOTAL VOLUME", "0 B", cards);
        dashLocalVolume = createCard("LOCAL VOLUME", "0 B", cards);
        dashRemoteVolume = createCard("REMOTE VOLUME", "0 B", cards);
        dashDnsFailures = createCard("DNS FAILURES", "0", cards);
        dashTotalAlerts = createCard("SECURITY ALERTS", "0", cards);
        dashDrops = createCard("DROPPED PACKETS", "0 (0 native / 0 app)", cards);

        // Charts
        HBox chartsBox = new HBox(16);
        chartsBox.setPrefHeight(340);

        // 1. Protocol Pie Chart
        protoPieChart = new PieChart();
        protoPieChart.setTitle("Protocol Breakdown");
        protoPieChart.setLegendVisible(true);
        HBox.setHgrow(protoPieChart, Priority.ALWAYS);

        // 2. Packets Per Second Chart
        NumberAxis xAxis = new NumberAxis();
        xAxis.setLabel("Time (s)");
        xAxis.setAutoRanging(true);
        NumberAxis yAxis = new NumberAxis();
        yAxis.setLabel("Pkts / Sec");
        ppsLineChart = new LineChart<>(xAxis, yAxis);
        ppsLineChart.setTitle("Real-Time Traffic Rate");
        ppsLineChart.setAnimated(false);
        ppsSeries = new XYChart.Series<>();
        ppsSeries.setName("Packets / s");
        ppsLineChart.getData().add(ppsSeries);
        HBox.setHgrow(ppsLineChart, Priority.ALWAYS);

        // 3. Top Talkers Bar Chart
        CategoryAxis catAxis = new CategoryAxis();
        catAxis.setLabel("Host / Endpoint");
        NumberAxis numAxis = new NumberAxis();
        numAxis.setLabel("Bytes Transmitted");
        talkersBarChart = new BarChart<>(catAxis, numAxis);
        talkersBarChart.setTitle("Top 10 Talkers");
        talkersBarChart.setAnimated(false);
        talkersBarChart.setLegendVisible(false);
        HBox.setHgrow(talkersBarChart, Priority.ALWAYS);

        chartsBox.getChildren().addAll(protoPieChart, ppsLineChart, talkersBarChart);

        box.getChildren().addAll(cards, chartsBox);
        ScrollPane sp = new ScrollPane(box);
        sp.setFitToWidth(true);
        return sp;
    }

    private Label createCard(String title, String initialVal, HBox parent) {
        VBox card = new VBox(4);
        card.getStyleClass().add("metric-card");
        card.setPrefWidth(220);

        Label titleLbl = new Label(title);
        titleLbl.getStyleClass().add("metric-title");

        Label valLbl = new Label(initialVal);
        valLbl.getStyleClass().add("metric-val");

        card.getChildren().addAll(titleLbl, valLbl);
        parent.getChildren().add(card);
        return valLbl;
    }

    private VBox createAlertsTab() {
        VBox box = new VBox(8);
        box.setPadding(new Insets(8));

        HBox filterBar = new HBox(10);
        filterBar.setAlignment(Pos.CENTER_LEFT);
        filterBar.setPadding(new Insets(4, 8, 4, 8));
        filterBar.setStyle("-fx-background-color: #1e293b; -fx-background-radius: 4px;");

        alertViewModeCombo = new ComboBox<>();
        alertViewModeCombo.getItems().addAll("Incidents (Grouped)", "All Alerts (Flat)");
        alertViewModeCombo.setValue("Incidents (Grouped)");

        alertSeverityCombo = new ComboBox<>();
        alertSeverityCombo.getItems().addAll("ALL Severities", "HIGH", "MEDIUM", "LOW");
        alertSeverityCombo.setValue("ALL Severities");

        Label hint = new Label("Double-click an incident or timeline row to navigate to its associated packet.");
        hint.setStyle("-fx-text-fill: #94a3b8; -fx-font-size: 11px;");

        filterBar.getChildren().addAll(
                new Label("View:"), alertViewModeCombo,
                new Label("Severity:"), alertSeverityCombo,
                hint
        );

        // --- Flat Alerts Table ---
        filteredAlerts = new FilteredList<>(alertList, a -> true);
        alertsTable = new TableView<>(filteredAlerts);
        alertsTable.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);

        TableColumn<Alert, String> colTime = new TableColumn<>("Time");
        colTime.setCellValueFactory(d -> new SimpleStringProperty(TIME_FMT.format(d.getValue().getTimestamp())));
        colTime.setPrefWidth(90);

        TableColumn<Alert, String> colSev = new TableColumn<>("Severity");
        colSev.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getSeverity().getLabel()));
        colSev.setPrefWidth(80);
        colSev.setCellFactory(col -> new TableCell<Alert, String>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setGraphic(null);
                } else {
                    Label l = new Label(item);
                    l.setStyle("-fx-font-weight: bold; -fx-padding: 2 6; -fx-background-radius: 3; -fx-text-fill: white; " +
                            (item.equalsIgnoreCase("High") ? "-fx-background-color: #dc2626;" :
                             item.equalsIgnoreCase("Medium") ? "-fx-background-color: #d97706;" : "-fx-background-color: #2563eb;"));
                    setGraphic(l);
                    setText(null);
                }
            }
        });

        TableColumn<Alert, String> colDet = new TableColumn<>("Detector");
        colDet.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getDetectorId()));
        colDet.setPrefWidth(120);

        TableColumn<Alert, String> colTitle = new TableColumn<>("Title");
        colTitle.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getTitle()));
        colTitle.setPrefWidth(200);

        TableColumn<Alert, String> colDesc = new TableColumn<>("Description");
        colDesc.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getSafeDescription()));
        colDesc.setPrefWidth(260);

        TableColumn<Alert, String> colRemediation = new TableColumn<>("Remediation");
        colRemediation.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getRemediation()));
        colRemediation.setPrefWidth(220);

        TableColumn<Alert, String> colPkt = new TableColumn<>("Packet #");
        colPkt.setCellValueFactory(d -> new SimpleStringProperty(String.valueOf(d.getValue().getRelatedPacketId())));
        colPkt.setPrefWidth(70);

        TableColumn<Alert, String> colReview = new TableColumn<>("Review State");
        colReview.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getReviewStatus().getDisplay()));
        colReview.setPrefWidth(110);
        colReview.setCellFactory(col -> new TableCell<Alert, String>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setGraphic(null);
                } else {
                    Label l = new Label(item);
                    String color = switch (item.toLowerCase()) {
                        case "acknowledged" -> "#f59e0b";
                        case "reviewed" -> "#10b981";
                        case "false positive" -> "#6b7280";
                        default -> "#ef4444";
                    };
                    l.setStyle("-fx-font-weight: bold; -fx-padding: 2 6; -fx-background-radius: 3; -fx-text-fill: white; -fx-background-color: " + color + ";");
                    setGraphic(l);
                    setText(null);
                }
            }
        });

        TableColumn<Alert, String> colAnalystNotes = new TableColumn<>("Analyst Notes");
        colAnalystNotes.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getAnalystNotes()));
        colAnalystNotes.setPrefWidth(160);

        alertsTable.getColumns().addAll(colTime, colSev, colReview, colDet, colTitle, colDesc, colRemediation, colPkt, colAnalystNotes);
        VBox.setVgrow(alertsTable, Priority.ALWAYS);

        // Alert Triage Context Menu
        ContextMenu alertCtx = new ContextMenu();
        MenuItem ackItem = new MenuItem("Mark as Acknowledged");
        ackItem.setOnAction(e -> {
            Alert sel = alertsTable.getSelectionModel().getSelectedItem();
            if (sel != null) updateAlertReview(sel, AlertReview.Status.ACKNOWLEDGED, sel.getAnalystNotes());
        });
        MenuItem reviewedItem = new MenuItem("Mark as Reviewed");
        reviewedItem.setOnAction(e -> {
            Alert sel = alertsTable.getSelectionModel().getSelectedItem();
            if (sel != null) updateAlertReview(sel, AlertReview.Status.REVIEWED, sel.getAnalystNotes());
        });
        MenuItem fpItem = new MenuItem("Mark as False Positive");
        fpItem.setOnAction(e -> {
            Alert sel = alertsTable.getSelectionModel().getSelectedItem();
            if (sel != null) updateAlertReview(sel, AlertReview.Status.FALSE_POSITIVE, sel.getAnalystNotes());
        });
        MenuItem editNotesItem = new MenuItem("Add / Edit Analyst Notes...");
        editNotesItem.setOnAction(e -> {
            Alert sel = alertsTable.getSelectionModel().getSelectedItem();
            if (sel != null) {
                TextInputDialog dlg = new TextInputDialog(sel.getAnalystNotes());
                dlg.setTitle("Alert Analyst Notes");
                dlg.setHeaderText("Enter investigation notes for Alert: " + sel.getTitle());
                dlg.setContentText("Notes:");
                dlg.showAndWait().ifPresent(notes -> updateAlertReview(sel, sel.getReviewStatus(), notes));
            }
        });
        alertCtx.getItems().addAll(ackItem, reviewedItem, fpItem, new SeparatorMenuItem(), editNotesItem);
        alertsTable.setContextMenu(alertCtx);

        // --- Incident Groups Table ---
        filteredIncidents = new FilteredList<>(incidentList, g -> true);
        incidentTable = new TableView<>(filteredIncidents);
        incidentTable.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);

        TableColumn<AlertAggregator.IncidentGroup, String> colIncSev = new TableColumn<>("Severity");
        colIncSev.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getSeverity().getLabel()));
        colIncSev.setPrefWidth(75);
        colIncSev.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setGraphic(null);
                } else {
                    Label l = new Label(item);
                    l.setStyle("-fx-font-weight: bold; -fx-padding: 2 6; -fx-background-radius: 3; -fx-text-fill: white; " +
                            (item.equalsIgnoreCase("High") ? "-fx-background-color: #dc2626;" :
                             item.equalsIgnoreCase("Medium") ? "-fx-background-color: #d97706;" : "-fx-background-color: #2563eb;"));
                    setGraphic(l);
                    setText(null);
                }
            }
        });

        TableColumn<AlertAggregator.IncidentGroup, String> colIncReview = new TableColumn<>("Status");
        colIncReview.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getReviewStatus().getDisplay()));
        colIncReview.setPrefWidth(95);
        colIncReview.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setGraphic(null);
                } else {
                    Label l = new Label(item);
                    String color = switch (item.toLowerCase()) {
                        case "acknowledged" -> "#f59e0b";
                        case "reviewed" -> "#10b981";
                        case "false positive" -> "#6b7280";
                        default -> "#ef4444";
                    };
                    l.setStyle("-fx-font-weight: bold; -fx-padding: 2 6; -fx-background-radius: 3; -fx-text-fill: white; -fx-background-color: " + color + ";");
                    setGraphic(l);
                    setText(null);
                }
            }
        });

        TableColumn<AlertAggregator.IncidentGroup, String> colIncId = new TableColumn<>("Incident ID");
        colIncId.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getGroupId()));
        colIncId.setPrefWidth(85);

        TableColumn<AlertAggregator.IncidentGroup, String> colIncTitle = new TableColumn<>("Title");
        colIncTitle.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getTitle()));
        colIncTitle.setPrefWidth(160);

        TableColumn<AlertAggregator.IncidentGroup, String> colIncKey = new TableColumn<>("Grouping Key");
        colIncKey.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getGroupingKey()));
        colIncKey.setPrefWidth(140);

        TableColumn<AlertAggregator.IncidentGroup, String> colIncEndpoints = new TableColumn<>("Affected Endpoints");
        colIncEndpoints.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getAffectedEndpointsSummary()));
        colIncEndpoints.setPrefWidth(130);

        TableColumn<AlertAggregator.IncidentGroup, String> colIncCount = new TableColumn<>("Alerts");
        colIncCount.setCellValueFactory(d -> new SimpleStringProperty(String.valueOf(d.getValue().getAlertCount())));
        colIncCount.setPrefWidth(55);

        TableColumn<AlertAggregator.IncidentGroup, String> colIncFirst = new TableColumn<>("First Seen");
        colIncFirst.setCellValueFactory(d -> new SimpleStringProperty(TIME_FMT.format(d.getValue().getFirstSeen())));
        colIncFirst.setPrefWidth(80);

        TableColumn<AlertAggregator.IncidentGroup, String> colIncLast = new TableColumn<>("Last Seen");
        colIncLast.setCellValueFactory(d -> new SimpleStringProperty(TIME_FMT.format(d.getValue().getLastSeen())));
        colIncLast.setPrefWidth(80);

        TableColumn<AlertAggregator.IncidentGroup, String> colIncDur = new TableColumn<>("Duration");
        colIncDur.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getDurationSeconds() + " s"));
        colIncDur.setPrefWidth(65);

        TableColumn<AlertAggregator.IncidentGroup, String> colIncNotes = new TableColumn<>("Notes");
        colIncNotes.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getAnalystNotes()));
        colIncNotes.setPrefWidth(120);

        incidentTable.getColumns().addAll(colIncSev, colIncReview, colIncId, colIncTitle, colIncKey, colIncEndpoints, colIncCount, colIncFirst, colIncLast, colIncDur, colIncNotes);
        VBox.setVgrow(incidentTable, Priority.ALWAYS);

        // Timeline Table
        timelineTable = new TableView<>(timelineList);
        timelineTable.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);

        TableColumn<AlertAggregator.TimelineEvent, String> colTlTime = new TableColumn<>("Time");
        colTlTime.setCellValueFactory(d -> new SimpleStringProperty(TIME_FMT.format(d.getValue().getTimestamp())));
        colTlTime.setPrefWidth(85);

        TableColumn<AlertAggregator.TimelineEvent, String> colTlPkt = new TableColumn<>("Packet #");
        colTlPkt.setCellValueFactory(d -> new SimpleStringProperty(String.valueOf(d.getValue().getPacketId())));
        colTlPkt.setPrefWidth(65);

        TableColumn<AlertAggregator.TimelineEvent, String> colTlSev = new TableColumn<>("Severity");
        colTlSev.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getSeverity().getLabel()));
        colTlSev.setPrefWidth(70);

        TableColumn<AlertAggregator.TimelineEvent, String> colTlDesc = new TableColumn<>("Evidence / Description");
        colTlDesc.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getDescription()));
        colTlDesc.setPrefWidth(350);

        timelineTable.getColumns().addAll(colTlTime, colTlPkt, colTlSev, colTlDesc);
        timelineTable.setPrefHeight(150);

        timelineTable.setRowFactory(tv -> {
            TableRow<AlertAggregator.TimelineEvent> row = new TableRow<>();
            row.setOnMouseClicked(event -> {
                if (event.getClickCount() == 2 && !row.isEmpty()) {
                    jumpToPacket(row.getItem().getPacketId());
                }
            });
            return row;
        });

        // Incident Detail Header & Triage Controls
        Label incidentDetailLabel = new Label("Select an incident to view investigation timeline and evidence summary.");
        incidentDetailLabel.setStyle("-fx-text-fill: #cbd5e1; -fx-font-weight: bold;");

        Button btnAck = new Button("Acknowledge");
        btnAck.setOnAction(e -> {
            AlertAggregator.IncidentGroup sel = incidentTable.getSelectionModel().getSelectedItem();
            if (sel != null) updateIncidentReview(sel, AlertReview.Status.ACKNOWLEDGED, sel.getAnalystNotes());
        });
        Button btnRev = new Button("Mark Reviewed");
        btnRev.setOnAction(e -> {
            AlertAggregator.IncidentGroup sel = incidentTable.getSelectionModel().getSelectedItem();
            if (sel != null) updateIncidentReview(sel, AlertReview.Status.REVIEWED, sel.getAnalystNotes());
        });
        Button btnFp = new Button("False Positive");
        btnFp.setOnAction(e -> {
            AlertAggregator.IncidentGroup sel = incidentTable.getSelectionModel().getSelectedItem();
            if (sel != null) updateIncidentReview(sel, AlertReview.Status.FALSE_POSITIVE, sel.getAnalystNotes());
        });
        Button btnNote = new Button("Edit Notes");
        btnNote.setOnAction(e -> {
            AlertAggregator.IncidentGroup sel = incidentTable.getSelectionModel().getSelectedItem();
            if (sel != null) {
                TextInputDialog dlg = new TextInputDialog(sel.getAnalystNotes());
                dlg.setTitle("Incident Analyst Notes");
                dlg.setHeaderText("Enter investigation notes for Incident: " + sel.getGroupId());
                dlg.setContentText("Notes:");
                dlg.showAndWait().ifPresent(notes -> updateIncidentReview(sel, sel.getReviewStatus(), notes));
            }
        });

        HBox triageBar = new HBox(8, incidentDetailLabel, new Region(), btnAck, btnRev, btnFp, btnNote);
        triageBar.setAlignment(Pos.CENTER_LEFT);
        HBox.setHgrow(triageBar.getChildren().get(1), Priority.ALWAYS);
        triageBar.setPadding(new Insets(4, 6, 4, 6));
        triageBar.setStyle("-fx-background-color: #1e293b; -fx-background-radius: 4;");

        VBox detailBox = new VBox(6, triageBar, timelineTable);
        VBox.setVgrow(detailBox, Priority.SOMETIMES);

        SplitPane incidentSplitPane = new SplitPane(incidentTable, detailBox);
        incidentSplitPane.setOrientation(Orientation.VERTICAL);
        incidentSplitPane.setDividerPositions(0.65);
        VBox.setVgrow(incidentSplitPane, Priority.ALWAYS);

        incidentTable.getSelectionModel().selectedItemProperty().addListener((obs, oldVal, newVal) -> {
            if (newVal != null) {
                incidentDetailLabel.setText(String.format("[%s] %s | Key: %s | Evidence: %s",
                        newVal.getGroupId(), newVal.getTitle(), newVal.getGroupingKey(), newVal.getEvidenceSummaryText()));
                timelineList.setAll(newVal.getTimeline());
            } else {
                incidentDetailLabel.setText("Select an incident to view investigation timeline and evidence summary.");
                timelineList.clear();
            }
        });

        incidentTable.setRowFactory(tv -> {
            TableRow<AlertAggregator.IncidentGroup> row = new TableRow<>();
            row.setOnMouseClicked(event -> {
                if (event.getClickCount() == 2 && !row.isEmpty()) {
                    List<Alert> memberAlerts = row.getItem().getAlerts();
                    if (!memberAlerts.isEmpty()) {
                        jumpToPacket(memberAlerts.get(0).getRelatedPacketId());
                    }
                }
            });
            return row;
        });

        ContextMenu incCtx = new ContextMenu();
        MenuItem incAck = new MenuItem("Mark Incident as Acknowledged");
        incAck.setOnAction(e -> {
            AlertAggregator.IncidentGroup sel = incidentTable.getSelectionModel().getSelectedItem();
            if (sel != null) updateIncidentReview(sel, AlertReview.Status.ACKNOWLEDGED, sel.getAnalystNotes());
        });
        MenuItem incRev = new MenuItem("Mark Incident as Reviewed");
        incRev.setOnAction(e -> {
            AlertAggregator.IncidentGroup sel = incidentTable.getSelectionModel().getSelectedItem();
            if (sel != null) updateIncidentReview(sel, AlertReview.Status.REVIEWED, sel.getAnalystNotes());
        });
        MenuItem incFp = new MenuItem("Mark Incident as False Positive");
        incFp.setOnAction(e -> {
            AlertAggregator.IncidentGroup sel = incidentTable.getSelectionModel().getSelectedItem();
            if (sel != null) updateIncidentReview(sel, AlertReview.Status.FALSE_POSITIVE, sel.getAnalystNotes());
        });
        MenuItem incNotes = new MenuItem("Add / Edit Incident Notes...");
        incNotes.setOnAction(e -> {
            AlertAggregator.IncidentGroup sel = incidentTable.getSelectionModel().getSelectedItem();
            if (sel != null) {
                TextInputDialog dlg = new TextInputDialog(sel.getAnalystNotes());
                dlg.setTitle("Incident Analyst Notes");
                dlg.setHeaderText("Enter investigation notes for Incident: " + sel.getGroupId());
                dlg.setContentText("Notes:");
                dlg.showAndWait().ifPresent(notes -> updateIncidentReview(sel, sel.getReviewStatus(), notes));
            }
        });
        incCtx.getItems().addAll(incAck, incRev, incFp, new SeparatorMenuItem(), incNotes);
        incidentTable.setContextMenu(incCtx);

        // View Mode Switcher
        StackPane contentStack = new StackPane(incidentSplitPane, alertsTable);
        VBox.setVgrow(contentStack, Priority.ALWAYS);
        alertsTable.setVisible(false);
        alertsTable.setManaged(false);

        alertViewModeCombo.valueProperty().addListener((obs, oldVal, newVal) -> {
            boolean showIncidents = "Incidents (Grouped)".equalsIgnoreCase(newVal);
            incidentSplitPane.setVisible(showIncidents);
            incidentSplitPane.setManaged(showIncidents);
            alertsTable.setVisible(!showIncidents);
            alertsTable.setManaged(!showIncidents);
        });

        alertSeverityCombo.valueProperty().addListener((obs, oldVal, newVal) -> {
            if (newVal == null || "ALL Severities".equalsIgnoreCase(newVal)) {
                filteredAlerts.setPredicate(a -> true);
                filteredIncidents.setPredicate(g -> true);
            } else {
                filteredAlerts.setPredicate(a -> a.getSeverity().name().equalsIgnoreCase(newVal));
                filteredIncidents.setPredicate(g -> g.getSeverity().name().equalsIgnoreCase(newVal));
            }
        });

        box.getChildren().addAll(filterBar, contentStack);
        return box;
    }

    private VBox createHistoryTab() {
        VBox box = new VBox(10);
        box.setPadding(new Insets(12));

        HBox topBar = new HBox(12);
        topBar.setAlignment(Pos.CENTER_LEFT);

        Button reloadSessionsBtn = new Button("Refresh Sessions");
        reloadSessionsBtn.setOnAction(e -> loadSessions());

        Button openSessionBtn = new Button("View Session Metadata & Alerts");
        openSessionBtn.getStyleClass().add("button-primary");
        openSessionBtn.setOnAction(e -> openSelectedSession());

        Label notice = new Label("SQLite metadata storage saves session details and alerts. Payload bytes are never stored.");
        notice.setStyle("-fx-text-fill: #94a3b8; -fx-font-size: 11px;");

        topBar.getChildren().addAll(reloadSessionsBtn, openSessionBtn, notice);

        sessionTable = new TableView<>(sessionList);
        sessionTable.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);

        TableColumn<Session, String> colId = new TableColumn<>("Session ID");
        colId.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getId().substring(0, Math.min(8, d.getValue().getId().length()))));

        TableColumn<Session, String> colName = new TableColumn<>("Name");
        colName.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getName()));
        colName.setPrefWidth(220);

        TableColumn<Session, String> colSource = new TableColumn<>("Source");
        colSource.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getSourceType().getDisplay()));

        TableColumn<Session, String> colStart = new TableColumn<>("Start Time");
        colStart.setCellValueFactory(d -> new SimpleStringProperty(d.getValue().getStartTime().toString()));

        TableColumn<Session, String> colPkts = new TableColumn<>("Packets");
        colPkts.setCellValueFactory(d -> new SimpleStringProperty(String.valueOf(d.getValue().getPacketCount())));

        TableColumn<Session, String> colAlerts = new TableColumn<>("Alerts");
        colAlerts.setCellValueFactory(d -> new SimpleStringProperty(String.valueOf(d.getValue().getAlertCount())));

        sessionTable.getColumns().addAll(colId, colName, colSource, colStart, colPkts, colAlerts);
        VBox.setVgrow(sessionTable, Priority.ALWAYS);

        box.getChildren().addAll(topBar, sessionTable);
        return box;
    }

    private HBox createStatusBar() {
        HBox bar = new HBox(20);
        bar.getStyleClass().add("status-bar");
        bar.setAlignment(Pos.CENTER_LEFT);

        stateLabel = new Label("Status: IDLE");
        stateLabel.setStyle("-fx-font-weight: bold; -fx-text-fill: #38bdf8;");

        packetCountLabel = new Label("Packets: 0");
        byteCountLabel = new Label("Volume: 0 B");
        alertCountLabel = new Label("Alerts: 0");
        dropCountLabel = new Label("Drops: 0 (Native: 0, App: 0)");
        ppsLabel = new Label("Rate: 0.0 pkts/s");

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        Label legalNote = new Label("Authorized Monitoring Only");
        legalNote.setStyle("-fx-text-fill: #64748b; -fx-font-size: 11px;");

        bar.getChildren().addAll(stateLabel, packetCountLabel, byteCountLabel, alertCountLabel, dropCountLabel, ppsLabel, spacer, legalNote);
        return bar;
    }

    private void wireEvents() {
        // Selection in packet table -> update layer details and hex dump
        packetTable.getSelectionModel().selectedItemProperty().addListener((obs, oldV, newV) -> {
            if (newV != null) {
                updatePacketDetails(newV);
            }
        });

        // Double-click on Alert -> jump to packet in table
        alertsTable.setRowFactory(tv -> {
            TableRow<Alert> row = new TableRow<>();
            row.setOnMouseClicked(event -> {
                if (event.getClickCount() == 2 && !row.isEmpty()) {
                    Alert alert = row.getItem();
                    jumpToPacket(alert.getRelatedPacketId());
                }
            });
            return row;
        });

        // Display Filtering (NetGuard 2.0 Structured Display Filter)
        structuredFilterField.textProperty().addListener((o, ov, nv) -> applyStructuredFilter());
        structuredFilterField.setOnAction(e -> applyStructuredFilter());
        clearFilterBtn.setOnAction(e -> {
            structuredFilterField.clear();
            applyStructuredFilter();
        });
        filterPresetsCombo.setOnAction(e -> {
            String sel = filterPresetsCombo.getValue();
            if (sel == null || sel.startsWith("Filter Presets")) return;
            String expr = switch (sel) {
                case "Insecure Protocols (FTP, Telnet, HTTP)" -> "protocol == FTP or protocol == TELNET or protocol == HTTP";
                case "High/Critical Alerts" -> "alert.severity == HIGH";
                case "TCP SYN Packets" -> "tcp.flags.syn == 1";
                case "DNS Traffic" -> "protocol == DNS";
                case "HTTP Plaintext" -> "protocol == HTTP";
                case "Bookmarked Packets" -> "is.bookmarked == true";
                default -> "";
            };
            if (!expr.isEmpty()) {
                structuredFilterField.setText(expr);
                applyStructuredFilter();
            }
        });

        presentationPauseBtn.setOnAction(e -> togglePresentationPause());
        prevBookmarkBtn.setOnAction(e -> navigateBookmark(false));
        nextBookmarkBtn.setOnAction(e -> navigateBookmark(true));

        // Keyboard Shortcuts
        root.setOnKeyPressed(event -> {
            if (event.isControlDown()) {
                if (event.getCode() == KeyCode.F) {
                    structuredFilterField.requestFocus();
                    structuredFilterField.selectAll();
                    event.consume();
                } else if (event.getCode() == KeyCode.P) {
                    presentationPauseBtn.setSelected(!presentationPauseBtn.isSelected());
                    togglePresentationPause();
                    event.consume();
                } else if (event.getCode() == KeyCode.B) {
                    toggleSelectedPacketBookmark();
                    event.consume();
                } else if (event.getCode() == KeyCode.M) {
                    settings.setMaskCredentials(!settings.isMaskCredentials());
                    PacketRecord sel = packetTable.getSelectionModel().getSelectedItem();
                    if (sel != null) updatePacketDetails(sel);
                    event.consume();
                }
            }
        });

        // Alert Severity Filtering
        alertSeverityCombo.valueProperty().addListener((o, ov, nv) -> {
            if ("ALL Severities".equalsIgnoreCase(nv)) {
                filteredAlerts.setPredicate(a -> true);
            } else {
                filteredAlerts.setPredicate(a -> a.getSeverity().name().equalsIgnoreCase(nv));
            }
        });

        // Buttons
        refreshInterfacesBtn.setOnAction(e -> refreshInterfaces());
        validateBpfBtn.setOnAction(e -> validateBpfFilter());
        startBtn.setOnAction(e -> startLiveCapture());
        stopBtn.setOnAction(e -> stopCapture());
        clearBtn.setOnAction(e -> clearData());
        demoBtn.setOnAction(e -> startDemoCapture());
        importBtn.setOnAction(e -> importPcapFile());
        exportPcapBtn.setOnAction(e -> exportSanitizedPcap());
        exportReportBtn.setOnAction(e -> exportReport());
        settingsBtn.setOnAction(e -> SettingsDialog.show(stage, settings, settingsRepository));

        // Capture Service State Callback
        captureService.setStateChangeListener(this::onCaptureStateChanged);

        // Capture Service Batch Updates Callback
        captureService.setBatchListener(this::onBatchReceived);
    }

    private void applyStructuredFilter() {
        String filterText = structuredFilterField.getText();
        if (filterText == null || filterText.isBlank()) {
            structuredFilterField.setStyle("");
            structuredFilterField.setTooltip(null);
            filteredPackets.setPredicate(p -> true);
            return;
        }

        try {
            PacketFilter filter = new PacketFilter(filterText);
            filteredPackets.setPredicate(filter);
            structuredFilterField.setStyle("-fx-border-color: #10b981; -fx-border-width: 1.5px; -fx-border-radius: 3px;");
            structuredFilterField.setTooltip(new Tooltip("Filter valid: " + filterText));
        } catch (FilterParseException e) {
            structuredFilterField.setStyle("-fx-border-color: #ef4444; -fx-border-width: 1.5px; -fx-border-radius: 3px;");
            structuredFilterField.setTooltip(new Tooltip("Filter Error: " + e.getMessage()));
        }
    }

    private void togglePresentationPause() {
        boolean paused = presentationPauseBtn.isSelected();
        presentationPaused.set(paused);
        if (paused) {
            presentationPauseBtn.setText("▶ Resume");
            pauseBadgeLabel.setVisible(true);
            pauseBadgeLabel.setText(String.format("PAUSED (%d queued)", pausedPresentationBuffer.size()));
        } else {
            presentationPauseBtn.setText("⏸ Pause");
            pauseBadgeLabel.setVisible(false);
            List<PacketRecord> drained;
            synchronized (pausedPresentationBuffer) {
                drained = new ArrayList<>(pausedPresentationBuffer);
                pausedPresentationBuffer.clear();
            }
            if (!drained.isEmpty()) {
                retainedPackets.addAll(drained);
                int maxRows = settings.getMaxPacketTableRows();
                if (retainedPackets.size() > maxRows) {
                    int evictCount = retainedPackets.size() - maxRows;
                    retainedPackets.remove(0, evictCount);
                }
                if (autoScrollCheck.isSelected() && !retainedPackets.isEmpty()) {
                    packetTable.scrollTo(retainedPackets.size() - 1);
                }
            }
        }
    }

    private void navigateBookmark(boolean forward) {
        int currentIdx = packetTable.getSelectionModel().getSelectedIndex();
        int size = filteredPackets.size();
        if (size == 0) return;

        if (forward) {
            for (int i = currentIdx + 1; i < size; i++) {
                if (filteredPackets.get(i).isBookmarked()) {
                    packetTable.getSelectionModel().select(i);
                    packetTable.scrollTo(i);
                    return;
                }
            }
            for (int i = 0; i <= currentIdx; i++) {
                if (filteredPackets.get(i).isBookmarked()) {
                    packetTable.getSelectionModel().select(i);
                    packetTable.scrollTo(i);
                    return;
                }
            }
        } else {
            for (int i = currentIdx - 1; i >= 0; i--) {
                if (filteredPackets.get(i).isBookmarked()) {
                    packetTable.getSelectionModel().select(i);
                    packetTable.scrollTo(i);
                    return;
                }
            }
            for (int i = size - 1; i >= currentIdx; i--) {
                if (filteredPackets.get(i).isBookmarked()) {
                    packetTable.getSelectionModel().select(i);
                    packetTable.scrollTo(i);
                    return;
                }
            }
        }
    }

    private void toggleSelectedPacketBookmark() {
        PacketRecord sel = packetTable.getSelectionModel().getSelectedItem();
        if (sel == null) return;
        boolean newBk = !sel.isBookmarked();
        PacketRecord updated = sel.withBookmark(newBk, sel.getBookmarkNote());
        int idx = retainedPackets.indexOf(sel);
        if (idx >= 0) {
            retainedPackets.set(idx, updated);
        }
        if (newBk) {
            sqliteRepository.saveBookmark(updated.getSessionId(), updated.getId(), updated.getBookmarkNote());
        } else {
            sqliteRepository.deleteBookmark(updated.getSessionId(), updated.getId());
        }
        packetTable.refresh();
    }

    private void editSelectedBookmarkNote() {
        PacketRecord sel = packetTable.getSelectionModel().getSelectedItem();
        if (sel == null) return;
        TextInputDialog dlg = new TextInputDialog(sel.getBookmarkNote());
        dlg.setTitle("Packet Bookmark & Analyst Note");
        dlg.setHeaderText("Packet #" + sel.getId() + " Analyst Note");
        dlg.setContentText("Note:");
        dlg.showAndWait().ifPresent(note -> {
            PacketRecord updated = sel.withBookmark(true, note);
            int idx = retainedPackets.indexOf(sel);
            if (idx >= 0) {
                retainedPackets.set(idx, updated);
            }
            sqliteRepository.saveBookmark(updated.getSessionId(), updated.getId(), note);
            packetTable.refresh();
        });
    }

    private void copySelectedSafeSummary() {
        PacketRecord sel = packetTable.getSelectionModel().getSelectedItem();
        if (sel == null) return;
        StringBuilder sb = new StringBuilder();
        sb.append("Packet #").append(sel.getId()).append("\n");
        sb.append("Time: ").append(TIME_FMT.format(sel.getTimestamp())).append("\n");
        sb.append("Protocol: ").append(sel.getProtocol().getDisplayName()).append("\n");
        sb.append("Source: ").append(sel.getSourceIp() != null ? sel.getSourceIp() : sel.getSourceMac())
          .append(sel.getSourcePort() != null ? ":" + sel.getSourcePort() : "").append("\n");
        sb.append("Destination: ").append(sel.getDestIp() != null ? sel.getDestIp() : sel.getDestMac())
          .append(sel.getDestPort() != null ? ":" + sel.getDestPort() : "").append("\n");
        sb.append("Length: ").append(sel.getWireLength()).append(" bytes\n");
        sb.append("Summary: ").append(sel.getSummary()).append("\n");
        if (sel.isBookmarked()) {
            sb.append("Bookmark Note: ").append(sel.getBookmarkNote()).append("\n");
        }
        ClipboardContent content = new ClipboardContent();
        content.putString(sb.toString());
        Clipboard.getSystemClipboard().setContent(content);
    }

    public void filterConversationInPacketTable(ConversationFlow flow) {
        if (flow == null) return;
        String expr = String.format("(ip.addr == %s and ip.addr == %s) and (port == %d and port == %d)",
                flow.getIpA(), flow.getIpB(), flow.getPortA(), flow.getPortB());
        structuredFilterField.setText(expr);
        applyStructuredFilter();
        if (root.getCenter() instanceof TabPane tp) {
            tp.getSelectionModel().select(0);
        }
    }

    private void updateAlertReview(Alert alert, AlertReview.Status status, String notes) {
        if (alert == null) return;
        AlertReview review = new AlertReview(alert.getId(), status, notes, Instant.now());
        sqliteRepository.saveAlertReview(review);
        Alert updated = alert.withReview(status, notes);
        int idx = alertList.indexOf(alert);
        if (idx >= 0) {
            alertList.set(idx, updated);
        }
        if (alertsTable != null) alertsTable.refresh();
        if (incidentTable != null) incidentTable.refresh();
    }

    private void updateIncidentReview(AlertAggregator.IncidentGroup incident, AlertReview.Status status, String notes) {
        if (incident == null) return;
        incident.updateReview(status, notes);
        for (Alert a : incident.getAlerts()) {
            sqliteRepository.saveAlertReview(new AlertReview(a.getId(), status, notes, Instant.now()));
            int idx = alertList.indexOf(a);
            if (idx >= 0) {
                alertList.set(idx, a.withReview(status, notes));
            }
        }
        if (incidentTable != null) incidentTable.refresh();
        if (alertsTable != null) alertsTable.refresh();
    }

    private void updatePacketDetails(PacketRecord packet) {
        TreeItem<String> rootItem = new TreeItem<>("Packet Details");
        rootItem.setExpanded(true);

        for (Map.Entry<String, Map<String, String>> layer : packet.getLayerDetails().entrySet()) {
            TreeItem<String> layerNode = new TreeItem<>(layer.getKey());
            layerNode.setExpanded(true);
            for (Map.Entry<String, String> field : layer.getValue().entrySet()) {
                layerNode.getChildren().add(new TreeItem<>(field.getKey() + ": " + field.getValue()));
            }
            rootItem.getChildren().add(layerNode);
        }
        layerTreeView.setRoot(rootItem);

        // Update Hex dump with credential masking
        hexDumpView.setBytes(packet.getRawBytes(), packet.getPayloadOffset(), settings.isMaskCredentials());
    }

    private void jumpToPacket(long targetPacketId) {
        for (PacketRecord p : retainedPackets) {
            if (p.getId() == targetPacketId) {
                packetTable.getSelectionModel().select(p);
                packetTable.scrollTo(p);
                return;
            }
        }

        // Not in retained memory
        javafx.scene.control.Alert notice = new javafx.scene.control.Alert(javafx.scene.control.Alert.AlertType.INFORMATION,
                "Packet #" + targetPacketId + " has been evicted from active in-memory buffer according to bounded retention policy (" +
                        settings.getMaxPacketTableRows() + " rows). Metadata is preserved in SQLite storage.",
                ButtonType.OK);
        notice.showAndWait();
    }

    private void onCaptureStateChanged(CaptureState newState) {
        Platform.runLater(() -> {
            stateLabel.setText("Status: " + newState.getDisplay());
            boolean isRunning = (newState == CaptureState.RUNNING || newState == CaptureState.STARTING);
            startBtn.setDisable(isRunning);
            demoBtn.setDisable(isRunning);
            importBtn.setDisable(isRunning);
            interfaceCombo.setDisable(isRunning);
            bpfField.setDisable(isRunning);
            stopBtn.setDisable(!isRunning);
            if (isRunning) {
                exportPcapBtn.setDisable(false);
            }
        });
    }

    public void enqueueBatchForUi(List<PacketRecord> newPackets, List<Alert> newAlerts, SessionSnapshot snapshot) {
        if (newPackets != null && !newPackets.isEmpty()) {
            synchronized (incomingPacketsBuffer) {
                for (PacketRecord p : newPackets) {
                    if (incomingPacketsBuffer.size() >= MAX_PENDING_UI_PACKETS) {
                        incomingPacketsBuffer.pollFirst(); // Discard oldest to prioritize real-time recency
                        uiDroppedPackets.incrementAndGet();
                    }
                    incomingPacketsBuffer.addLast(p);
                }
            }
        }
        if (newAlerts != null && !newAlerts.isEmpty()) {
            synchronized (incomingAlertsBuffer) {
                for (Alert a : newAlerts) {
                    if (incomingAlertsBuffer.size() >= MAX_PENDING_UI_ALERTS) {
                        incomingAlertsBuffer.pollFirst();
                        uiDroppedAlerts.incrementAndGet();
                    }
                    incomingAlertsBuffer.addLast(a);
                }
            }
        }
        if (snapshot != null) {
            latestSnapshot.set(snapshot);
        }

        if (uiUpdatePending.compareAndSet(false, true)) {
            Platform.runLater(this::processBufferedUiUpdate);
        }
    }

    private void onBatchReceived(List<PacketRecord> newPackets, List<Alert> newAlerts, SessionSnapshot snapshot) {
        enqueueBatchForUi(newPackets, newAlerts, snapshot);
    }

    public void processBufferedUiUpdate() {
        try {
            List<PacketRecord> toAdd;
            synchronized (incomingPacketsBuffer) {
                toAdd = new ArrayList<>(incomingPacketsBuffer);
                incomingPacketsBuffer.clear();
            }

            List<Alert> alertsToAdd;
            synchronized (incomingAlertsBuffer) {
                alertsToAdd = new ArrayList<>(incomingAlertsBuffer);
                incomingAlertsBuffer.clear();
            }

            SessionSnapshot snapshot = latestSnapshot.get();

            if (!toAdd.isEmpty()) {
                if (presentationPaused.get()) {
                    synchronized (pausedPresentationBuffer) {
                        for (PacketRecord p : toAdd) {
                            if (pausedPresentationBuffer.size() >= 10_000) {
                                pausedPresentationBuffer.pollFirst();
                                presentationDroppedCount.incrementAndGet();
                            }
                            pausedPresentationBuffer.addLast(p);
                        }
                    }
                    pauseBadgeLabel.setText(String.format("PAUSED (%d queued)", pausedPresentationBuffer.size()));
                } else {
                    retainedPackets.addAll(toAdd);
                    int maxRows = settings.getMaxPacketTableRows();
                    if (retainedPackets.size() > maxRows) {
                        int evictCount = retainedPackets.size() - maxRows;
                        retainedPackets.remove(0, evictCount);
                    }
                    if (autoScrollCheck.isSelected() && !retainedPackets.isEmpty()) {
                        packetTable.scrollTo(retainedPackets.size() - 1);
                    }
                }
            }

            if (!alertsToAdd.isEmpty()) {
                alertList.addAll(alertsToAdd);
                if (captureService.getAlertAggregator() != null) {
                    incidentList.setAll(captureService.getAlertAggregator().getIncidents());
                }
            }

            if (captureService.getConversationTracker() != null) {
                connectionList.setAll(captureService.getConversationTracker().getConversations());
            }
            if (captureService.getHostProfileTracker() != null) {
                hostList.setAll(captureService.getHostProfileTracker().getHostProfiles());
            }
            if (captureService.getDnsTracker() != null) {
                dnsList.setAll(captureService.getDnsTracker().getTransactions());
            }

            if (snapshot != null) {
                // Update Status Bar
                packetCountLabel.setText("Packets: " + snapshot.getTotalPackets());
                byteCountLabel.setText("Volume: " + formatBytes(snapshot.getTotalBytes()));
                alertCountLabel.setText("Alerts: " + snapshot.getTotalAlerts());
                long totalDrops = snapshot.getNativeDrops() + snapshot.getAppDrops() + uiDroppedPackets.get();
                dropCountLabel.setText(String.format("Drops: %d (Native: %d, App: %d, UI: %d)",
                        totalDrops, snapshot.getNativeDrops(), snapshot.getAppDrops(), uiDroppedPackets.get()));
                ppsLabel.setText(String.format("Rate: %.1f pkts/s", snapshot.getPacketsPerSecond()));

                // Update Dashboard Cards
                dashTotalPackets.setText(String.valueOf(snapshot.getTotalPackets()));
                dashTotalBytes.setText(formatBytes(snapshot.getTotalBytes()));
                dashLocalVolume.setText(formatBytes(snapshot.getLocalBytes()));
                dashRemoteVolume.setText(formatBytes(snapshot.getRemoteBytes()));
                dashDnsFailures.setText(String.valueOf(snapshot.getDnsFailures()));
                dashTotalAlerts.setText(String.valueOf(snapshot.getTotalAlerts()));
                dashDrops.setText(String.format("%d (%d native / %d app / %d UI)",
                        totalDrops, snapshot.getNativeDrops(), snapshot.getAppDrops(), uiDroppedPackets.get()));

                // Update Charts
                updateCharts(snapshot);
            }
        } finally {
            uiUpdatePending.set(false);
            if (!incomingPacketsBuffer.isEmpty() && uiUpdatePending.compareAndSet(false, true)) {
                Platform.runLater(this::processBufferedUiUpdate);
            }
        }
    }

    public long getUiDroppedPackets() {
        return uiDroppedPackets.get();
    }

    public long getUiDroppedAlerts() {
        return uiDroppedAlerts.get();
    }

    public int getPendingUiPacketsCount() {
        synchronized (incomingPacketsBuffer) {
            return incomingPacketsBuffer.size();
        }
    }

    public int getPendingUiAlertsCount() {
        synchronized (incomingAlertsBuffer) {
            return incomingAlertsBuffer.size();
        }
    }

    public ObservableList<PacketRecord> getRetainedPackets() {
        return retainedPackets;
    }

    public ObservableList<Alert> getAlertList() {
        return alertList;
    }

    public HexDumpView getHexDumpView() {
        return hexDumpView;
    }

    public TableView<PacketRecord> getPacketTable() {
        return packetTable;
    }

    public TableView<Alert> getAlertTable() {
        return alertsTable;
    }

    public TableView<Session> getSessionTable() {
        return sessionTable;
    }

    private void updateCharts(SessionSnapshot snapshot) {
        // 1. Pie Chart
        ObservableList<PieChart.Data> pieData = FXCollections.observableArrayList();
        for (Map.Entry<Protocol, Long> e : snapshot.getProtocolCounts().entrySet()) {
            if (e.getValue() > 0) {
                pieData.add(new PieChart.Data(e.getKey().getDisplayName() + " (" + e.getValue() + ")", e.getValue()));
            }
        }
        protoPieChart.setData(pieData);

        // 2. PPS Line Chart
        ppsSeries.getData().clear();
        int idx = 0;
        for (Map.Entry<Long, Integer> e : snapshot.getPacketRateSeries().entrySet()) {
            ppsSeries.getData().add(new XYChart.Data<>(idx++, e.getValue()));
        }

        // 3. Top Talkers Bar Chart
        talkersBarChart.getData().clear();
        XYChart.Series<String, Number> barSeries = new XYChart.Series<>();
        for (Map.Entry<String, Long> e : snapshot.getTopTalkersBytes().entrySet()) {
            barSeries.getData().add(new XYChart.Data<>(e.getKey(), e.getValue()));
        }
        talkersBarChart.getData().add(barSeries);
    }

    public void startLiveCapture() {
        NetworkInterfaceInfo selected = interfaceCombo.getValue();
        if (selected == null) {
            showAlert("No Adapter Selected", "Please select a network interface from the dropdown before starting live capture.");
            return;
        }

        // Verify operator consent
        boolean accepted = ConsentDialog.checkConsent(stage, settings, settingsRepository);
        if (!accepted) {
            return;
        }

        String bpf = bpfField.getText().trim();
        captureService.getLocalAddressConfig().configureFromInterface(selected);
        new Thread(() -> {
            try {
                captureService.startLiveCapture(selected.getName(), bpf, false);
            } catch (Exception e) {
                Platform.runLater(() -> showAlert("Capture Failed", "Could not start live capture on " + selected.getName() + ":\n" + e.getMessage() +
                        "\n\nPrerequisites: Ensure Npcap (Windows) or libpcap (Linux) is installed with packet capture privileges."));
            }
        }).start();
    }

    public void startDemoCapture() {
        captureService.getLocalAddressConfig().configureForDemo();
        new Thread(() -> {
            try {
                captureService.startDemoCapture(null, 150); // 150ms readable delay between packets
            } catch (Exception e) {
                Platform.runLater(() -> showAlert("Demo Mode Error", "Failed to start demo simulation:\n" + e.getMessage()));
            }
        }).start();
    }

    public void stopCapture() {
        new Thread(captureService::stopCapture).start();
    }

    public void clearData() {
        retainedPackets.clear();
        alertList.clear();
        incidentList.clear();
        timelineList.clear();
        connectionList.clear();
        hostList.clear();
        dnsList.clear();
        synchronized (pausedPresentationBuffer) {
            pausedPresentationBuffer.clear();
        }
        presentationDroppedCount.set(0);
        if (captureService.getConversationTracker() != null) captureService.getConversationTracker().clear();
        if (captureService.getHostProfileTracker() != null) captureService.getHostProfileTracker().clear();
        if (captureService.getDnsTracker() != null) captureService.getDnsTracker().clear();
        layerTreeView.setRoot(null);
        hexDumpView.clear();
        protoPieChart.getData().clear();
        ppsSeries.getData().clear();
        talkersBarChart.getData().clear();
        packetCountLabel.setText("Packets: 0");
        byteCountLabel.setText("Volume: 0 B");
        alertCountLabel.setText("Alerts: 0");
        dropCountLabel.setText("Drops: 0 (Native: 0, App: 0)");
        ppsLabel.setText("Rate: 0.0 pkts/s");
        exportPcapBtn.setDisable(false);
    }

    private void refreshInterfaces() {
        interfaceCombo.setPromptText("Scanning network interfaces...");
        interfaceCombo.setDisable(true);
        Thread scannerThread = new Thread(() -> {
            List<NetworkInterfaceInfo> ifaces = InterfaceProvider.getAvailableInterfaces();
            Platform.runLater(() -> {
                interfaceCombo.getItems().clear();
                interfaceCombo.getItems().addAll(ifaces);
                interfaceCombo.setDisable(false);
                if (!ifaces.isEmpty()) {
                    interfaceCombo.setValue(ifaces.get(0));
                } else {
                    interfaceCombo.setPromptText("No live interfaces found (Use Demo Mode)");
                }
            });
        }, "NetGuard-InterfaceScanner");
        scannerThread.setDaemon(true);
        scannerThread.start();
    }

    private void validateBpfFilter() {
        String filter = bpfField.getText().trim();
        if (filter.isEmpty()) {
            showAlert("BPF Validation", "Empty filter captures all visible packets.");
            return;
        }
        String error = LiveCaptureSource.validateBpf(filter, PcapFileService.DLT_EN10MB);
        if (error == null) {
            showAlert("BPF Validation Successful", "The BPF filter syntax is valid: '" + filter + "'");
        } else {
            showAlert("BPF Validation Error", "Invalid BPF filter syntax:\n" + error);
        }
    }

    private void importPcapFile() {
        FileChooser fc = new FileChooser();
        fc.setTitle("Import Classic PCAP File");
        fc.getExtensionFilters().add(new FileChooser.ExtensionFilter("PCAP Files (*.pcap, *.cap)", "*.pcap", "*.cap"));
        File file = fc.showOpenDialog(stage);
        if (file != null) {
            new Thread(() -> {
                try {
                    captureService.importPcapFile(file);
                } catch (Exception e) {
                    Platform.runLater(() -> showAlert("PCAP Import Error", "Failed to import PCAP:\n" + e.getMessage()));
                }
            }).start();
        }
    }

    private void exportSanitizedPcap() {
        if (retainedPackets.isEmpty()) {
            showAlert("Export PCAP", "No captured packets available to export.");
            return;
        }

        boolean hasRawBytes = retainedPackets.stream().anyMatch(p -> p.getRawBytes() != null && p.getRawBytes().length > 0);
        if (!hasRawBytes) {
            showAlert("Export PCAP", "Cannot export PCAP from historical session:\nOriginal packet payload was not retained.");
            return;
        }

        ChoiceDialog<String> profileChoice = new ChoiceDialog<>(
                ExportSanitizer.ExportProfile.CREDENTIAL_SANITIZED.getLabel(),
                ExportSanitizer.ExportProfile.CREDENTIAL_SANITIZED.getLabel(),
                ExportSanitizer.ExportProfile.HEADERS_ONLY.getLabel(),
                ExportSanitizer.ExportProfile.ANONYMIZED_HEADERS_ONLY.getLabel()
        );
        profileChoice.setTitle("NetGuard – Export Privacy-Safe PCAP");
        profileChoice.setHeaderText("Select Export Sanitization Profile");
        profileChoice.setContentText("Profile:");
        var profileRes = profileChoice.showAndWait();
        if (profileRes.isEmpty()) return;

        ExportSanitizer.ExportProfile selectedProfile = switch (profileRes.get()) {
            case "Headers-Only" -> ExportSanitizer.ExportProfile.HEADERS_ONLY;
            case "Anonymized Headers-Only" -> ExportSanitizer.ExportProfile.ANONYMIZED_HEADERS_ONLY;
            default -> ExportSanitizer.ExportProfile.CREDENTIAL_SANITIZED;
        };

        FileChooser fc = new FileChooser();
        fc.setTitle("Export Privacy-Safe PCAP (" + selectedProfile.getLabel() + ")");
        fc.getExtensionFilters().add(new FileChooser.ExtensionFilter("PCAP Files (*.pcap)", "*.pcap"));
        fc.setInitialFileName("netguard-" + selectedProfile.name().toLowerCase().replace('_', '-') + ".pcap");
        File file = fc.showSaveDialog(stage);
        if (file != null) {
            final List<PacketRecord> snapshotList = new ArrayList<>(retainedPackets);
            final String sessId = (captureService.getCurrentSession() != null) ? captureService.getCurrentSession().getId() : UUID.randomUUID().toString();
            new Thread(() -> {
                try {
                    ExportSanitizer.SanitizationResult result = ExportSanitizer.sanitizePacketsDetailed(snapshotList, selectedProfile);
                    List<RawPacket> sanitized = result.getPackets();
                    PcapFileService.writePcap(file, sanitized, PcapFileService.DLT_EN10MB);

                    String sha256 = ExportManifest.computeFileSha256(file);
                    long origBytes = snapshotList.stream().mapToLong(PacketRecord::getWireLength).sum();
                    long expBytes = sanitized.stream().mapToLong(p -> p.getData().length).sum();

                    ExportManifest manifest = new ExportManifest(
                            UUID.randomUUID().toString(), sessId, selectedProfile.getLabel(),
                            Instant.now(), result.getOriginalCount(), result.getExportedCount(),
                            result.getSkippedCount(), origBytes, expBytes, sha256,
                            result.getAppliedTransformations(), result.getSkipReasons()
                    );
                    File manifestFile = new File(file.getParentFile(), file.getName() + ".manifest.json");
                    manifest.writeToFile(manifestFile);

                    Platform.runLater(() -> showAlert("PCAP Exported", "Successfully exported " + sanitized.size() +
                            " sanitized packets to:\n" + file.getAbsolutePath() +
                            (result.getSkippedCount() > 0 ? "\n\nSkipped: " + result.getSkippedCount() + " frames" : "") +
                            "\n\nManifest generated:\n" + manifestFile.getAbsolutePath() +
                            "\nSHA-256: " + sha256 +
                            "\n\nPrivacy Guarantee: " + selectedProfile.getLabel() + " applied."));
                } catch (Exception e) {
                    Platform.runLater(() -> showAlert("PCAP Export Error", "Failed to write PCAP:\n" + e.getMessage()));
                }
            }).start();
        }
    }

    private void exportReport() {
        Session session = captureService.getCurrentSession();
        if (session == null && retainedPackets.isEmpty()) {
            showAlert("Export Report", "No active or recorded session data to report.");
            return;
        }

        ChoiceDialog<String> choice = new ChoiceDialog<>("HTML Report", "HTML Report", "PDF Report");
        choice.setTitle("NetGuard – Export Security Report");
        choice.setHeaderText("Select Report Format");
        choice.setContentText("Format:");
        var res = choice.showAndWait();
        if (res.isEmpty()) return;

        boolean isPdf = res.get().contains("PDF");
        FileChooser fc = new FileChooser();
        fc.setTitle("Export " + res.get());
        fc.getExtensionFilters().add(isPdf
                ? new FileChooser.ExtensionFilter("PDF Documents (*.pdf)", "*.pdf")
                : new FileChooser.ExtensionFilter("HTML Documents (*.html)", "*.html"));
        fc.setInitialFileName(isPdf ? "netguard-security-report.pdf" : "netguard-security-report.html");
        File file = fc.showSaveDialog(stage);
        if (file != null) {
            new Thread(() -> {
                try {
                    Session s = session != null ? session : new Session(
                            UUID.randomUUID().toString(), "Manual Report", Instant.now(), Instant.now(),
                            Session.SourceType.LIVE, "Local Monitoring", "", retainedPackets.size(), 0, alertList.size(), 0, "{}"
                    );
                    SessionSnapshot snap = (captureService.getStatsAggregator() != null)
                            ? captureService.getStatsAggregator().snapshot()
                            : new SessionSnapshot(s.getId(), Instant.now(), retainedPackets.size(), 0, 0, 0,
                            Map.of(), Map.of(), Map.of(), 0.0, Map.of());

                    if (isPdf) {
                        PdfReportExporter.exportPdf(file, s, snap, new ArrayList<>(alertList));
                    } else {
                        HtmlReportExporter.exportHtml(file, s, snap, new ArrayList<>(alertList));
                    }
                    Platform.runLater(() -> showAlert("Report Generated", "Successfully generated report at:\n" + file.getAbsolutePath()));
                } catch (Exception e) {
                    Platform.runLater(() -> showAlert("Report Generation Failed", "Error creating report: " + e.getMessage()));
                }
            }).start();
        }
    }

    private void loadSessions() {
        sessionList.clear();
        new Thread(() -> {
            List<Session> sessions = sqliteRepository.getAllSessions();
            Platform.runLater(() -> sessionList.addAll(sessions));
        }).start();
    }

    private void openSelectedSession() {
        Session selected = sessionTable.getSelectionModel().getSelectedItem();
        if (selected == null) {
            showAlert("Session History", "Please select a session row to inspect.");
            return;
        }

        new Thread(() -> {
            List<PacketRecord> metaPackets = sqliteRepository.getSessionPackets(selected.getId(), 5000);
            List<Alert> alerts = sqliteRepository.getSessionAlerts(selected.getId());
            List<ConversationFlow> convs = sqliteRepository.getSessionConversations(selected.getId());
            List<HostProfile> hosts = sqliteRepository.getSessionHostProfiles(selected.getId());

            if (convs.isEmpty() && !metaPackets.isEmpty()) {
                ConversationTracker histConv = new ConversationTracker();
                for (PacketRecord pkt : metaPackets) histConv.processPacket(pkt);
                convs = histConv.getConversations();
            }
            if (hosts.isEmpty() && !metaPackets.isEmpty()) {
                HostProfileTracker histHost = new HostProfileTracker(captureService.getLocalAddressConfig());
                for (PacketRecord pkt : metaPackets) histHost.processPacket(pkt);
                hosts = histHost.getHostProfiles();
            }

            AlertAggregator histAlerts = new AlertAggregator();
            for (Alert a : alerts) {
                histAlerts.processAlert(a);
            }

            final List<ConversationFlow> finalConvs = convs;
            final List<HostProfile> finalHosts = hosts;

            Platform.runLater(() -> {
                retainedPackets.clear();
                retainedPackets.addAll(metaPackets);
                alertList.clear();
                alertList.addAll(alerts);
                connectionList.setAll(finalConvs);
                hostList.setAll(finalHosts);
                incidentList.setAll(histAlerts.getIncidents());

                packetCountLabel.setText("Packets: " + selected.getPacketCount());
                byteCountLabel.setText("Volume: " + formatBytes(selected.getByteCount()));
                alertCountLabel.setText("Alerts: " + selected.getAlertCount());

                exportPcapBtn.setDisable(true); // Disable payload-dependent PCAP export

                showAlert("Historical Session Loaded", "Loaded session '" + selected.getName() + "'.\n" +
                        "Packets: " + metaPackets.size() + " metadata records | Alerts: " + alerts.size() +
                        " | Hosts: " + finalHosts.size() + " | Conversations: " + finalConvs.size() + "\n\n" +
                        "Privacy Policy: In accordance with NetGuard defensive privacy architecture, original packet payloads and " +
                        "TCP stream bytes were not retained in SQLite metadata storage.");
            });
        }).start();
    }

    private void showAlert(String title, String message) {
        javafx.scene.control.Alert alert = new javafx.scene.control.Alert(javafx.scene.control.Alert.AlertType.INFORMATION, message, ButtonType.OK);
        alert.setTitle(title);
        alert.setHeaderText(null);
        alert.initOwner(stage);
        alert.showAndWait();
    }

    private static String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1048576) return String.format("%.1f KB", bytes / 1024.0);
        return String.format("%.2f MB", bytes / 1048576.0);
    }
}
