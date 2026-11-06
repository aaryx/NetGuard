package com.netguard.capture;

import com.netguard.analysis.*;
import com.netguard.config.AppSettings;
import com.netguard.detect.DetectionEngine;
import com.netguard.model.*;
import com.netguard.parser.PacketParser;
import com.netguard.storage.SqliteRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * Core orchestrator for the NetGuard packet capture and analysis pipeline.
 *
 * Threading and Pipeline Architecture:
 * CaptureSource -> Bounded Ingress Queue -> Parsing & Detection Worker -> Persistence Batcher -> JavaFX Batch Callback
 *
 * Guarantees:
 * 1. Capture and analysis NEVER run on the JavaFX UI Application Thread.
 * 2. Ingress queue has a fixed capacity (5,000 packets) with documented overflow drop policy.
 * 3. Tracks and separates native capture drops from application queue drops.
 * 4. Batches UI updates (~200ms) and bounds pending JavaFX tasks.
 * 5. State transitions (IDLE, STARTING, RUNNING, STOPPING, ERROR) prevent overlapping captures.
 */
public final class CaptureService {
    private static final Logger log = LoggerFactory.getLogger(CaptureService.class);

    private static final int INGRESS_QUEUE_CAPACITY = 5000;
    private static final int BATCH_FLUSH_INTERVAL_MS = 200;

    public interface BatchListener {
        void onBatch(List<PacketRecord> newPackets, List<Alert> newAlerts, SessionSnapshot snapshot);
    }

    private final AtomicReference<CaptureState> state = new AtomicReference<>(CaptureState.IDLE);
    private final BlockingQueue<RawPacket> ingressQueue = new ArrayBlockingQueue<>(INGRESS_QUEUE_CAPACITY);

    private final DetectionEngine detectionEngine;
    private final StreamReassembler streamReassembler;
    private final SqliteRepository sqliteRepository;
    private final AppSettings settings;

    private final ConversationTracker conversationTracker = new ConversationTracker();
    private final com.netguard.config.LocalAddressConfig localAddressConfig = new com.netguard.config.LocalAddressConfig();
    private final HostProfileTracker hostProfileTracker = new HostProfileTracker(localAddressConfig);
    private final DnsTracker dnsTracker = new DnsTracker(hostProfileTracker);
    private final AlertAggregator alertAggregator = new AlertAggregator();

    private CaptureSource currentSource;
    private Session currentSession;
    private StatsAggregator statsAggregator;
    private BatchListener batchListener;
    private Consumer<CaptureState> stateChangeListener;

    private Thread captureWorker;
    private Thread processingWorker;
    private ScheduledExecutorService batchScheduler;

    private final AtomicLong packetSequence = new AtomicLong(0);
    private final AtomicLong applicationDrops = new AtomicLong(0);
    private final AtomicBoolean isFlushing = new AtomicBoolean(false);

    // Batch accumulators
    private final List<PacketRecord> pendingPackets = Collections.synchronizedList(new ArrayList<>());
    private final List<Alert> pendingAlerts = Collections.synchronizedList(new ArrayList<>());

    public CaptureService(SqliteRepository sqliteRepository, AppSettings settings) {
        this(new com.netguard.detect.DetectionEngine(),
                new com.netguard.analysis.StreamReassembler(),
                sqliteRepository, settings);
    }

    public CaptureService(DetectionEngine detectionEngine, StreamReassembler streamReassembler,
                          SqliteRepository sqliteRepository, AppSettings settings) {
        this.detectionEngine = detectionEngine;
        this.streamReassembler = streamReassembler;
        this.sqliteRepository = sqliteRepository;
        this.settings = settings;
    }

    public void setBatchListener(BatchListener listener) {
        this.batchListener = listener;
    }

    public void setStateChangeListener(Consumer<CaptureState> listener) {
        this.stateChangeListener = listener;
    }

    public CaptureState getState() {
        return state.get();
    }

    public Session getCurrentSession() {
        return currentSession;
    }

    public StreamReassembler getStreamReassembler() {
        return streamReassembler;
    }

    public StatsAggregator getStatsAggregator() {
        return statsAggregator;
    }

    public DetectionEngine getDetectionEngine() {
        return detectionEngine;
    }

    public ConversationTracker getConversationTracker() {
        return conversationTracker;
    }

    public HostProfileTracker getHostProfileTracker() {
        return hostProfileTracker;
    }

    public com.netguard.config.LocalAddressConfig getLocalAddressConfig() {
        return localAddressConfig;
    }

    public DnsTracker getDnsTracker() {
        return dnsTracker;
    }

    public AlertAggregator getAlertAggregator() {
        return alertAggregator;
    }

    private void changeState(CaptureState newState) {
        state.set(newState);
        if (stateChangeListener != null) {
            stateChangeListener.accept(newState);
        }
    }

    /**
     * Starts live adapter capture.
     */
    public synchronized void startLiveCapture(String interfaceName, String bpfFilter, boolean promiscuous) throws IOException {
        if (state.get() == CaptureState.ERROR) {
            stopCapture();
        }
        if (state.get() != CaptureState.IDLE) {
            throw new IllegalStateException("Cannot start capture: current state is " + state.get());
        }

        changeState(CaptureState.STARTING);
        try {
            LiveCaptureSource source = new LiveCaptureSource(interfaceName, bpfFilter, promiscuous);
            source.open();

            String sessionId = UUID.randomUUID().toString();
            String sessionName = "Live Capture [" + interfaceName + "] " + Instant.now();
            this.currentSession = new Session(sessionId, sessionName, Instant.now(), null,
                    Session.SourceType.LIVE, interfaceName, bpfFilter, 0, 0, 0, 0, "{}");

            startPipeline(source);
        } catch (Throwable t) {
            changeState(CaptureState.ERROR);
            log.error("Failed to start live capture: {}", t.getMessage(), t);
            throw (t instanceof IOException) ? (IOException) t : new IOException(t.getMessage(), t);
        }
    }

    /**
     * Starts demo simulation capture.
     */
    public synchronized void startDemoCapture(File pcapFile, int delayMillis) throws IOException {
        DemoCaptureSource source = (pcapFile != null && pcapFile.exists())
                ? new DemoCaptureSource(pcapFile, delayMillis)
                : new DemoCaptureSource((byte[]) null, delayMillis);
        startDemoPipeline(source);
    }

    public synchronized void startDemoCaptureWithPackets(List<RawPacket> packets, int delayMillis) throws IOException {
        DemoCaptureSource source = new DemoCaptureSource(packets, delayMillis);
        startDemoPipeline(source);
    }

    private void startDemoPipeline(DemoCaptureSource source) throws IOException {
        if (state.get() == CaptureState.ERROR) {
            stopCapture();
        }
        if (state.get() != CaptureState.IDLE) {
            throw new IllegalStateException("Cannot start demo: current state is " + state.get());
        }

        changeState(CaptureState.STARTING);
        try {
            source.open();

            String sessionId = UUID.randomUUID().toString();
            String sessionName = "Demo Simulation " + Instant.now();
            this.currentSession = new Session(sessionId, sessionName, Instant.now(), null,
                    Session.SourceType.DEMO, "Demo Simulation Virtual Adapter", "", 0, 0, 0, 0, "{}");

            startPipeline(source);
        } catch (Throwable t) {
            changeState(CaptureState.ERROR);
            log.error("Failed to start demo simulation: {}", t.getMessage(), t);
            throw (t instanceof IOException) ? (IOException) t : new IOException(t.getMessage(), t);
        }
    }

    /**
     * Starts capture by importing an existing PCAP file.
     */
    public synchronized void importPcapFile(File pcapFile) throws IOException {
        if (state.get() == CaptureState.ERROR) {
            stopCapture();
        }
        if (state.get() != CaptureState.IDLE) {
            throw new IllegalStateException("Cannot import PCAP: current state is " + state.get());
        }

        changeState(CaptureState.STARTING);
        try {
            if (pcapFile == null || !pcapFile.exists()) {
                throw new IOException("Imported PCAP file does not exist: " + pcapFile);
            }
            DemoCaptureSource source = new DemoCaptureSource(pcapFile, 0); // Read as fast as possible
            source.open();

            String sessionId = UUID.randomUUID().toString();
            String sessionName = "Imported PCAP [" + pcapFile.getName() + "] " + Instant.now();
            this.currentSession = new Session(sessionId, sessionName, Instant.now(), null,
                    Session.SourceType.PCAP_FILE, pcapFile.getAbsolutePath(), "", 0, 0, 0, 0, "{}");

            startPipeline(source);
        } catch (Throwable t) {
            changeState(CaptureState.ERROR);
            log.error("Failed to import PCAP: {}", t.getMessage(), t);
            throw (t instanceof IOException) ? (IOException) t : new IOException(t.getMessage(), t);
        }
    }

    private void startPipeline(CaptureSource source) {
        this.currentSource = source;
        this.packetSequence.set(0);
        this.applicationDrops.set(0);
        this.ingressQueue.clear();
        this.pendingPackets.clear();
        this.pendingAlerts.clear();

        // Reset analyzers and detectors for new session boundary
        this.detectionEngine.resetAll();
        this.streamReassembler.reset();
        this.conversationTracker.clear();
        this.hostProfileTracker.clear();
        this.dnsTracker.clear();
        this.alertAggregator.clear();
        this.statsAggregator = new StatsAggregator(currentSession.getId(), localAddressConfig);

        // Save session header in SQLite
        sqliteRepository.saveSession(currentSession);

        // 1. Capture producer thread
        captureWorker = new Thread(this::runCaptureLoop, "NetGuard-CaptureWorker");
        captureWorker.setDaemon(true);

        // 2. Parsing and detection consumer thread
        processingWorker = new Thread(this::runProcessingLoop, "NetGuard-ProcessingWorker");
        processingWorker.setDaemon(true);

        // 3. Batch timer scheduler for regular UI flushes (~200 ms)
        batchScheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "NetGuard-BatchScheduler");
            t.setDaemon(true);
            return t;
        });
        batchScheduler.scheduleWithFixedDelay(this::flushBatch,
                BATCH_FLUSH_INTERVAL_MS, BATCH_FLUSH_INTERVAL_MS, TimeUnit.MILLISECONDS);

        changeState(CaptureState.RUNNING);
        captureWorker.start();
        processingWorker.start();
        log.info("Capture pipeline running for session '{}'", currentSession.getId());
    }

    private void runCaptureLoop() {
        while (state.get() == CaptureState.RUNNING && currentSource != null && currentSource.isOpen()) {
            try {
                RawPacket raw = currentSource.nextPacket();
                if (raw != null) {
                    // Offer to ingress queue with overflow drop policy
                    boolean accepted = ingressQueue.offer(raw);
                    if (!accepted) {
                        // Ingress queue full; drop packet to prevent unlimited memory backlog
                        applicationDrops.incrementAndGet();
                        if (statsAggregator != null) {
                            statsAggregator.incrementAppDrops();
                        }
                    }
                } else {
                    // Source reached EOF or timeout
                    if (currentSource instanceof DemoCaptureSource) {
                        log.info("Demo / PCAP source reached end of stream.");
                        break;
                    }
                }
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                break;
            } catch (Exception e) {
                log.error("Exception in capture loop: {}", e.getMessage());
                break;
            }
        }

        // If capture loop reached EOF (e.g. demo mode), wait for ingress queue to be processed
        while (!ingressQueue.isEmpty() && state.get() == CaptureState.RUNNING) {
            try {
                Thread.sleep(50);
            } catch (InterruptedException ie) {
                break;
            }
        }

        // If capture loop exited on its own (e.g. demo EOF), initiate stop
        if (state.get() == CaptureState.RUNNING) {
            stopCapture();
        }
    }

    private void runProcessingLoop() {
        while (state.get() == CaptureState.RUNNING || !ingressQueue.isEmpty()) {
            try {
                RawPacket raw = ingressQueue.poll(100, TimeUnit.MILLISECONDS);
                if (raw == null) {
                    continue;
                }

                long packetId = packetSequence.incrementAndGet();

                // 1. Parse packet safely
                PacketRecord packet = PacketParser.parse(
                        packetId,
                        currentSession.getId(),
                        raw.getTimestamp(),
                        raw.getData(),
                        raw.getWireLength(),
                        raw.getLinkType()
                );

                // Attach traffic direction relative to configured monitored host
                com.netguard.model.TrafficDirection direction = localAddressConfig.classifyDirection(packet.getSourceIp(), packet.getDestIp());
                if (packet.getTrafficDirection() != direction) {
                    packet = packet.toBuilder().trafficDirection(direction).build();
                }

                // 2. Stateful TCP stream reassembly
                streamReassembler.processPacket(packet);

                // 2b. Track conversations, host profiles, and passive DNS
                conversationTracker.processPacket(packet);
                hostProfileTracker.processPacket(packet);
                dnsTracker.processPacket(packet);

                // 3. Run defensive security detectors
                List<Alert> alerts = detectionEngine.analyze(packet);
                for (Alert a : alerts) {
                    alertAggregator.processAlert(a);
                }

                // 4. Update aggregated stats
                statsAggregator.recordPacket(packet);
                for (Alert a : alerts) {
                    statsAggregator.recordAlert(a);
                }

                // 5. Accumulate for batch persistence and UI
                pendingPackets.add(packet);
                if (!alerts.isEmpty()) {
                    pendingAlerts.addAll(alerts);
                }

            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                break;
            } catch (Exception e) {
                log.error("Unexpected error in processing loop: {}", e.getMessage(), e);
            }
        }
    }

    private void flushBatch() {
        if (!isFlushing.compareAndSet(false, true)) {
            return; // Previous flush still running
        }

        try {
            List<PacketRecord> batchPackets = new ArrayList<>();
            List<Alert> batchAlerts = new ArrayList<>();

            synchronized (pendingPackets) {
                if (!pendingPackets.isEmpty()) {
                    batchPackets.addAll(pendingPackets);
                    pendingPackets.clear();
                }
            }
            synchronized (pendingAlerts) {
                if (!pendingAlerts.isEmpty()) {
                    batchAlerts.addAll(pendingAlerts);
                    pendingAlerts.clear();
                }
            }

            if (batchPackets.isEmpty() && batchAlerts.isEmpty()) {
                return;
            }

            // Persist metadata to SQLite outside UI thread
            sqliteRepository.savePacketsBatch(batchPackets);
            sqliteRepository.saveAlerts(batchAlerts);

            long nativeDrops = (currentSource != null) ? currentSource.getNativeDropCount() : 0;
            long appDrops = applicationDrops.get();
            statsAggregator.setDrops(nativeDrops, appDrops);

            SessionSnapshot snapshot = statsAggregator.snapshot();

            // Notify UI listener in bounded batch
            if (batchListener != null) {
                batchListener.onBatch(batchPackets, batchAlerts, snapshot);
            }
        } catch (Exception e) {
            log.error("Error during batch flush: {}", e.getMessage(), e);
        } finally {
            isFlushing.set(false);
        }
    }

    /**
     * Stops the active capture session and closes resources safely.
     */
    public synchronized void stopCapture() {
        if (state.get() != CaptureState.RUNNING && state.get() != CaptureState.STARTING && state.get() != CaptureState.ERROR) {
            return;
        }

        changeState(CaptureState.STOPPING);
        log.info("Stopping capture pipeline...");

        try {
            // Allow ingress queue to drain
            long waitStart = System.currentTimeMillis();
            while (!ingressQueue.isEmpty() && System.currentTimeMillis() - waitStart < 2000) {
                try { Thread.sleep(20); } catch (InterruptedException ignored) { break; }
            }
            ingressQueue.clear();

            // Stop capture source
            if (currentSource != null) {
                currentSource.close();
            }

            // Interrupt worker threads
            if (captureWorker != null) {
                captureWorker.interrupt();
            }
            if (processingWorker != null) {
                processingWorker.interrupt();
            }

            // Wait briefly for workers to finish
            if (captureWorker != null) {
                try { captureWorker.join(500); } catch (InterruptedException ignored) {}
            }
            if (processingWorker != null) {
                try { processingWorker.join(1000); } catch (InterruptedException ignored) {}
            }

            // Shutdown batch scheduler and do final flush
            if (batchScheduler != null) {
                batchScheduler.shutdown();
                try { batchScheduler.awaitTermination(500, TimeUnit.MILLISECONDS); } catch (InterruptedException ignored) {}
            }

            flushBatch();

            // Update session final stats in SQLite
            if (currentSession != null && statsAggregator != null) {
                SessionSnapshot finalSnap = statsAggregator.snapshot();
                Session updated = currentSession.withEndTime(
                        Instant.now(),
                        finalSnap.getTotalPackets(),
                        finalSnap.getTotalBytes(),
                        finalSnap.getTotalAlerts(),
                        finalSnap.getNativeDrops() + finalSnap.getAppDrops()
                );
                sqliteRepository.saveSession(updated);
                this.currentSession = updated;
            }

            // Save conversation flows and host profiles to SQLite
            if (currentSession != null && sqliteRepository != null) {
                sqliteRepository.saveConversations(currentSession.getId(), conversationTracker.getConversations());
                sqliteRepository.saveHostProfiles(currentSession.getId(), hostProfileTracker.getHostProfiles());
            }

            changeState(CaptureState.IDLE);
            log.info("Capture stopped cleanly.");
        } catch (Exception e) {
            changeState(CaptureState.ERROR);
            log.error("Error stopping capture: {}", e.getMessage(), e);
        }
    }
}
