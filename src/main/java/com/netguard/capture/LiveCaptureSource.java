package com.netguard.capture;

import org.pcap4j.core.*;
import org.pcap4j.core.PcapNetworkInterface.PromiscuousMode;
import org.pcap4j.packet.Packet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Live packet capture source backed by Pcap4J native bindings.
 * Default capture uses non-promiscuous mode.
 */
public final class LiveCaptureSource implements CaptureSource {
    private static final Logger log = LoggerFactory.getLogger(LiveCaptureSource.class);

    private static final int SNAPLEN = 65536;
    private static final int TIMEOUT_MILLIS = 200;

    private final String interfaceName;
    private final String bpfFilter;
    private final boolean promiscuous;
    private final AtomicBoolean open = new AtomicBoolean(false);

    private PcapHandle handle;
    private int linkType = PcapFileService.DLT_EN10MB;

    public LiveCaptureSource(String interfaceName, String bpfFilter, boolean promiscuous) {
        this.interfaceName = interfaceName;
        this.bpfFilter = bpfFilter != null ? bpfFilter.trim() : "";
        this.promiscuous = promiscuous;
    }

    /**
     * Compiles and validates a BPF filter string against a specific link type or interface.
     * Returns null if valid, or an error description string if invalid.
     */
    public static String validateBpf(String filter, int linkType) {
        if (filter == null || filter.trim().isEmpty()) {
            return null; // Empty filter is always valid (captures all)
        }
        if (InterfaceProvider.isNativeCaptureDisabled()) {
            return "Native packet capture is disabled (cannot compile BPF filter)";
        }
        try {
            // Validate via Pcap4J compilation
            PcapHandle dummy = Pcaps.openDead(org.pcap4j.packet.namednumber.DataLinkType.EN10MB, SNAPLEN);
            try {
                dummy.compileFilter(filter, BpfProgram.BpfCompileMode.OPTIMIZE, PcapHandle.PCAP_NETMASK_UNKNOWN);
                return null;
            } finally {
                dummy.close();
            }
        } catch (Throwable t) {
            return t.getMessage();
        }
    }

    @Override
    public synchronized void open() throws IOException {
        if (open.get()) return;

        if (InterfaceProvider.isNativeCaptureDisabled()) {
            throw new IOException("Native packet capture is disabled or unavailable on this system.");
        }

        try {
            PcapNetworkInterface nif = Pcaps.getDevByName(interfaceName);
            if (nif == null) {
                throw new IOException("Network interface not found: " + interfaceName);
            }

            PromiscuousMode mode = promiscuous ? PromiscuousMode.PROMISCUOUS : PromiscuousMode.NONPROMISCUOUS;
            this.handle = nif.openLive(SNAPLEN, mode, TIMEOUT_MILLIS);

            if (bpfFilter != null && !bpfFilter.isEmpty()) {
                log.info("Applying BPF filter: '{}' on interface {}", bpfFilter, interfaceName);
                handle.setFilter(bpfFilter, BpfProgram.BpfCompileMode.OPTIMIZE);
            }

            this.linkType = handle.getDlt().value().intValue();
            this.open.set(true);
            log.info("Live capture opened on {} (promiscuous={}, linkType={})", interfaceName, promiscuous, linkType);
        } catch (PcapNativeException pne) {
            String msg = "Pcap native error on " + interfaceName + ": " + pne.getMessage();
            log.error(msg, pne);
            throw new IOException(msg, pne);
        } catch (UnsatisfiedLinkError ule) {
            String msg = "Native capture library (Npcap on Windows / libpcap on Linux) is not available: " + ule.getMessage();
            log.error(msg, ule);
            throw new IOException(msg, ule);
        } catch (Throwable t) {
            log.error("Failed to start live capture on {}: {}", interfaceName, t.getMessage(), t);
            throw new IOException("Failed to start capture: " + t.getMessage(), t);
        }
    }

    @Override
    public RawPacket nextPacket() throws IOException, InterruptedException {
        if (!open.get() || handle == null) {
            return null;
        }

        try {
            Packet packet = handle.getNextPacket();
            if (packet == null) {
                return null; // Read timeout with no packet
            }

            java.sql.Timestamp sqlTs = handle.getTimestamp();
            Instant ts = (sqlTs != null) ? sqlTs.toInstant() : Instant.now();

            byte[] raw = packet.getRawData();
            int wireLen = raw.length;
            if (handle.getOriginalLength() > 0) {
                wireLen = handle.getOriginalLength();
            }

            return new RawPacket(ts, raw, wireLen, linkType);
        } catch (NotOpenException noe) {
            open.set(false);
            return null;
        } catch (Exception e) {
            if (!open.get()) return null;
            throw new IOException("Error reading packet from live handle: " + e.getMessage(), e);
        }
    }

    @Override
    public boolean isOpen() {
        return open.get() && handle != null && handle.isOpen();
    }

    @Override
    public int getLinkType() {
        return linkType;
    }

    @Override
    public long getNativeDropCount() {
        if (handle != null && handle.isOpen()) {
            try {
                PcapStat stat = handle.getStats();
                if (stat != null) {
                    return stat.getNumPacketsDropped();
                }
            } catch (Exception ignored) {}
        }
        return 0;
    }

    @Override
    public synchronized void close() {
        if (open.get()) {
            open.set(false);
            if (handle != null) {
                try {
                    handle.close();
                } catch (Exception e) {
                    log.debug("Exception closing PcapHandle: {}", e.getMessage());
                }
            }
            log.info("Live capture closed on {}", interfaceName);
        }
    }
}
