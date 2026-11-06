package com.netguard.capture;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Replays packets from an embedded or external PCAP file at a controlled pace.
 * Requires NO administrator privileges, NO native capture drivers, and generates NO network traffic.
 */
public final class DemoCaptureSource implements CaptureSource {
    private static final Logger log = LoggerFactory.getLogger(DemoCaptureSource.class);

    private final byte[] pcapData;
    private final File pcapFile;
    private final int delayMillis;
    private final AtomicBoolean open = new AtomicBoolean(false);
    private List<RawPacket> packets = new ArrayList<>();
    private int currentIndex = 0;
    private int linkType = PcapFileService.DLT_EN10MB;

    public DemoCaptureSource(byte[] pcapData, int delayMillis) {
        this.pcapData = pcapData;
        this.pcapFile = null;
        this.delayMillis = delayMillis;
    }

    public DemoCaptureSource(File pcapFile, int delayMillis) {
        this.pcapData = null;
        this.pcapFile = pcapFile;
        this.delayMillis = delayMillis;
    }

    public DemoCaptureSource(List<RawPacket> packets, int delayMillis) {
        this.pcapData = null;
        this.pcapFile = null;
        this.delayMillis = delayMillis;
        if (packets != null) {
            this.packets = new ArrayList<>(packets);
        }
    }

    @Override
    public synchronized void open() {
        if (open.get()) return;

        if (!packets.isEmpty()) {
            open.set(true);
            log.info("Loaded {} custom packets into DemoCaptureSource", packets.size());
            return;
        }

        try {
            InputStream in;
            if (pcapData != null) {
                in = new ByteArrayInputStream(pcapData);
            } else if (pcapFile != null && pcapFile.exists()) {
                in = new FileInputStream(pcapFile);
            } else {
                // Fallback to classpath resource
                in = getClass().getResourceAsStream("/sample.pcap");
                if (in == null) {
                    throw new IllegalStateException("Sample PCAP resource /sample.pcap not found!");
                }
            }

            try (in) {
                PcapFileService.PcapHeader header = PcapFileService.readHeader(in);
                this.linkType = header.getLinkType();
                this.packets.clear();
                RawPacket pkt;
                while ((pkt = PcapFileService.readPacket(in, header)) != null) {
                    packets.add(pkt);
                }
            }
            log.info("Loaded {} packets into DemoCaptureSource", packets.size());
            this.currentIndex = 0;
            this.open.set(true);
        } catch (Exception e) {
            log.error("Failed to open Demo capture source: {}", e.getMessage(), e);
            throw new RuntimeException("Could not load demo PCAP data: " + e.getMessage(), e);
        }
    }

    @Override
    public synchronized RawPacket nextPacket() throws InterruptedException {
        if (!open.get() || packets.isEmpty()) {
            return null;
        }

        if (currentIndex >= packets.size()) {
            // End of demo capture stream
            return null;
        }

        if (delayMillis > 0) {
            Thread.sleep(delayMillis);
        }

        if (!open.get()) {
            return null;
        }

        return packets.get(currentIndex++);
    }

    @Override
    public boolean isOpen() {
        return open.get();
    }

    @Override
    public int getLinkType() {
        return linkType;
    }

    @Override
    public long getNativeDropCount() {
        return 0; // Demo mode does not drop native packets
    }

    public synchronized void reset() {
        this.currentIndex = 0;
    }

    @Override
    public synchronized void close() {
        open.set(false);
    }
}
