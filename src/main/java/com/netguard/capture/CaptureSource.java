package com.netguard.capture;

import java.io.Closeable;
import java.io.IOException;

/**
 * Interface representing an abstraction over packet capture sources
 * (live adapter, PCAP file, or demo replay).
 */
public interface CaptureSource extends Closeable {
    /**
     * Initializes and opens the capture source.
     */
    void open() throws IOException;

    /**
     * Reads the next raw packet. Returns null if capture reached end or timed out without packet.
     */
    RawPacket nextPacket() throws IOException, InterruptedException;

    /**
     * Returns whether the source is open and actively reading.
     */
    boolean isOpen();

    /**
     * Returns the underlying link layer type (e.g. 1 for DLT_EN10MB Ethernet).
     */
    int getLinkType();

    /**
     * Returns the count of packets dropped by the native capture system (if available).
     */
    long getNativeDropCount();

    @Override
    void close();
}
