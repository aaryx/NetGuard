package com.netguard.capture;

import java.time.Instant;
import java.util.Objects;

/**
 * Low-level raw packet container emitted by capture sources before parsing.
 */
public final class RawPacket {
    private final Instant timestamp;
    private final byte[] data;
    private final int wireLength;
    private final int linkType;

    public RawPacket(Instant timestamp, byte[] data, int wireLength, int linkType) {
        this.timestamp = Objects.requireNonNull(timestamp, "timestamp cannot be null");
        this.data = data != null ? data.clone() : new byte[0];
        this.wireLength = wireLength > 0 ? wireLength : this.data.length;
        this.linkType = linkType;
    }

    public Instant getTimestamp() {
        return timestamp;
    }

    public byte[] getData() {
        return data.clone();
    }

    public int getCapturedLength() {
        return data.length;
    }

    public int getWireLength() {
        return wireLength;
    }

    public int getLinkType() {
        return linkType;
    }
}
