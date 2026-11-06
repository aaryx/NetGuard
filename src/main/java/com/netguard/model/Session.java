package com.netguard.model;

import java.time.Instant;
import java.util.Objects;

/**
 * Immutable model representing a packet capture session and its metadata.
 */
public final class Session {
    public enum SourceType {
        LIVE("Live Adapter"),
        PCAP_FILE("Imported PCAP"),
        DEMO("Demo Simulation");

        private final String display;

        SourceType(String display) {
            this.display = display;
        }

        public String getDisplay() {
            return display;
        }
    }

    private final String id;
    private final String name;
    private final Instant startTime;
    private final Instant endTime;
    private final SourceType sourceType;
    private final String interfaceDescription;
    private final String bpfFilter;
    private final long packetCount;
    private final long byteCount;
    private final long alertCount;
    private final long dropCount;
    private final String configSnapshot;

    public Session(String id, String name, Instant startTime, Instant endTime,
                   SourceType sourceType, String interfaceDescription, String bpfFilter,
                   long packetCount, long byteCount, long alertCount, long dropCount,
                   String configSnapshot) {
        this.id = Objects.requireNonNull(id, "id cannot be null");
        this.name = Objects.requireNonNull(name, "name cannot be null");
        this.startTime = Objects.requireNonNull(startTime, "startTime cannot be null");
        this.endTime = endTime;
        this.sourceType = Objects.requireNonNull(sourceType, "sourceType cannot be null");
        this.interfaceDescription = interfaceDescription != null ? interfaceDescription : "N/A";
        this.bpfFilter = bpfFilter != null ? bpfFilter : "";
        this.packetCount = packetCount;
        this.byteCount = byteCount;
        this.alertCount = alertCount;
        this.dropCount = dropCount;
        this.configSnapshot = configSnapshot != null ? configSnapshot : "{}";
    }

    public String getId() {
        return id;
    }

    public String getName() {
        return name;
    }

    public Instant getStartTime() {
        return startTime;
    }

    public Instant getEndTime() {
        return endTime;
    }

    public SourceType getSourceType() {
        return sourceType;
    }

    public String getInterfaceDescription() {
        return interfaceDescription;
    }

    public String getBpfFilter() {
        return bpfFilter;
    }

    public long getPacketCount() {
        return packetCount;
    }

    public long getByteCount() {
        return byteCount;
    }

    public long getAlertCount() {
        return alertCount;
    }

    public long getDropCount() {
        return dropCount;
    }

    public String getConfigSnapshot() {
        return configSnapshot;
    }

    public Session withEndTime(Instant endTime, long packetCount, long byteCount, long alertCount, long dropCount) {
        return new Session(this.id, this.name, this.startTime, endTime, this.sourceType,
                this.interfaceDescription, this.bpfFilter, packetCount, byteCount, alertCount, dropCount, this.configSnapshot);
    }

    @Override
    public String toString() {
        return String.format("Session[%s '%s', source=%s, packets=%d, alerts=%d]",
                id, name, sourceType, packetCount, alertCount);
    }
}
