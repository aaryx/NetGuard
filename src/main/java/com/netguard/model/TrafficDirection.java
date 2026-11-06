package com.netguard.model;

/**
 * Classifies packet flow direction relative to the monitored computer or local network adapter.
 */
public enum TrafficDirection {
    INCOMING("Incoming"),
    OUTGOING("Outgoing"),
    LOCAL_TO_LOCAL("Local-to-Local"),
    TRANSIT_OR_UNKNOWN("Transit / Other");

    private final String label;

    TrafficDirection(String label) {
        this.label = label;
    }

    public String getLabel() {
        return label;
    }

    public String getDisplay() {
        return label;
    }

    @Override
    public String toString() {
        return label;
    }
}
