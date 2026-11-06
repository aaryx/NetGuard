package com.netguard.model;

/**
 * Alert severity levels for defensive detection findings.
 */
public enum Severity {
    CRITICAL("Critical", "#b91c1c", 4),
    HIGH("High", "#ef4444", 3),
    MEDIUM("Medium", "#f59e0b", 2),
    LOW("Low", "#3b82f6", 1),
    INFO("Info", "#64748b", 0);

    private final String label;
    private final String colorHex;
    private final int rank;

    Severity(String label, String colorHex, int rank) {
        this.label = label;
        this.colorHex = colorHex;
        this.rank = rank;
    }

    public String getLabel() {
        return label;
    }

    public String getColorHex() {
        return colorHex;
    }

    public int getRank() {
        return rank;
    }

    @Override
    public String toString() {
        return label;
    }
}
