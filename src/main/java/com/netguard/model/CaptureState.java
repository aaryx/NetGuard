package com.netguard.model;

/**
 * Capture engine lifecycle states.
 */
public enum CaptureState {
    IDLE("Idle"),
    STARTING("Starting..."),
    RUNNING("Capturing"),
    STOPPING("Stopping..."),
    ERROR("Error");

    private final String display;

    CaptureState(String display) {
        this.display = display;
    }

    public String getDisplay() {
        return display;
    }
}
