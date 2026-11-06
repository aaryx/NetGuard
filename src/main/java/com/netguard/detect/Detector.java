package com.netguard.detect;

import com.netguard.model.Alert;
import com.netguard.model.PacketRecord;
import java.util.List;

/**
 * Extensible interface for passive, heuristic security detectors in NetGuard.
 */
public interface Detector {
    /**
     * Unique identifier for this detector.
     */
    String id();

    /**
     * Human-readable detector name.
     */
    String name();

    /**
     * Evaluates a packet and returns any generated defensive alerts.
     */
    List<Alert> analyze(PacketRecord packet);

    /**
     * Resets internal tracking state (called at session boundaries).
     */
    void reset();
}
