package com.netguard.config;

import java.util.HashMap;
import java.util.Map;

/**
 * User-configurable NetGuard application and detector settings.
 */
public final class AppSettings {
    private boolean maskCredentials = true;
    private int maxPacketTableRows = 10_000;
    private int maxStreamRetentionBytes = 262_144; // 256 KB

    // Detector settings
    private int portScanThreshold = 20;
    private int portScanWindowSeconds = 10;
    private int synFloodThreshold = 100;
    private int synFloodWindowSeconds = 5;
    private int dnsLabelLengthThreshold = 50;
    private double dnsEntropyThreshold = 4.0;
    private int dnsTxtQueryThreshold = 30;

    // NetGuard 2.0 detector thresholds
    private int dnsFailureBurstThreshold = 5;
    private int tcpRetransmissionThreshold = 10;
    private int excessiveFanOutThreshold = 15;
    private double volumeSpikeMultiplier = 3.0;

    // Consent accepted flag
    private boolean consentAccepted = false;

    // Enabled status per detector ID
    private Map<String, Boolean> detectorToggles = new HashMap<>();

    public AppSettings() {
        detectorToggles.put("DET-CLEARTEXT-CRED", true);
        detectorToggles.put("DET-INSECURE-PROTO", true);
        detectorToggles.put("DET-WEAK-TLS", true);
        detectorToggles.put("DET-PORT-SCAN", true);
        detectorToggles.put("DET-ARP-SPOOF", true);
        detectorToggles.put("DET-SYN-FLOOD", true);
        detectorToggles.put("DET-DNS-ANOMALY", true);
        // NetGuard 2.0 Detectors
        detectorToggles.put("dns-failure-burst", true);
        detectorToggles.put("tcp-retransmission-spike", true);
        detectorToggles.put("excessive-fan-out", true);
        detectorToggles.put("traffic-volume-spike", true);
    }

    public boolean isMaskCredentials() { return maskCredentials; }
    public void setMaskCredentials(boolean maskCredentials) { this.maskCredentials = maskCredentials; }

    public int getMaxPacketTableRows() { return maxPacketTableRows; }
    public void setMaxPacketTableRows(int maxPacketTableRows) {
        if (maxPacketTableRows >= 500 && maxPacketTableRows <= 100_000) {
            this.maxPacketTableRows = maxPacketTableRows;
        }
    }

    public int getMaxStreamRetentionBytes() { return maxStreamRetentionBytes; }
    public void setMaxStreamRetentionBytes(int maxStreamRetentionBytes) {
        if (maxStreamRetentionBytes >= 16384 && maxStreamRetentionBytes <= 5242880) {
            this.maxStreamRetentionBytes = maxStreamRetentionBytes;
        }
    }

    public int getPortScanThreshold() { return portScanThreshold; }
    public void setPortScanThreshold(int portScanThreshold) {
        if (portScanThreshold >= 3 && portScanThreshold <= 1000) {
            this.portScanThreshold = portScanThreshold;
        }
    }

    public int getPortScanWindowSeconds() { return portScanWindowSeconds; }
    public void setPortScanWindowSeconds(int portScanWindowSeconds) {
        if (portScanWindowSeconds >= 1 && portScanWindowSeconds <= 300) {
            this.portScanWindowSeconds = portScanWindowSeconds;
        }
    }

    public int getSynFloodThreshold() { return synFloodThreshold; }
    public void setSynFloodThreshold(int synFloodThreshold) {
        if (synFloodThreshold >= 5 && synFloodThreshold <= 10_000) {
            this.synFloodThreshold = synFloodThreshold;
        }
    }

    public int getSynFloodWindowSeconds() { return synFloodWindowSeconds; }
    public void setSynFloodWindowSeconds(int synFloodWindowSeconds) {
        if (synFloodWindowSeconds >= 1 && synFloodWindowSeconds <= 120) {
            this.synFloodWindowSeconds = synFloodWindowSeconds;
        }
    }

    public int getDnsLabelLengthThreshold() { return dnsLabelLengthThreshold; }
    public void setDnsLabelLengthThreshold(int dnsLabelLengthThreshold) {
        if (dnsLabelLengthThreshold >= 10 && dnsLabelLengthThreshold <= 63) {
            this.dnsLabelLengthThreshold = dnsLabelLengthThreshold;
        }
    }

    public double getDnsEntropyThreshold() { return dnsEntropyThreshold; }
    public void setDnsEntropyThreshold(double dnsEntropyThreshold) {
        if (dnsEntropyThreshold >= 1.0 && dnsEntropyThreshold <= 8.0) {
            this.dnsEntropyThreshold = dnsEntropyThreshold;
        }
    }

    public int getDnsTxtQueryThreshold() { return dnsTxtQueryThreshold; }
    public void setDnsTxtQueryThreshold(int dnsTxtQueryThreshold) {
        if (dnsTxtQueryThreshold >= 3 && dnsTxtQueryThreshold <= 500) {
            this.dnsTxtQueryThreshold = dnsTxtQueryThreshold;
        }
    }

    public int getDnsFailureBurstThreshold() { return dnsFailureBurstThreshold; }
    public void setDnsFailureBurstThreshold(int v) {
        if (v >= 2 && v <= 100) this.dnsFailureBurstThreshold = v;
    }

    public int getTcpRetransmissionThreshold() { return tcpRetransmissionThreshold; }
    public void setTcpRetransmissionThreshold(int v) {
        if (v >= 3 && v <= 500) this.tcpRetransmissionThreshold = v;
    }

    public int getExcessiveFanOutThreshold() { return excessiveFanOutThreshold; }
    public void setExcessiveFanOutThreshold(int v) {
        if (v >= 5 && v <= 1000) this.excessiveFanOutThreshold = v;
    }

    public double getVolumeSpikeMultiplier() { return volumeSpikeMultiplier; }
    public void setVolumeSpikeMultiplier(double v) {
        if (v >= 1.5 && v <= 50.0) this.volumeSpikeMultiplier = v;
    }

    public boolean isConsentAccepted() { return consentAccepted; }
    public void setConsentAccepted(boolean consentAccepted) { this.consentAccepted = consentAccepted; }

    public Map<String, Boolean> getDetectorToggles() { return new HashMap<>(detectorToggles); }
    public void setDetectorEnabled(String detectorId, boolean enabled) {
        detectorToggles.put(detectorId, enabled);
    }
    public boolean isDetectorEnabled(String detectorId) {
        return detectorToggles.getOrDefault(detectorId, true);
    }
}
