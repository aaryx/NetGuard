package com.netguard.storage;

import com.netguard.config.AppSettings;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Properties;

/**
 * Persists and loads user application settings using a standard properties file.
 */
public final class SettingsRepository {
    private static final Logger log = LoggerFactory.getLogger(SettingsRepository.class);

    private final Path settingsFile;

    public SettingsRepository() {
        this(com.netguard.config.DataDirectoryConfig.resolveDataFile("settings.properties"));
    }

    public SettingsRepository(Path settingsFile) {
        this.settingsFile = settingsFile;
    }

    public synchronized AppSettings load() {
        AppSettings settings = new AppSettings();
        if (!Files.exists(settingsFile)) {
            return settings;
        }

        Properties props = new Properties();
        try (InputStream in = Files.newInputStream(settingsFile)) {
            props.load(in);

            if (props.containsKey("maskCredentials")) {
                settings.setMaskCredentials(Boolean.parseBoolean(props.getProperty("maskCredentials")));
            }
            if (props.containsKey("maxPacketTableRows")) {
                settings.setMaxPacketTableRows(Integer.parseInt(props.getProperty("maxPacketTableRows")));
            }
            if (props.containsKey("maxStreamRetentionBytes")) {
                settings.setMaxStreamRetentionBytes(Integer.parseInt(props.getProperty("maxStreamRetentionBytes")));
            }
            if (props.containsKey("portScanThreshold")) {
                settings.setPortScanThreshold(Integer.parseInt(props.getProperty("portScanThreshold")));
            }
            if (props.containsKey("portScanWindowSeconds")) {
                settings.setPortScanWindowSeconds(Integer.parseInt(props.getProperty("portScanWindowSeconds")));
            }
            if (props.containsKey("synFloodThreshold")) {
                settings.setSynFloodThreshold(Integer.parseInt(props.getProperty("synFloodThreshold")));
            }
            if (props.containsKey("synFloodWindowSeconds")) {
                settings.setSynFloodWindowSeconds(Integer.parseInt(props.getProperty("synFloodWindowSeconds")));
            }
            if (props.containsKey("dnsLabelLengthThreshold")) {
                settings.setDnsLabelLengthThreshold(Integer.parseInt(props.getProperty("dnsLabelLengthThreshold")));
            }
            if (props.containsKey("dnsEntropyThreshold")) {
                settings.setDnsEntropyThreshold(Double.parseDouble(props.getProperty("dnsEntropyThreshold")));
            }
            if (props.containsKey("dnsTxtQueryThreshold")) {
                settings.setDnsTxtQueryThreshold(Integer.parseInt(props.getProperty("dnsTxtQueryThreshold")));
            }
            if (props.containsKey("dnsFailureBurstThreshold")) {
                settings.setDnsFailureBurstThreshold(Integer.parseInt(props.getProperty("dnsFailureBurstThreshold")));
            }
            if (props.containsKey("tcpRetransmissionThreshold")) {
                settings.setTcpRetransmissionThreshold(Integer.parseInt(props.getProperty("tcpRetransmissionThreshold")));
            }
            if (props.containsKey("excessiveFanOutThreshold")) {
                settings.setExcessiveFanOutThreshold(Integer.parseInt(props.getProperty("excessiveFanOutThreshold")));
            }
            if (props.containsKey("volumeSpikeMultiplier")) {
                settings.setVolumeSpikeMultiplier(Double.parseDouble(props.getProperty("volumeSpikeMultiplier")));
            }
            if (props.containsKey("consentAccepted")) {
                settings.setConsentAccepted(Boolean.parseBoolean(props.getProperty("consentAccepted")));
            }

            for (String key : props.stringPropertyNames()) {
                if (key.startsWith("detector.")) {
                    String detId = key.substring("detector.".length());
                    settings.setDetectorEnabled(detId, Boolean.parseBoolean(props.getProperty(key)));
                }
            }
        } catch (Exception e) {
            log.warn("Failed to load settings from {}: {}", settingsFile, e.getMessage());
        }

        return settings;
    }

    public synchronized void save(AppSettings settings) {
        try {
            if (settingsFile.getParent() != null) {
                Files.createDirectories(settingsFile.getParent());
            }

            Properties props = new Properties();
            props.setProperty("maskCredentials", String.valueOf(settings.isMaskCredentials()));
            props.setProperty("maxPacketTableRows", String.valueOf(settings.getMaxPacketTableRows()));
            props.setProperty("maxStreamRetentionBytes", String.valueOf(settings.getMaxStreamRetentionBytes()));
            props.setProperty("portScanThreshold", String.valueOf(settings.getPortScanThreshold()));
            props.setProperty("portScanWindowSeconds", String.valueOf(settings.getPortScanWindowSeconds()));
            props.setProperty("synFloodThreshold", String.valueOf(settings.getSynFloodThreshold()));
            props.setProperty("synFloodWindowSeconds", String.valueOf(settings.getSynFloodWindowSeconds()));
            props.setProperty("dnsLabelLengthThreshold", String.valueOf(settings.getDnsLabelLengthThreshold()));
            props.setProperty("dnsEntropyThreshold", String.valueOf(settings.getDnsEntropyThreshold()));
            props.setProperty("dnsTxtQueryThreshold", String.valueOf(settings.getDnsTxtQueryThreshold()));
            props.setProperty("dnsFailureBurstThreshold", String.valueOf(settings.getDnsFailureBurstThreshold()));
            props.setProperty("tcpRetransmissionThreshold", String.valueOf(settings.getTcpRetransmissionThreshold()));
            props.setProperty("excessiveFanOutThreshold", String.valueOf(settings.getExcessiveFanOutThreshold()));
            props.setProperty("volumeSpikeMultiplier", String.valueOf(settings.getVolumeSpikeMultiplier()));
            props.setProperty("consentAccepted", String.valueOf(settings.isConsentAccepted()));

            for (var entry : settings.getDetectorToggles().entrySet()) {
                props.setProperty("detector." + entry.getKey(), String.valueOf(entry.getValue()));
            }

            try (OutputStream out = Files.newOutputStream(settingsFile)) {
                props.store(out, "NetGuard Configuration Settings");
            }
        } catch (Exception e) {
            log.error("Failed to save settings to {}: {}", settingsFile, e.getMessage());
        }
    }
}
