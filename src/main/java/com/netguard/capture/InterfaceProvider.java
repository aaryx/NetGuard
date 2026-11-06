package com.netguard.capture;

import com.netguard.model.NetworkInterfaceInfo;
import org.pcap4j.core.PcapAddress;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.Pcaps;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Discovers and queries network adapters using Pcap4J native bindings,
 * with comprehensive defensive error handling for missing native libraries or insufficient privileges.
 */
public final class InterfaceProvider {
    private static final Logger log = LoggerFactory.getLogger(InterfaceProvider.class);

    private InterfaceProvider() {}

    /**
     * Checks if native packet capture has been explicitly disabled (e.g. for deterministic testing or non-root environments).
     */
    public static boolean isNativeCaptureDisabled() {
        return Boolean.getBoolean("netguard.disableNativeCapture");
    }

    /**
     * Checks if native packet capture library (libpcap/Npcap) is installed and loadable.
     */
    public static boolean isNativeCaptureAvailable() {
        if (isNativeCaptureDisabled()) {
            return false;
        }
        try {
            Pcaps.findAllDevs();
            return true;
        } catch (Throwable t) {
            log.debug("Native packet capture is not available: {}", t.getMessage());
            return false;
        }
    }

    /**
     * Enumerates available network interfaces.
     * Returns an empty list or explains native capture error in logs without throwing exceptions.
     */
    public static List<NetworkInterfaceInfo> getAvailableInterfaces() {
        if (isNativeCaptureDisabled()) {
            log.debug("Native packet capture is disabled by system property 'netguard.disableNativeCapture'.");
            return Collections.emptyList();
        }
        List<NetworkInterfaceInfo> result = new ArrayList<>();
        try {
            List<PcapNetworkInterface> allDevs = Pcaps.findAllDevs();
            if (allDevs != null) {
                for (PcapNetworkInterface dev : allDevs) {
                    List<String> ipList = new ArrayList<>();
                    if (dev.getAddresses() != null) {
                        for (PcapAddress addr : dev.getAddresses()) {
                            InetAddress inet = addr.getAddress();
                            if (inet != null) {
                                ipList.add(inet.getHostAddress());
                            }
                        }
                    }

                    String macStr = "N/A";
                    try {
                        byte[] linkAddrs = dev.getLinkLayerAddresses().isEmpty() ? null
                                : dev.getLinkLayerAddresses().get(0).getAddress();
                        if (linkAddrs != null && linkAddrs.length == 6) {
                            macStr = String.format("%02x:%02x:%02x:%02x:%02x:%02x",
                                    linkAddrs[0], linkAddrs[1], linkAddrs[2], linkAddrs[3], linkAddrs[4], linkAddrs[5]);
                        }
                    } catch (Exception ignored) {}

                    NetworkInterfaceInfo info = new NetworkInterfaceInfo(
                            dev.getName(),
                            dev.getDescription(),
                            ipList,
                            macStr,
                            dev.isLoopBack(),
                            dev.isRunning()
                    );
                    result.add(info);
                }
            }
        } catch (Throwable t) {
            log.warn("Failed to enumerate network interfaces via Pcap4J: {}. Ensure Npcap (Windows) or libpcap (Linux/macOS) is installed.", t.getMessage());
        }
        return Collections.unmodifiableList(result);
    }
}
