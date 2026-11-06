package com.netguard.config;

import com.netguard.model.AddressScope;
import com.netguard.model.NetworkInterfaceInfo;
import com.netguard.model.TrafficDirection;

import java.net.InetAddress;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Thread-safe configuration tracking monitored host ownership and addresses.
 *
 * Distinguishes host ownership (addresses belonging to this monitored computer)
 * from address scope (private/public/link-local/loopback), enabling accurate
 * traffic direction classification across live capture, demo mode, and imported PCAPs.
 */
public final class LocalAddressConfig {

    private final Set<String> localIps = ConcurrentHashMap.newKeySet();
    private final List<Runnable> changeListeners = new CopyOnWriteArrayList<>();

    public LocalAddressConfig() {}

    public LocalAddressConfig(Collection<String> initialAddresses) {
        setLocalAddresses(initialAddresses);
    }

    public void addChangeListener(Runnable listener) {
        if (listener != null) {
            changeListeners.add(listener);
        }
    }

    public void removeChangeListener(Runnable listener) {
        changeListeners.remove(listener);
    }

    private void notifyListeners() {
        for (Runnable r : changeListeners) {
            try {
                r.run();
            } catch (Exception ignored) {}
        }
    }

    public static String normalizeIp(String ip) {
        if (ip == null) return "";
        String clean = ip.trim();
        int zone = clean.indexOf('%');
        if (zone >= 0) {
            clean = clean.substring(0, zone);
        }
        try {
            return InetAddress.getByName(clean).getHostAddress().toLowerCase(Locale.ROOT);
        } catch (Exception e) {
            return clean.toLowerCase(Locale.ROOT);
        }
    }

    public void addLocalAddress(String ip) {
        if (ip != null && !ip.isBlank()) {
            localIps.add(normalizeIp(ip));
            notifyListeners();
        }
    }

    public void removeLocalAddress(String ip) {
        if (ip != null) {
            localIps.remove(normalizeIp(ip));
            notifyListeners();
        }
    }

    public void setLocalAddresses(Collection<String> ips) {
        localIps.clear();
        if (ips != null) {
            for (String ip : ips) {
                if (ip != null && !ip.isBlank()) {
                    localIps.add(normalizeIp(ip));
                }
            }
        }
        notifyListeners();
    }

    public Set<String> getLocalAddresses() {
        return Collections.unmodifiableSet(new HashSet<>(localIps));
    }

    public boolean isMonitoredHost(String ip) {
        if (ip == null || ip.isBlank()) return false;
        String norm = normalizeIp(ip);
        if (localIps.contains(norm)) {
            return true;
        }
        // Loopback is always considered local host
        return "127.0.0.1".equals(norm) || "::1".equals(norm) || "0:0:0:0:0:0:0:1".equals(norm);
    }

    /**
     * Configures local addresses automatically from the selected network interface.
     */
    public void configureFromInterface(NetworkInterfaceInfo iface) {
        localIps.clear();
        if (iface != null && iface.getIpAddresses() != null) {
            for (String ip : iface.getIpAddresses()) {
                if (ip != null && !ip.isBlank()) {
                    localIps.add(normalizeIp(ip));
                }
            }
        }
        notifyListeners();
    }

    /**
     * Configures default monitored host IP for Demo Mode replay.
     */
    public void configureForDemo() {
        setLocalAddresses(List.of("192.168.1.100", "10.0.0.1", "127.0.0.1", "::1"));
    }

    /**
     * Classifies traffic direction for a packet with given source and destination IPs.
     */
    public TrafficDirection classifyDirection(String srcIp, String dstIp) {
        if (srcIp == null || dstIp == null || srcIp.isBlank() || dstIp.isBlank()) {
            return TrafficDirection.TRANSIT_OR_UNKNOWN;
        }

        boolean srcMonitored = isMonitoredHost(srcIp);
        boolean dstMonitored = isMonitoredHost(dstIp);

        if (srcMonitored && dstMonitored) {
            return TrafficDirection.LOCAL_TO_LOCAL;
        }
        if (srcMonitored && !dstMonitored) {
            return TrafficDirection.OUTGOING;
        }
        if (!srcMonitored && dstMonitored) {
            return TrafficDirection.INCOMING;
        }

        // When no specific local host is configured (e.g. fresh PCAP import before user selects local host),
        // fallback to scope-based directionality heuristic:
        if (localIps.isEmpty()) {
            AddressScope srcScope = AddressScope.classify(srcIp);
            AddressScope dstScope = AddressScope.classify(dstIp);

            boolean srcLocalNet = (srcScope != AddressScope.PUBLIC);
            boolean dstLocalNet = (dstScope != AddressScope.PUBLIC);

            if (srcLocalNet && dstLocalNet) {
                return TrafficDirection.LOCAL_TO_LOCAL;
            }
            if (srcLocalNet && !dstLocalNet) {
                return TrafficDirection.OUTGOING;
            }
            if (!srcLocalNet && dstLocalNet) {
                return TrafficDirection.INCOMING;
            }
        }

        return TrafficDirection.TRANSIT_OR_UNKNOWN;
    }
}
