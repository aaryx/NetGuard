package com.netguard.model;

import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Immutable metadata representing a network interface.
 */
public final class NetworkInterfaceInfo {
    private final String name;
    private final String description;
    private final List<String> ipAddresses;
    private final String macAddress;
    private final boolean loopback;
    private final boolean up;

    public NetworkInterfaceInfo(String name, String description, List<String> ipAddresses,
                                String macAddress, boolean loopback, boolean up) {
        this.name = Objects.requireNonNull(name, "name cannot be null");
        this.description = (description != null && !description.isBlank()) ? description : name;
        this.ipAddresses = ipAddresses != null ? List.copyOf(ipAddresses) : Collections.emptyList();
        this.macAddress = macAddress != null ? macAddress : "N/A";
        this.loopback = loopback;
        this.up = up;
    }

    public String getName() {
        return name;
    }

    public String getDescription() {
        return description;
    }

    public List<String> getIpAddresses() {
        return ipAddresses;
    }

    public String getMacAddress() {
        return macAddress;
    }

    public boolean isLoopback() {
        return loopback;
    }

    public boolean isUp() {
        return up;
    }

    /**
     * Friendly display string for UI selectors.
     */
    public String getDisplayLabel() {
        StringBuilder sb = new StringBuilder();
        sb.append(description);
        if (!ipAddresses.isEmpty()) {
            sb.append(" (").append(String.join(", ", ipAddresses)).append(")");
        } else if (loopback) {
            sb.append(" [Loopback]");
        }
        return sb.toString();
    }

    @Override
    public String toString() {
        return getDisplayLabel();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof NetworkInterfaceInfo that)) return false;
        return loopback == that.loopback && up == that.up && name.equals(that.name)
                && description.equals(that.description) && ipAddresses.equals(that.ipAddresses)
                && macAddress.equals(that.macAddress);
    }

    @Override
    public int hashCode() {
        return Objects.hash(name, description, ipAddresses, macAddress, loopback, up);
    }
}
