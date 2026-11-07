package com.netguard;

import com.netguard.ui.MainApp;

/**
 * Main application launcher entry point.
 * This class does not extend {@link javafx.application.Application},
 * allowing JavaFX to start properly from standard classpath/JAR executions.
 */
public final class Launcher {
    public static final String VERSION = "2.0.0";

    private Launcher() {}

    public static void main(String[] args) {
        if (args != null) {
            for (String arg : args) {
                if ("--version".equalsIgnoreCase(arg) || "-v".equalsIgnoreCase(arg)) {
                    System.out.println("NetGuard version " + VERSION);
                    System.out.println("Local Network Packet Sniffer & Security Analyzer");
                    return;
                }
                if ("--help".equalsIgnoreCase(arg) || "-h".equalsIgnoreCase(arg)) {
                    System.out.println("NetGuard " + VERSION + " - Local Network Packet Sniffer & Security Analyzer");
                    System.out.println("Usage:");
                    System.out.println("  java -jar netguard-2.0.0-all.jar [options]");
                    System.out.println();
                    System.out.println("Options:");
                    System.out.println("  --demo      Launch in Demo Mode (replays bundled sample PCAP, no adapter needed)");
                    System.out.println("  --version   Print version information and exit");
                    System.out.println("  --help      Show this help message and exit");
                    System.out.println();
                    System.out.println("System Properties:");
                    System.out.println("  -Dnetguard.disableNativeCapture=true   Disable native capture enumeration (for offline/demo)");
                    return;
                }
            }
        }
        MainApp.main(args);
    }
}
