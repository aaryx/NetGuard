package com.netguard;

import com.netguard.config.DataDirectoryConfig;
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
            for (int i = 0; i < args.length; i++) {
                String arg = args[i];
                if (arg.startsWith("--data-dir=")) {
                    DataDirectoryConfig.setDataDirectory(arg.substring("--data-dir=".length()));
                } else if ("--data-dir".equalsIgnoreCase(arg) && i + 1 < args.length) {
                    DataDirectoryConfig.setDataDirectory(args[++i]);
                }
            }
            for (String arg : args) {
                if ("--version".equalsIgnoreCase(arg) || "-v".equalsIgnoreCase(arg)) {
                    attachWindowsConsole();
                    System.out.println("NetGuard version " + VERSION);
                    System.out.println("Local Network Packet Sniffer & Security Analyzer");
                    return;
                }
                if ("--help".equalsIgnoreCase(arg) || "-h".equalsIgnoreCase(arg)) {
                    attachWindowsConsole();
                    System.out.println("NetGuard " + VERSION + " - Local Network Packet Sniffer & Security Analyzer");
                    System.out.println("Usage:");
                    System.out.println("  java -jar netguard-2.0.0-all.jar [options]");
                    System.out.println("  NetGuard.exe [options]");
                    System.out.println();
                    System.out.println("Options:");
                    System.out.println("  --demo             Launch in Demo Mode (replays bundled sample PCAP, no adapter needed)");
                    System.out.println("  --data-dir <dir>   Override application data directory (default: ~/.netguard)");
                    System.out.println("  --version          Print version information and exit");
                    System.out.println("  --help             Show this help message and exit");
                    System.out.println();
                    System.out.println("System Properties:");
                    System.out.println("  -Dnetguard.data.dir=<dir>             Override application data directory (default: ~/.netguard)");
                    System.out.println("  -Dnetguard.disableNativeCapture=true   Disable native capture enumeration (for offline/demo)");
                    System.out.println();
                    System.out.println("Environment Variables:");
                    System.out.println("  NETGUARD_DATA_DIR=<dir>               Override application data directory (default: ~/.netguard)");
                    return;
                }
            }
        }
        MainApp.main(args);
    }

    private static void attachWindowsConsole() {
        if (System.getProperty("os.name", "").toLowerCase().contains("win")) {
            try {
                com.sun.jna.Function attachConsole = com.sun.jna.Function.getFunction("kernel32", "AttachConsole");
                Object res = attachConsole.invoke(Integer.class, new Object[] { -1 });
                if (res instanceof Number && ((Number) res).intValue() != 0) {
                    System.setOut(new java.io.PrintStream(new java.io.FileOutputStream("CONOUT$")));
                    System.setErr(new java.io.PrintStream(new java.io.FileOutputStream("CONOUT$")));
                }
            } catch (Throwable ignored) {}
        }
    }
}

