package com.netguard.config;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * Manages resolution and overrides for NetGuard's application data directory.
 * By default, NetGuard stores its SQLite database and user settings in {@code ~/.netguard}.
 * This can be explicitly overridden via:
 * <ul>
 *     <li>System property: {@code -Dnetguard.data.dir=<path>}</li>
 *     <li>Environment variable: {@code NETGUARD_DATA_DIR=<path>}</li>
 *     <li>CLI flag: {@code --data-dir=<path>} or {@code --data-dir <path>}</li>
 * </ul>
 */
public final class DataDirectoryConfig {

    public static final String PROPERTY_NAME = "netguard.data.dir";
    public static final String ENV_NAME = "NETGUARD_DATA_DIR";
    public static final String DEFAULT_DIR_NAME = ".netguard";

    private DataDirectoryConfig() {}

    /**
     * Resolves the active application data directory based on priority:
     * 1. System property {@code netguard.data.dir}
     * 2. Environment variable {@code NETGUARD_DATA_DIR}
     * 3. Default user home directory {@code ~/.netguard}
     *
     * @return Path representing the active application data directory
     */
    public static Path getDataDirectory() {
        String prop = System.getProperty(PROPERTY_NAME);
        if (prop != null && !prop.isBlank()) {
            return Paths.get(prop.trim()).toAbsolutePath().normalize();
        }

        String env = System.getenv(ENV_NAME);
        if (env != null && !env.isBlank()) {
            return Paths.get(env.trim()).toAbsolutePath().normalize();
        }

        String userHome = System.getProperty("user.home", ".");
        return Paths.get(userHome, DEFAULT_DIR_NAME).toAbsolutePath().normalize();
    }

    /**
     * Resolves a child file inside the active application data directory,
     * ensuring the directory exists.
     *
     * @param fileName filename to resolve (e.g., "netguard.db")
     * @return Path to the file inside the data directory
     */
    public static Path resolveDataFile(String fileName) {
        Path dir = getDataDirectory();
        try {
            Files.createDirectories(dir);
        } catch (Exception ignored) {}
        return dir.resolve(fileName);
    }

    /**
     * Explicitly sets the data directory path via system property.
     *
     * @param path directory path string
     */
    public static void setDataDirectory(String path) {
        if (path != null && !path.isBlank()) {
            System.setProperty(PROPERTY_NAME, path.trim());
        }
    }

    /**
     * Clears any active data directory override, reverting to default behavior.
     */
    public static void clearOverride() {
        System.clearProperty(PROPERTY_NAME);
    }
}
